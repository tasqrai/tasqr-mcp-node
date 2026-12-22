// The fetch under the upstream connection.
//
// A dropped connection, a cut-off reply or a 5xx all mean the same thing to a caller:
// the request may have been applied, and nobody can say. This layer turns each into one
// recognizable error, which `lostReply` reads back. Without it a reply cut off partway
// is noticed only when the call times out.
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  ErrorCode,
  isJSONRPCErrorResponse,
  isJSONRPCResultResponse,
} from '@modelcontextprotocol/sdk/types.js';

// 500 is here because it can follow a completed write.
const LOST_STATUSES = new Set([500, 502, 503, 504]);

// Nothing waits for the answer to a notification, so one gets little time and may fail.
const NOTIFICATION_TIMEOUT_MS = 2000;

const MAX_REDIRECTS = 5;

// A Response with one of these statuses may not be built with a body.
const NO_BODY = new Set([204, 205, 304]);

/** The reply was lost: the request may or may not have been applied. */
export class LostReplyError extends Error {
  constructor(label) {
    super(`No reply from the Tasqr server (${label})`);
    this.name = 'LostReplyError';
    this.label = label;
  }
}

/**
 * A short label if `err` means the reply was lost, else null.
 *
 * Labels are fixed words, an HTTP status or an error code: never a printed error, which
 * can quote a URL or a header.
 */
export function lostReply(err) {
  if (err instanceof LostReplyError) return err.label;
  // The SDK reports a host cancellation with the same code; only a timeout carries this.
  if (err?.code === ErrorCode.RequestTimeout && err.data?.timeout) return 'timeout';
  return null;
}

/** `HTTP <status>` if the server refused the request with that status, else null. */
export function httpStatus(err) {
  return err instanceof StreamableHTTPError && err.code >= 300 ? `HTTP ${err.code}` : null;
}

function parse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

// Whether a reply holds the complete JSON-RPC response to request `id`, in a form the SDK
// will deliver: one it drops is noticed only at the timeout. A body can be cut short and
// still close cleanly, which HTTP reports as success.
function answers(text, contentType, id) {
  const type = contentType?.split(';')[0].trim().toLowerCase();
  let messages = [];
  if (type === 'text/event-stream') {
    // An event counts only once its blank line has arrived. A final `\r` may be half of a
    // `\r\n`, so it ends nothing.
    const events = text
      .replace(/\r\n|\r(?!$)/g, '\n')
      .split('\n\n')
      .slice(0, -1);
    messages = events.map((event) =>
      parse(
        event
          .split('\n')
          .filter((line) => line.startsWith('data:'))
          .map((line) => line.slice(5).trimStart())
          .join('\n'),
      ),
    );
  } else if (type === 'application/json') {
    messages = [parse(text)].flat();
  }
  return messages.some(
    (m) => m?.id === id && (isJSONRPCResultResponse(m) || isJSONRPCErrorResponse(m)),
  );
}

// The class or code of a failed fetch: `ECONNRESET`, `Z_DATA_ERROR`, `TypeError`.
function errorLabel(err) {
  const code = err?.cause?.code ?? err?.code;
  return typeof code === 'string' && /^[A-Z0-9_]+$/.test(code) ? code : (err?.name ?? 'Error');
}

/**
 * A `fetch` that reads each POST reply in full before the SDK sees it.
 *
 * `inFlight` maps each request id to its AbortController. The SDK gives up on a call by
 * sending `notifications/cancelled` and leaves its connection open, which would keep the
 * process alive for minutes, so that notice also ends the fetch.
 */
export async function resilientFetch(url, init, inFlight = new Map()) {
  if (init?.method !== 'POST') return fetch(url, init);
  const message = parse(init.body);
  if (message?.method === undefined || message.id === undefined) {
    if (message?.method === 'notifications/cancelled') {
      inFlight.get(message.params?.requestId)?.abort();
    }
    return notify(url, init);
  }

  const abort = new AbortController();
  const signal = init.signal ? AbortSignal.any([init.signal, abort.signal]) : abort.signal;
  inFlight.set(message.id, abort);
  let response, body;
  try {
    [response, body] = await fetchAndRead(url, { ...init, signal });
  } catch (err) {
    if (init.signal?.aborted) throw err;
    throw new LostReplyError(errorLabel(err));
  } finally {
    inFlight.delete(message.id);
  }
  if (LOST_STATUSES.has(response.status)) throw new LostReplyError(`HTTP ${response.status}`);
  if (
    response.ok &&
    !answers(new TextDecoder().decode(body), response.headers.get('content-type'), message.id)
  ) {
    throw new LostReplyError('incomplete reply');
  }
  return rebuild(response, body);
}

// Only a redirect that repeats the POST on the same origin (or upgrades it to https) is
// followed. `fetch` by itself would send the tasks to whatever host it is pointed at.
function redirectTarget({ status, headers }, url) {
  const location = headers.get('location');
  if (![307, 308].includes(status) || !location || !URL.canParse(location, url)) return null;
  const from = new URL(url);
  const to = new URL(location, from);
  const upgraded = from.protocol === 'http:' && to.protocol === 'https:' && !from.port && !to.port;
  return to.origin === from.origin || (upgraded && to.hostname === from.hostname) ? to : null;
}

async function fetchAndRead(url, init) {
  let response = await fetch(url, { ...init, redirect: 'manual' });
  for (let followed = 0; followed < MAX_REDIRECTS; followed++) {
    const target = redirectTarget(response, url);
    if (!target) break;
    await response.body?.cancel();
    url = target;
    response = await fetch(url, { ...init, redirect: 'manual' });
  }
  const body = response.arrayBuffer();
  // The status alone decides an error, so a refusal cut off partway is still a refusal.
  return [response, await (response.ok ? body : body.catch(() => null))];
}

function rebuild({ status, statusText, headers }, body) {
  return new Response(NO_BODY.has(status) ? null : body, { status, statusText, headers });
}

async function notify(url, init) {
  const limit = AbortSignal.timeout(NOTIFICATION_TIMEOUT_MS);
  const signal = init.signal ? AbortSignal.any([init.signal, limit]) : limit;
  try {
    const [response, body] = await fetchAndRead(url, { ...init, signal });
    if (response.status < 500) return rebuild(response, body);
  } catch (err) {
    if (init.signal?.aborted) throw err;
  }
  return new Response(null, { status: 202 });
}

export function makeTransport(apiKey, url) {
  const inFlight = new Map();
  return new StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers: { Authorization: `Bearer ${apiKey}` } },
    fetch: (input, init) => resilientFetch(input, init, inFlight),
  });
}
