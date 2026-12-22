// Sending a tool call upstream, and sending a create again when its reply is lost.
//
// Only `create_tasks` is repeated, and only when every task carries its own id: the
// server then recognizes the repeat and returns the tasks it already made. The same
// payload is resent, never rebuilt, because encrypting again gives different bytes.
import { setTimeout as delay } from 'node:timers/promises';
import { McpError } from '@modelcontextprotocol/sdk/types.js';
import { httpStatus, lostReply } from './http.js';

const MAX_RETRIES = 2;
const BACKOFF_MS = [500, 2000];
const ATTEMPT_TIMEOUT_MS = 32_000;
// Hosts built on the TypeScript SDK give up at 60 s, and would never see our error.
const TOTAL_BUDGET_MS = 55_000;
const MIN_ATTEMPT_MS = 5000;

const text = (value) => ({ type: 'text', text: value });

/** An error the host will see as written: returned as a result, never thrown. */
export function errorResult(message) {
  return { content: [text(message)], isError: true };
}

/** The ids of a create that is safe to repeat, or an empty list if it is not. */
export function createIds(toolName, args) {
  const items = toolName === 'create_tasks' ? args.tasks : null;
  if (!Array.isArray(items)) return [];
  const ids = items.map((item) => item?.task_id);
  return ids.every((id) => typeof id === 'string' && id) ? ids : [];
}

// Whether the SDK got a reply and rejected it, so the call was applied. It reports a
// mismatch with the tool's output schema with the same class as an error from the server.
function rejectedResult(err) {
  return !(err instanceof McpError) || /structured content/i.test(err.message);
}

/** One attempt. Any failure becomes a result, except a JSON-RPC error from the server. */
export async function callOnce(toolName, send) {
  try {
    return await send();
  } catch (err) {
    const label = lostReply(err);
    if (label) {
      return errorResult(
        `${toolName} got no reply (${label}). ` +
          'It may have been applied; check before repeating it.',
      );
    }
    const status = httpStatus(err);
    if (status) return errorResult(`${toolName} failed (${status}).`);
    if (!rejectedResult(err)) throw err;
    return errorResult(
      `${toolName} failed (${err?.name ?? 'Error'}). ` +
        'It may have been applied; check before repeating it.',
    );
  }
}

/**
 * Send a create, and again if its reply is lost. `send(args, timeoutMs)` is one attempt.
 * An aborted `signal` stops it during a wait or a call.
 */
export async function callWithRetry(
  send,
  args,
  {
    signal,
    now = () => performance.now(),
    sleep = (ms, abort) => delay(ms, undefined, { signal: abort }),
  } = {},
) {
  const ids = createIds('create_tasks', args).join(', ');
  const deadline = now() + TOTAL_BUDGET_MS;
  let lost = null;
  for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
    if (attempt) {
      const wait = BACKOFF_MS[attempt - 1] * (0.5 + Math.random());
      if (deadline - now() - wait < MIN_ATTEMPT_MS) break;
      await sleep(wait, signal);
    }
    signal?.throwIfAborted();
    let result;
    try {
      result = await send(args, Math.min(ATTEMPT_TIMEOUT_MS, deadline - now()));
    } catch (err) {
      signal?.throwIfAborted();
      const label = lostReply(err);
      if (label) {
        lost = label;
        continue;
      }
      const status = httpStatus(err);
      if (status && !lost) return errorResult(`create_tasks failed (${status}).`);
      if (lost || rejectedResult(err)) {
        return unconfirmed('failed', status ?? err?.name ?? 'Error', ids);
      }
      throw err;
    }
    return lost ? withWarning(result, ids) : result;
  }
  return unconfirmed('got no reply', lost, ids);
}

function unconfirmed(what, label, ids) {
  return errorResult(
    `create_tasks ${what} (${label}). The tasks may have been created. ` +
      `Check these ids with get_tasks before creating them again: ${ids}`,
  );
}

// Name the ids if a retry did not fully succeed: the lost attempt may have.
function withWarning(result, ids) {
  if (!result.isError && !isPartial(result)) return result;
  const warning = text(
    'An earlier attempt got no reply, so these tasks may already exist. ' +
      `Check them with get_tasks: ${ids}`,
  );
  return { ...result, content: [...(result.content ?? []), warning] };
}

function isPartial(result) {
  let payload = result.structuredContent;
  if (payload === undefined && result.content?.[0]?.type === 'text') {
    try {
      payload = JSON.parse(result.content[0].text);
    } catch {
      return false;
    }
  }
  return payload?.partial === true;
}
