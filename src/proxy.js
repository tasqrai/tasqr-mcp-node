import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  McpError,
} from '@modelcontextprotocol/sdk/types.js';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readConfig } from './credentials.js';
import { ClientCrypto, ClientCryptoError, ENCRYPT_LIST_TOOLS } from './crypto.js';
import { httpStatus, lostReply, makeTransport } from './http.js';
import { callOnce, callWithRetry, createIds, errorResult } from './retry.js';

// Single source of truth for the version (bin/tasqr-mcp.js reads it the same way);
// a literal here would silently drift on the first version bump.
export const VERSION = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;

const DEFAULT_MCP_URL = 'https://mcp.tasqr.ai/mcp';

function mcpUrl() {
  return process.env.TASQR_MCP_URL || readConfig().mcp_url || DEFAULT_MCP_URL;
}

export async function runProxy(apiKey) {
  const cfg = readConfig();
  let crypto = null;
  if (cfg.kms_key_id) {
    crypto = await ClientCrypto.init(cfg);
  }

  const upstream = new Client({ name: 'tasqr-mcp-proxy', version: VERSION });
  let tools;
  try {
    await upstream.connect(makeTransport(apiKey, mcpUrl()));
    tools = await listAllTools(upstream);
  } catch (err) {
    const lost = lostReply(err);
    if (lost) {
      throw new Error(
        `could not reach the Tasqr server (${lost}). Check your connection and try again.`,
        { cause: err },
      );
    }
    const refused = httpStatus(err) ?? (err instanceof McpError ? `error ${err.code}` : null);
    if (!refused) throw err;
    const hint = refused === 'HTTP 401' ? ' Your API key may be invalid or revoked.' : '';
    throw new Error(`the Tasqr server refused the connection (${refused}).${hint}`, {
      cause: err,
    });
  }

  const server = buildServer(upstream, tools, crypto);

  const stdio = new StdioServerTransport();
  await server.connect(stdio);
}

// Every page of the upstream tool list, fetched once at startup. The list is held
// for the life of the process on purpose — the server is stateless and cannot send
// tools/list_changed, and a list that holds still keeps the customer's tool-schema
// prompt prefix cacheable. Reading only the first page would silently drop every
// tool past it the day the server paginates. A repeated cursor would loop forever,
// so it is an error rather than a hang.
export async function listAllTools(upstream) {
  const tools = [];
  const seen = new Set();
  let cursor;
  do {
    const page = await upstream.listTools(cursor === undefined ? undefined : { cursor });
    tools.push(...page.tools);
    cursor = page.nextCursor;
    if (cursor !== undefined) {
      if (seen.has(cursor)) throw new Error(`tools/list repeated cursor ${JSON.stringify(cursor)}`);
      seen.add(cursor);
    }
  } while (cursor !== undefined);
  return tools;
}

/** The call is malformed in a way that must not reach the server. */
export class BadArguments extends Error {}

/**
 * A copy of the arguments, with an id on every task to be created.
 *
 * The id is what makes a create safe to send again: the server recognizes it and
 * returns the task it already made. An id the caller chose is kept.
 *
 * A list sent as a string is refused here rather than upstream, because a client-
 * encrypted organization's text would leave the machine unencrypted.
 */
export function prepareArgs(name, args) {
  if (!Object.hasOwn(ENCRYPT_LIST_TOOLS, name)) return args;
  const [listKey] = ENCRYPT_LIST_TOOLS[name];
  let items = args[listKey];
  if (!Array.isArray(items)) throw new BadArguments(`'${listKey}' must be a list of objects.`);
  if (name === 'create_tasks') {
    items = items.map((item) =>
      item !== null && typeof item === 'object' && !Array.isArray(item)
        ? { ...item, task_id: item.task_id || randomUUID() }
        : item,
    );
  }
  return { ...args, [listKey]: items };
}

// The local stdio server, advertising what the upstream server advertises. Its
// `instructions` are relayed, not set here: with tool search on, a client sees
// only tool names and these instructions at session start, so they decide whether
// a model goes looking for the tools. Relaying keeps the server the one place that
// text is written — editing it ships with a server deploy, not a client release.
// Upstream sending none means we advertise none (the option is left out entirely).
// `retry` overrides the retry's clock and wait, for tests.
export function buildServer(upstream, tools, crypto, retry = {}) {
  const instructions = upstream.getInstructions();
  const server = new Server(
    { name: 'tasqr-mcp', version: VERSION },
    { capabilities: { tools: {} }, ...(instructions !== undefined && { instructions }) },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));

  server.setRequestHandler(CallToolRequestSchema, async (req, { signal }) => {
    const { name } = req.params;
    // An encrypting proxy forwards the name and the arguments it checked, nothing else
    // from the host's request (the Python port never forwards more). Without crypto
    // the request goes on as it came.
    const params = crypto ? { name } : req.params;
    const call = (args, options) =>
      upstream.callTool({ ...params, arguments: args }, undefined, { ...options, signal });
    try {
      let args = prepareArgs(name, req.params.arguments ?? {});
      if (crypto) args = crypto.encryptArgs(name, args);
      const result = createIds(name, args).length
        ? await callWithRetry((a, timeout) => call(a, { timeout }), args, { ...retry, signal })
        : await callOnce(name, () => call(args));
      return crypto ? crypto.decryptResult(name, result) : result;
    } catch (err) {
      if (err instanceof BadArguments || err instanceof ClientCryptoError) {
        return errorResult(err.message);
      }
      throw err;
    }
  });

  return server;
}
