// A loopback MCP server that loses replies on purpose. Mirrors tests/flaky_server.py
// in the Python port.
//
// It speaks just enough of the protocol for the real client to connect. `modes` is
// consumed one entry per tools/call, then every call is `ok`; other methods are lossy
// only through `methodModes`, or the startup calls would use the modes up.
//
// `created` holds what a real server would have stored: a lossy mode still commits
// first unless `commitFirst` is off, which is the case a retry has to survive.
import { createServer } from 'node:http';

export const LOSSY = [
  'reset',
  'truncated_json',
  'truncated_sse',
  'short_json',
  'short_sse',
  'short_sse_by_one',
  'short_wrong_type',
  'short_other_id',
  'bad_gzip',
  'status:500',
  'status:502',
  'status:503',
  'status:504',
];
export const SECRET_BODY = 'SECRET-RESPONSE-BODY';
const TOOLS = ['create_tasks', 'update_tasks'].map((name) => ({
  name,
  inputSchema: { type: 'object' },
}));

export async function flakyServer(
  t,
  modes = [],
  { methodModes = {}, commitFirst = true, answer, tools = TOOLS } = {},
) {
  const flaky = { calls: [], methods: [], created: new Map(), closedCalls: 0 };
  modes = [...modes];

  const commit = (params) => {
    const results = (params.arguments?.tasks ?? []).map((item) => {
      const replayed = flaky.created.has(item.task_id);
      if (!replayed) flaky.created.set(item.task_id, item);
      return { task_id: item.task_id, replayed };
    });
    const payload = { created: results.length, results };
    return {
      content: [{ type: 'text', text: JSON.stringify(payload) }],
      structuredContent: payload,
    };
  };

  const resultFor = (msg) => {
    if (msg.method === 'initialize') {
      return {
        protocolVersion: '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'flaky', version: '0' },
      };
    }
    if (msg.method === 'tools/list') return { tools };
    return answer ? answer(msg.params, flaky.calls.length) : commit(msg.params);
  };

  const serve = (res, msg) => {
    flaky.methods.push(msg.method);
    let mode = methodModes[msg.method] ?? 'ok';
    const isCall = msg.method === 'tools/call';
    if (isCall) {
      flaky.calls.push(msg.params.arguments);
      if (modes.length) mode = modes.shift();
    }
    const send = (status, body, { type = 'application/json', length, ...extra } = {}) => {
      res.writeHead(status, {
        'content-type': type,
        ...(status !== 204 && { 'content-length': length ?? Buffer.byteLength(body) }),
        ...extra,
      });
      res.write(body);
    };
    if (mode === 'hang') {
      if (isCall && commitFirst) commit(msg.params);
      if (isCall) res.on('close', () => flaky.closedCalls++);
      return;
    }
    if (msg.id === undefined && mode === 'ok') return void res.writeHead(202).end();
    if (mode.startsWith('status:')) {
      const status = Number(mode.slice(7));
      if (status >= 500 && isCall && commitFirst) commit(msg.params);
      if (status === 204) return void res.writeHead(204).end();
      send(status, JSON.stringify({ message: SECRET_BODY }));
      return void res.end();
    }
    if (mode === 'rpc_error') {
      const error = { code: -32602, message: 'bad params' };
      send(200, JSON.stringify({ jsonrpc: '2.0', id: msg.id, error }));
      return void res.end();
    }
    if (mode === 'cut_refusal') {
      send(403, SECRET_BODY, { length: 1000 });
      return void setTimeout(() => res.socket?.destroy(), 5);
    }
    const result =
      msg.id === undefined
        ? {}
        : mode !== 'ok' && isCall && !commitFirst
          ? { content: [] }
          : resultFor(msg);
    const reply = JSON.stringify({ jsonrpc: '2.0', id: msg.id, result });
    const sse = `event: message\r\ndata: ${reply}\r\n\r\n`;
    const type = 'text/event-stream';
    const drop = () => setTimeout(() => res.socket?.destroy(), 5);
    if (mode === 'ok') send(200, reply);
    else if (mode === 'ok_batch') send(200, `[${reply}]`);
    else if (mode === 'ok_sse') send(200, sse, { type });
    else if (mode === 'reset') return void res.socket.destroy();
    else if (mode === 'truncated_json') {
      send(200, reply.slice(0, -10), { length: Buffer.byteLength(reply) });
      return void drop();
    } else if (mode === 'truncated_sse') {
      send(200, sse.slice(0, -10), { type, length: Buffer.byteLength(sse) });
      return void drop();
    } else if (mode === 'short_json') send(200, reply.slice(0, -10));
    else if (mode === 'short_sse') send(200, sse.slice(0, -12), { type });
    // The final line feed is missing, so the SDK's parser never delivers the event.
    else if (mode === 'short_sse_by_one') send(200, sse.slice(0, -1), { type });
    // Complete, but labeled as something the SDK will not read.
    else if (mode === 'short_wrong_type') send(200, reply, { type: SECRET_BODY });
    // Complete, but the answer to some other request.
    else if (mode === 'short_other_id') send(200, reply.replace(`"id":${msg.id}`, '"id":999'));
    else if (mode === 'bad_gzip') send(200, 'not gzip at all', { 'content-encoding': 'gzip' });
    else throw new Error(`unknown mode ${mode}`);
    res.end();
  };

  const http = createServer((req, res) => {
    if (req.method !== 'POST') return void res.writeHead(405).end();
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => serve(res, JSON.parse(body)));
  });
  await new Promise((resolve) => http.listen(0, '127.0.0.1', resolve));
  flaky.url = `http://127.0.0.1:${http.address().port}/mcp`;
  t.after(() => {
    http.closeAllConnections();
    http.close();
  });
  return flaky;
}
