// The HTTP layer: a lost reply is one recognizable error, and the session survives it.
// Mirrors tests/test_http.py in the Python port.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { flakyServer, LOSSY, SECRET_BODY } from './flaky_server.js';
import { tempHome, writeCredentials } from './helpers.js';
import { httpStatus, lostReply, makeTransport, resilientFetch } from '../src/http.js';

const KEY = 'tasqr_secret_key';
const CREATE = { name: 'create_tasks', arguments: { tasks: [] } };

async function connect(t, server) {
  const client = new Client({ name: 'test', version: '0' });
  await client.connect(makeTransport(KEY, server.url));
  t.after(() => client.close());
  return client;
}

const failure = (promise) =>
  promise.then(
    () => assert.fail('expected a failure'),
    (err) => err,
  );

describe('a lost reply', () => {
  for (const mode of LOSSY) {
    test(`${mode} is labeled and the session survives`, async (t) => {
      const upstream = await connect(t, await flakyServer(t, [mode]));
      const label = lostReply(await failure(upstream.callTool(CREATE)));
      assert.ok(label);
      if (mode.startsWith('status:')) assert.equal(label, `HTTP ${mode.slice(7)}`);
      if (mode.startsWith('short_')) assert.equal(label, 'incomplete reply');
      if (mode === 'reset') assert.match(label, /^[A-Z_]+$/);
      assert.ok(!(await upstream.callTool(CREATE)).isError);
    });
  }

  test('a hanging call does not block the next one', async (t) => {
    const server = await flakyServer(t, ['hang'], {
      methodModes: { 'notifications/cancelled': 'hang' },
    });
    const upstream = await connect(t, server);
    const err = await failure(upstream.callTool(CREATE, undefined, { timeout: 100 }));
    assert.equal(lostReply(err), 'timeout');
    assert.ok(!(await upstream.callTool(CREATE)).isError);
    assert.ok(server.methods.includes('notifications/cancelled'));
  });

  test('a call that timed out drops its connection', async (t) => {
    // Left open, it would keep the process alive for minutes after the host is gone.
    const server = await flakyServer(t, ['hang']);
    const upstream = await connect(t, server);
    await failure(upstream.callTool(CREATE, undefined, { timeout: 50 }));
    await delay(200);
    assert.equal(server.closedCalls, 1);
  });
});

describe('what is not a lost reply', () => {
  for (const mode of ['ok', 'ok_sse', 'ok_batch']) {
    test(`${mode} is untouched`, async (t) => {
      const upstream = await connect(t, await flakyServer(t, [mode]));
      const result = await upstream.callTool({
        name: 'create_tasks',
        arguments: { tasks: [{ task_id: 't' }] },
      });
      assert.equal(result.structuredContent.results[0].task_id, 't');
    });
  }

  test('a JSON-RPC error keeps its code and text', async (t) => {
    const upstream = await connect(t, await flakyServer(t, ['rpc_error']));
    const err = await failure(upstream.callTool(CREATE));
    assert.equal(lostReply(err), null);
    assert.equal(err.code, -32602);
    assert.match(err.message, /bad params/);
  });

  test('a refusal whose body is cut off is still a refusal', async (t) => {
    const upstream = await connect(t, await flakyServer(t, ['cut_refusal']));
    const err = await failure(upstream.callTool(CREATE));
    assert.equal(lostReply(err), null);
    assert.equal(httpStatus(err), 'HTTP 403');
  });

  for (const status of [302, 304, 400, 401, 403, 404, 429]) {
    test(`a ${status} is a refusal`, async (t) => {
      const upstream = await connect(t, await flakyServer(t, [`status:${status}`]));
      const err = await failure(upstream.callTool(CREATE));
      assert.equal(lostReply(err), null);
      assert.equal(httpStatus(err), `HTTP ${status}`);
      assert.ok(!httpStatus(err).includes(SECRET_BODY));
    });
  }

  test('an aborted call', async (t) => {
    const upstream = await connect(t, await flakyServer(t, ['hang']));
    const abort = new AbortController();
    const call = failure(upstream.callTool(CREATE, undefined, { signal: abort.signal }));
    setTimeout(() => abort.abort(), 50);
    // The SDK reports a host cancellation with the same code as a timeout.
    assert.equal(lostReply(await call), null);
    assert.equal(lostReply(new Error('x')), null);
    assert.equal(lostReply(undefined), null);
  });

  test('an aborted fetch keeps its own error', async (t) => {
    const server = await flakyServer(t, ['hang']);
    const init = {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {} }),
      signal: AbortSignal.abort(),
    };
    assert.equal(lostReply(await failure(resilientFetch(server.url, init))), null);
  });
});

describe('other traffic', () => {
  for (const mode of ['status:204', 'status:503', 'reset']) {
    test(`a notification answered with ${mode} is swallowed`, async (t) => {
      const server = await flakyServer(t, [], {
        methodModes: { 'notifications/initialized': mode },
      });
      const upstream = await connect(t, server);
      assert.ok(!(await upstream.callTool(CREATE)).isError);
    });
  }

  test('a notification that hangs is given up on', { timeout: 10_000 }, async (t) => {
    const server = await flakyServer(t, [], {
      methodModes: { 'notifications/initialized': 'hang' },
    });
    const upstream = await connect(t, server);
    assert.ok(!(await upstream.callTool(CREATE)).isError);
  });

  test('GET is not buffered', async (t) => {
    // A GET stream stays open for the life of the session; reading it first would hang.
    const saved = globalThis.fetch;
    const body = new ReadableStream({ start: (c) => c.enqueue(new Uint8Array([1])) });
    const original = new Response(body);
    globalThis.fetch = async () => original;
    t.after(() => (globalThis.fetch = saved));
    assert.equal(await resilientFetch('http://x', { method: 'GET' }), original);
  });
});

describe('startup', () => {
  const bin = fileURLToPath(new URL('../bin/tasqr-mcp.js', import.meta.url));
  const LOST =
    /^tasqr-mcp: could not reach the Tasqr server \([\w ]+\)\. Check your connection and try again\.\n$/;
  const REFUSED = /^tasqr-mcp: the Tasqr server refused the connection \(HTTP 403\)\.\n$/;
  const BAD_KEY =
    /^tasqr-mcp: the Tasqr server refused the connection \(HTTP 401\)\. Your API key may be invalid or revoked\.\n$/;
  for (const [mode, message] of [
    ['reset', LOST],
    ['status:503', LOST],
    ['status:403', REFUSED],
    ['status:401', BAD_KEY],
  ]) {
    // Through the real entry point, so an unused transport cannot pass.
    test(`a failed initialize (${mode}) prints one plain message`, async (t) => {
      const server = await flakyServer(t, [], { methodModes: { initialize: mode } });
      const home = tempHome(t);
      writeCredentials(home, { api_key: KEY });
      const child = spawn(process.execPath, [bin], {
        env: { ...process.env, HOME: home, TASQR_MCP_URL: server.url },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stderr = '';
      child.stderr.on('data', (chunk) => (stderr += chunk));
      const code = await new Promise((resolve) => child.on('close', resolve));
      assert.equal(code, 1);
      assert.match(stderr, message);
      assert.ok(!stderr.includes(KEY) && !stderr.includes(server.url));
    });
  }
});
