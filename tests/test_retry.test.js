// Ids on every create, and a create whose reply is lost sent again within a budget.
// Mirrors tests/test_retry.py in the Python port.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpError } from '@modelcontextprotocol/sdk/types.js';
import { flakyServer, LOSSY, SECRET_BODY } from './flaky_server.js';
import { ClientCrypto, ClientCryptoError } from '../src/crypto.js';
import { LostReplyError, makeTransport } from '../src/http.js';
import { buildServer, listAllTools, prepareArgs } from '../src/proxy.js';
import { callWithRetry } from '../src/retry.js';

const KEY = 'tasqr_secret_key';
const ID_A = '11111111-1111-4111-8111-111111111111';
const ID_B = '22222222-2222-4222-8222-222222222222';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const NOT_CREATES = [
  ['update_tasks', { updates: [{ task_id: ID_A, priority: 1 }] }],
  ['claim_next_task', {}],
  ['submit_feedback', { message: 'hi' }],
  // Looks like a create, but the server may not recognize a repeat of it.
  ['other_tool', { tasks: [{ task_id: ID_A }] }],
];
const newCrypto = () => new ClientCrypto(randomBytes(32), 'org-retry');
const noWait = (_ms, signal) => signal?.throwIfAborted();

// A real host talking to the proxy's server, which talks HTTP to the lossy one.
async function proxied(t, server, { crypto = null, retry = { sleep: noWait } } = {}) {
  const upstream = new Client({ name: 'proxy', version: '0' });
  await upstream.connect(makeTransport(KEY, server.url));
  const tools = await listAllTools(upstream);
  const [hostSide, proxySide] = InMemoryTransport.createLinkedPair();
  const host = new Client({ name: 'host', version: '0' });
  const proxy = buildServer(upstream, tools, crypto, retry);
  await Promise.all([proxy.connect(proxySide), host.connect(hostSide)]);
  t.after(async () => {
    await host.close();
    await upstream.close();
  });
  return host;
}

const texts = (result) => result.content.map((c) => c.text).join('\n');
const create = (host, tasks, options) =>
  host.callTool({ name: 'create_tasks', arguments: { tasks } }, undefined, options);

describe('ids and the list check', () => {
  test("every create gets an id and the caller's object is unchanged", () => {
    const args = { tasks: [{ title: 'a' }, { title: 'b', task_id: ID_B }, { title: 'c' }] };
    const before = JSON.stringify(args);
    const out = prepareArgs('create_tasks', args).tasks;
    assert.equal(JSON.stringify(args), before);
    assert.equal(out[1].task_id, ID_B);
    assert.match(out[0].task_id, UUID);
    assert.match(out[2].task_id, UUID);
    assert.notEqual(out[0].task_id, out[2].task_id);
  });

  test('other tools and non-object items pass through', () => {
    assert.deepEqual(prepareArgs('get_quota', { tasks: 'x' }), { tasks: 'x' });
    const odd = { tasks: ['x', 3, null, ['y']] };
    assert.deepEqual(prepareArgs('create_tasks', odd), odd);
    const update = { updates: [{ task_id: ID_A }] };
    assert.deepEqual(prepareArgs('update_tasks', update), update);
  });

  for (const byok of [false, true]) {
    for (const [name, key] of [
      ['create_tasks', 'tasks'],
      ['update_tasks', 'updates'],
    ]) {
      test(`${name} refuses a value that is not a list, unsent (byok: ${byok})`, async (t) => {
        const server = await flakyServer(t);
        const host = await proxied(t, server, { crypto: byok ? newCrypto() : null });
        for (const bad of ['[{"title": "secret"}]', { title: 'secret' }, null]) {
          const result = await host.callTool({ name, arguments: { [key]: bad } });
          assert.equal(result.isError, true);
          assert.equal(texts(result), `'${key}' must be a list of objects.`);
        }
        assert.deepEqual(server.calls, []);
      });
    }
  }

  test('byok refuses what it would not encrypt', async (t) => {
    const server = await flakyServer(t);
    const host = await proxied(t, server, { crypto: newCrypto() });
    for (const [item, text] of [
      ['secret', 'tasks[0] must be an object.'],
      [{ title: 't', output: { a: 1 } }, "tasks[0]: 'output' cannot be set on a new task."],
      [{ title: 't', note: 'n' }, "tasks[0]: 'note' cannot be set on a new task."],
    ]) {
      const result = await create(host, [item]);
      assert.equal(result.isError, true);
      assert.equal(texts(result), text);
    }
    assert.deepEqual(server.calls, []);
  });

  test('encryptArgs itself never lets text through', () => {
    for (const tasks of ['secret', { title: 'secret' }, null, ['secret'], [null], [['x']]]) {
      assert.throws(() => newCrypto().encryptArgs('create_tasks', { tasks }), ClientCryptoError);
    }
  });
});

describe('retry over a real socket', () => {
  for (const mode of LOSSY) {
    for (const byok of [false, true]) {
      for (const commitFirst of [true, false]) {
        const name = `${mode}, byok: ${byok}, committed: ${commitFirst}`;
        test(`a lost create is sent again unchanged (${name})`, async (t) => {
          const server = await flakyServer(t, [mode], { commitFirst });
          const host = await proxied(t, server, { crypto: byok ? newCrypto() : null });
          const result = await create(host, [{ title: 'a' }, { title: 'b' }]);
          assert.ok(!result.isError);
          assert.equal(result.content.length, 1);
          assert.equal(server.calls.length, 2);
          assert.deepEqual(server.calls[0], server.calls[1]);
          assert.equal(server.created.size, 2);
          assert.deepEqual(
            result.structuredContent.results.map((r) => r.replayed),
            [commitFirst, commitFirst],
          );
          if (byok) assert.ok(server.calls[0].tasks[0].title.includes('__tasqr_enc__'));
        });
      }
    }
  }

  test('three losses name the ids and nothing else', async (t) => {
    const server = await flakyServer(t, Array(5).fill('status:502'));
    const host = await proxied(t, server);
    const result = await create(host, [{ title: 'a', task_id: ID_A }, { task_id: ID_B }]);
    assert.equal(server.calls.length, 3);
    assert.equal(result.isError, true);
    assert.equal(
      texts(result),
      'create_tasks got no reply (HTTP 502). The tasks may have been created. ' +
        `Check these ids with get_tasks before creating them again: ${ID_A}, ${ID_B}`,
    );
  });

  for (const status of [403, 429]) {
    test(`a retry refused with ${status} still names the ids`, async (t) => {
      const server = await flakyServer(t, ['reset', `status:${status}`]);
      const result = await create(await proxied(t, server), [{ task_id: ID_A }]);
      assert.equal(server.calls.length, 2);
      assert.equal(result.isError, true);
      assert.equal(
        texts(result),
        `create_tasks failed (HTTP ${status}). The tasks may have been created. ` +
          `Check these ids with get_tasks before creating them again: ${ID_A}`,
      );
      for (const secret of [SECRET_BODY, KEY, server.url]) {
        assert.ok(!texts(result).includes(secret));
      }
    });
  }

  for (const status of [401, 403, 429]) {
    test(`a ${status} is sent once`, async (t) => {
      const server = await flakyServer(t, [`status:${status}`]);
      const result = await create(await proxied(t, server), [{ title: 'a' }]);
      assert.equal(server.calls.length, 1);
      assert.equal(result.isError, true);
      assert.equal(texts(result), `create_tasks failed (HTTP ${status}).`);
    });
  }

  for (const lostFirst of [false, true]) {
    test(`a tool error is relayed (after a loss: ${lostFirst})`, async (t) => {
      const server = await flakyServer(t, lostFirst ? ['reset'] : [], {
        answer: () => ({
          content: [{ type: 'text', text: 'Monthly limit reached.' }],
          isError: true,
        }),
      });
      const result = await create(await proxied(t, server), [{ task_id: ID_A }]);
      assert.equal(result.isError, true);
      assert.equal(result.content[0].text, 'Monthly limit reached.');
      assert.equal(server.calls.length, lostFirst ? 2 : 1);
      assert.equal(result.content.length, lostFirst ? 2 : 1);
      if (lostFirst) {
        assert.equal(
          result.content[1].text,
          'An earlier attempt got no reply, so these tasks may already exist. ' +
            `Check them with get_tasks: ${ID_A}`,
        );
      }
    });
  }

  for (const structured of [true, false]) {
    // What a server that does not recognize repeats answers.
    test(`a partial retry names the ids (structured: ${structured})`, async (t) => {
      const payload = {
        created: 0,
        partial: true,
        results: [{ task_id: ID_A, error: `Task ${ID_A} already exists` }],
      };
      const server = await flakyServer(t, ['reset'], {
        answer: () => ({
          content: [{ type: 'text', text: JSON.stringify(payload) }],
          ...(structured && { structuredContent: payload }),
        }),
      });
      const result = await create(await proxied(t, server), [{ task_id: ID_A }]);
      assert.ok(!result.isError);
      assert.deepEqual(JSON.parse(result.content[0].text), payload);
      assert.deepEqual(result.structuredContent, structured ? payload : undefined);
      assert.ok(result.content[1].text.includes(ID_A));
    });
  }

  for (const [name, args] of NOT_CREATES) {
    test(`${name} is sent once on every loss`, async (t) => {
      for (const mode of LOSSY) {
        const server = await flakyServer(t, [mode]);
        const host = await proxied(t, server);
        const result = await host.callTool({ name, arguments: args });
        assert.equal(server.calls.length, 1, mode);
        assert.equal(result.isError, true);
        assert.ok(texts(result).startsWith(`${name} got no reply (`));
        assert.ok(
          texts(result).endsWith('). It may have been applied; check before repeating it.'),
        );
      }
    });
  }

  test('a create without ids on every item is sent once', async (t) => {
    const server = await flakyServer(t, ['reset'], { commitFirst: false });
    const result = await create(await proxied(t, server), [{ title: 'a' }, 'b']);
    assert.equal(server.calls.length, 1);
    assert.equal(result.isError, true);
  });

  test('byok replies are decrypted', async (t) => {
    const crypto = newCrypto();
    const tasks = [{ task_id: ID_A, title: 'secret' }];
    const { tasks: sealed } = crypto.encryptArgs('create_tasks', { tasks });
    const server = await flakyServer(t, [], {
      answer: () => ({ content: [{ type: 'text', text: JSON.stringify({ tasks: sealed }) }] }),
    });
    const host = await proxied(t, server, { crypto });
    const result = await host.callTool({ name: 'get_tasks', arguments: { task_ids: [ID_A] } });
    assert.deepEqual(JSON.parse(texts(result)), { tasks });
  });

  for (const structuredContent of [{ x: 'secret' }, undefined]) {
    // The call ran, so the host needs to know that, not what the SDK thought of the reply.
    test(`a result the SDK rejects is reported (sent: ${!!structuredContent})`, async (t) => {
      const outputSchema = { type: 'object', properties: { x: { type: 'integer' } } };
      const tools = ['create_tasks', 'update_tasks'].map((name) => ({
        name,
        inputSchema: { type: 'object' },
        outputSchema,
      }));
      const answer = () => ({ content: [], ...(structuredContent && { structuredContent }) });
      const server = await flakyServer(t, [], { answer, tools });
      const host = await proxied(t, server);
      const created = await create(host, [{ task_id: ID_A }]);
      assert.equal(created.isError, true);
      assert.equal(
        texts(created),
        'create_tasks failed (McpError). The tasks may have been created. ' +
          `Check these ids with get_tasks before creating them again: ${ID_A}`,
      );
      const updated = await host.callTool({
        name: 'update_tasks',
        arguments: { updates: [{ task_id: ID_A }] },
      });
      assert.equal(
        texts(updated),
        'update_tasks failed (McpError). It may have been applied; check before repeating it.',
      );
      assert.equal(server.calls.length, 2);
    });
  }

  test('two creates at once each get their own reply', async (t) => {
    const server = await flakyServer(t, ['reset']);
    const host = await proxied(t, server);
    const results = await Promise.all([ID_A, ID_B].map((id) => create(host, [{ task_id: id }])));
    assert.equal(server.calls.length, 3);
    assert.deepEqual(
      results.map((r) => r.structuredContent.results[0].task_id),
      [ID_A, ID_B],
    );
  });

  for (const during of ['call', 'wait']) {
    test(`nothing is sent after the host cancels during a ${during}`, async (t) => {
      const server = await flakyServer(t, [during === 'call' ? 'hang' : 'reset']);
      const slow = (_ms, signal) => delay(300, undefined, { signal });
      const host = await proxied(t, server, { retry: { sleep: slow } });
      const abort = new AbortController();
      setTimeout(() => abort.abort(), 100);
      await assert.rejects(create(host, [{ task_id: ID_A }], { signal: abort.signal }));
      await delay(500);
      assert.equal(server.calls.length, 1);
      if (during === 'call') assert.ok(server.methods.includes('notifications/cancelled'));
    });
  }
});

describe('the budget, on a fake clock', () => {
  const args = { tasks: [{ task_id: ID_A }] };

  for (const jitter of [0.5, 1, 1.4999]) {
    test(`hanging attempts end within it (jitter ${jitter})`, async (t) => {
      t.mock.method(Math, 'random', () => jitter - 0.5);
      let clock = 100_000;
      const timeouts = [];
      const result = await callWithRetry(
        async (_args, timeoutMs) => {
          timeouts.push(timeoutMs);
          clock += timeoutMs;
          throw new LostReplyError('timeout');
        },
        args,
        { now: () => clock, sleep: async (ms) => void (clock += ms) },
      );
      assert.equal(result.isError, true);
      assert.ok(result.content[0].text.includes('(timeout)'));
      assert.equal(timeouts.length, 2);
      assert.equal(timeouts[0], 32_000);
      assert.ok(Math.abs(timeouts[1] - (23_000 - 500 * jitter)) < 1);
      assert.ok(clock - 100_000 <= 55_000);
    });
  }

  test('no attempt starts with under five seconds left', async (t) => {
    t.mock.method(Math, 'random', () => 0.5);
    let clock = 0;
    let sent = 0;
    await callWithRetry(
      async () => {
        // Leaves 5.5 s after the second attempt, and 3.5 s after the wait that follows.
        clock += [32_000, 17_000][sent++];
        throw new LostReplyError('timeout');
      },
      args,
      { now: () => clock, sleep: async (ms) => void (clock += ms) },
    );
    assert.equal(sent, 2);
  });

  test('the proxy passes each attempt its time limit', async (t) => {
    const limits = [];
    const upstream = {
      getInstructions: () => undefined,
      callTool: async (_params, _schema, { timeout }) => {
        limits.push(timeout);
        throw new LostReplyError('timeout');
      },
    };
    const [hostSide, proxySide] = InMemoryTransport.createLinkedPair();
    const host = new Client({ name: 'host', version: '0' });
    const retry = { now: () => 0, sleep: noWait };
    await buildServer(upstream, [], null, retry).connect(proxySide);
    await host.connect(hostSide);
    t.after(() => host.close());
    await create(host, [{ title: 'a' }]);
    assert.deepEqual(limits, [32_000, 32_000, 32_000]);
  });

  test('waits are jittered around half a second, then two', async () => {
    const waits = [];
    for (let i = 0; i < 50; i++) {
      await callWithRetry(
        async () => {
          throw new LostReplyError('timeout');
        },
        args,
        { now: () => 0, sleep: async (ms) => void waits.push(ms) },
      );
    }
    waits.forEach((ms, i) => {
      if (i % 2) assert.ok(ms >= 1000 && ms <= 3000);
      else assert.ok(ms >= 250 && ms <= 750);
    });
    assert.ok(new Set(waits).size > 10);
  });

  test('a JSON-RPC error on the first attempt is thrown unchanged', async () => {
    const refusal = new McpError(-32602, 'bad params');
    await assert.rejects(
      callWithRetry(async () => Promise.reject(refusal), args, {}),
      (err) => err === refusal,
    );
  });
});
