// An encrypting proxy sends only what its tables know, and refuses the rest.
//
// Before 0.1.6, encryptArgs encrypted a fixed list of fields and passed everything
// else through: a misspelled field, an extra argument, or any tool outside the
// encrypt table left the machine in plain text. These pin that each is now refused,
// that the error names the key but never its value, and that what is meant to go
// readable still does. Mirrors tests/test_allow_list.py in the Python port.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';

import {
  ClientCrypto,
  ClientCryptoError,
  PLAIN_TOOLS,
  REFUSED_TOOLS,
  isEncMarker,
} from '../src/crypto.js';
import { buildServer } from '../src/proxy.js';

const ORG = '00000000-0000-4000-8000-000000000001';
const TID = '22222222-0000-4000-8000-000000000002';
const SECRET = 'the launch date is March 3';

const crypto = () => new ClientCrypto(randomBytes(32), ORG);

function refuses(fn, pattern) {
  assert.throws(fn, (e) => {
    assert.ok(e instanceof ClientCryptoError, `expected ClientCryptoError, got ${e}`);
    assert.match(e.message, pattern);
    assert.ok(!e.message.includes(SECRET), `the error leaked the value: ${e.message}`);
    return true;
  });
}

describe('unknown item fields are refused', () => {
  test('an unknown key on a new task', () => {
    refuses(
      () =>
        crypto().encryptArgs('create_tasks', {
          tasks: [{ title: 't', description: 'd', details: SECRET }],
        }),
      /tasks\[0\]: refused unknown field "details"/,
    );
  });

  test('a misspelled field is not taken for the real one', () => {
    refuses(
      () => crypto().encryptArgs('create_tasks', { tasks: [{ Title: SECRET, description: 'd' }] }),
      /"Title"/,
    );
  });

  test('an unknown key on an update', () => {
    refuses(
      () => crypto().encryptArgs('update_tasks', { updates: [{ task_id: TID, summary: SECRET }] }),
      /updates\[0\]: refused unknown field "summary"/,
    );
  });

  test('an update-only field on a create', () => {
    // status and agent_id are readable on an update; a create doesn't take them.
    refuses(
      () =>
        crypto().encryptArgs('create_tasks', {
          tasks: [{ title: 't', description: 'd', status: SECRET }],
        }),
      /"status"/,
    );
  });

  test('a later item is checked too, and nothing is half-encrypted', () => {
    const args = {
      tasks: [
        { title: 'ok', description: 'd' },
        { title: 't', notes: SECRET },
      ],
    };
    refuses(() => crypto().encryptArgs('create_tasks', args), /tasks\[1\]/);
  });

  test('many unknown keys are named a few at a time', () => {
    const item = { task_id: TID };
    for (let i = 0; i < 8; i++) item[`k${i}`] = SECRET;
    refuses(() => crypto().encryptArgs('update_tasks', { updates: [item] }), /and 3 more/);
  });

  test('a long key is cut in the error', () => {
    const key = 'x'.repeat(500);
    assert.throws(
      () => crypto().encryptArgs('update_tasks', { updates: [{ task_id: TID, [key]: SECRET }] }),
      (e) => e instanceof ClientCryptoError && !e.message.includes('x'.repeat(65)),
    );
  });
});

describe('readable fields of the wrong shape are refused', () => {
  const cases = [
    ['create_tasks', { tags: { note: SECRET } }, /'tags' must be a list of strings/],
    ['create_tasks', { blocked_by: [{ note: SECRET }] }, /'blocked_by' must be a list/],
    ['create_tasks', { task_id: SECRET }, /'task_id' must be a canonical lowercase UUID/],
    ['create_tasks', { parent_task_id: SECRET }, /'parent_task_id' must be a canonical/],
    ['create_tasks', { priority: SECRET }, /'priority' must be a whole number/],
    ['create_tasks', { assignee: { note: SECRET } }, /'assignee' must be a string/],
    ['create_tasks', { project: { note: SECRET } }, /'project' must be a string/],
    ['update_tasks', { project: [SECRET] }, /'project' must be a string/],
    ['update_tasks', { status: SECRET }, /'status' must be one of/],
    ['update_tasks', { cost: { note: SECRET } }, /'cost' takes only/],
    ['update_tasks', { cost: { amount: 1, currency: SECRET } }, /three-letter/],
    ['update_tasks', { cost: { session_ids: [SECRET] } }, /session ids/],
    ['update_tasks', { cost: { tokens: { [SECRET]: { input: 1 } } } }, /model names/],
    ['update_tasks', { agent_id: [SECRET] }, /'agent_id' must be a string/],
  ];
  for (const [tool, extra, pattern] of cases) {
    test(`${tool} ${Object.keys(extra)[0]}`, () => {
      const item =
        tool === 'create_tasks'
          ? { title: 't', description: 'd', ...extra }
          : { task_id: TID, ...extra };
      const listKey = tool === 'create_tasks' ? 'tasks' : 'updates';
      refuses(() => crypto().encryptArgs(tool, { [listKey]: [item] }), pattern);
    });
  }

  test('get_tasks ids that are not strings', () => {
    refuses(
      () => crypto().encryptArgs('get_tasks', { task_ids: [{ note: SECRET }] }),
      /'task_ids' must be a list of strings/,
    );
  });

  test('a real cost goes readable', () => {
    const cost = {
      amount: 1.25,
      currency: 'USD',
      estimated: false,
      tokens: { 'claude-x': { input: 10, output: 2 } },
      session_ids: ['s-1'],
    };
    const [sent] = crypto().encryptArgs('update_tasks', {
      updates: [{ task_id: TID, cost }],
    }).updates;
    assert.deepEqual(sent.cost, cost);
  });
});

describe('names in errors', () => {
  test('a key outside ASCII is escaped, like the Python port', () => {
    assert.throws(
      () => crypto().encryptArgs('update_tasks', { updates: [{ task_id: TID, 'a\u202eb😀': 1 }] }),
      (e) => e.message.includes('"a\\u202eb\\ud83d\\ude00"'),
    );
  });

  test('__proto__ as an argument or an item key is refused', () => {
    const arg = JSON.parse(`{"tasks": [], "__proto__": {"x": "${SECRET}"}}`);
    refuses(() => crypto().encryptArgs('create_tasks', arg), /"__proto__"/);
    const item = JSON.parse(`{"task_id": "${TID}", "__proto__": {"x": "${SECRET}"}}`);
    refuses(() => crypto().encryptArgs('update_tasks', { updates: [item] }), /"__proto__"/);
  });
});

describe('null on a create', () => {
  test('an unknown key set to null is dropped, not sent and not refused', () => {
    const [sent] = crypto().encryptArgs('create_tasks', {
      tasks: [{ title: 't', description: 'd', output: null, note: null, cost: null, status: null }],
    }).tasks;
    for (const k of ['output', 'note', 'cost', 'status']) assert.ok(!(k in sent), k);
  });

  test('on an update it is still refused', () => {
    refuses(
      () => crypto().encryptArgs('update_tasks', { updates: [{ task_id: TID, summary: null }] }),
      /"summary"/,
    );
  });
});

describe('unknown arguments are refused', () => {
  test('beside tasks', () => {
    refuses(
      () =>
        crypto().encryptArgs('create_tasks', {
          tasks: [{ title: 't', description: 'd' }],
          context: SECRET,
        }),
      /create_tasks: refused unknown argument "context" beside 'tasks'/,
    );
  });

  test('beside updates', () => {
    refuses(
      () =>
        crypto().encryptArgs('update_tasks', {
          updates: [{ task_id: TID, note: 'n' }],
          note: SECRET,
        }),
      /"note" beside 'updates'/,
    );
  });

  test('on a tool sent readable', () => {
    refuses(
      () => crypto().encryptArgs('list_tasks', { status: 'pending', query: SECRET }),
      /list_tasks: refused unknown argument "query"/,
    );
  });

  test('arguments that are not an object', () => {
    for (const args of [null, [], 'text']) {
      assert.throws(() => crypto().encryptArgs('get_quota', args), ClientCryptoError);
    }
  });
});

describe('tools outside the tables are refused', () => {
  test('a tool the client does not know', () => {
    refuses(
      () => crypto().encryptArgs('summarize_tasks', { text: SECRET }),
      /Refused the tool "summarize_tasks"/,
    );
  });

  for (const tool of REFUSED_TOOLS) {
    test(`${tool} always`, () => {
      refuses(
        () => crypto().encryptArgs(tool, { goal: SECRET, query: SECRET }),
        new RegExp(`${tool} isn't available with client-side encryption`),
      );
    });
  }

  test('a name inherited from Object is not taken for a tool', () => {
    refuses(() => crypto().encryptArgs('toString', { x: SECRET }), /Refused the tool/);
    refuses(() => crypto().encryptArgs('__proto__', { x: SECRET }), /Refused the tool/);
  });
});

describe('what is meant to go readable still does', () => {
  test('every readable tool with all its arguments', () => {
    for (const [tool, allowed] of Object.entries(PLAIN_TOOLS)) {
      const args = Object.fromEntries(allowed.map((k) => [k, k === 'task_ids' ? [TID] : 'v']));
      assert.deepEqual(crypto().encryptArgs(tool, args), args, tool);
      assert.deepEqual(crypto().encryptArgs(tool, {}), {}, tool);
    }
  });

  test('every readable field of a new task, and its text encrypted', () => {
    const item = {
      task_id: TID,
      ref: 'a',
      parent_task_id: '44444444-0000-4000-8000-000000000004',
      assignee: 'self',
      priority: 2,
      tags: ['x'],
      project: 'apollo',
      blocked_by: ['ref:b'],
      title: SECRET,
      description: SECRET,
      metadata: { k: SECRET },
    };
    const [sent] = crypto().encryptArgs('create_tasks', { tasks: [item] }).tasks;
    for (const k of [
      'task_id',
      'ref',
      'parent_task_id',
      'assignee',
      'priority',
      'tags',
      'project',
    ]) {
      assert.deepEqual(sent[k], item[k], k);
    }
    assert.deepEqual(sent.blocked_by, ['ref:b']);
    for (const k of ['title', 'description', 'metadata']) assert.ok(isEncMarker(sent[k]), k);
    assert.ok(!JSON.stringify(sent).includes(SECRET));
  });

  test('a project on an update goes readable, and an empty one too (it clears it)', () => {
    const [moved, cleared] = crypto().encryptArgs('update_tasks', {
      updates: [
        { task_id: TID, project: 'apollo', note: SECRET },
        { task_id: TID, project: '' },
      ],
    }).updates;
    assert.equal(moved.project, 'apollo');
    assert.ok(isEncMarker(moved.note));
    assert.equal(cleared.project, '');
  });

  test('cost and agent_id on an update go readable', () => {
    const cost = { amount: 1.25, currency: 'USD', session_ids: ['s1'] };
    const [sent] = crypto().encryptArgs('update_tasks', {
      updates: [{ task_id: TID, status: 'completed', note: SECRET, cost, agent_id: 'a1' }],
    }).updates;
    assert.deepEqual(sent.cost, cost);
    assert.equal(sent.agent_id, 'a1');
    assert.ok(isEncMarker(sent.note));
  });
});

describe('through the proxy, a refusal sends nothing', () => {
  // A host calling the proxy, whose upstream only counts what reaches it.
  async function host(t, crypto) {
    const sent = [];
    const upstream = {
      getInstructions: () => undefined,
      callTool: async (params) => {
        sent.push(params);
        return { content: [{ type: 'text', text: '{}' }] };
      },
    };
    const [hostSide, proxySide] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'host', version: '0' });
    await buildServer(upstream, [], crypto).connect(proxySide);
    await client.connect(hostSide);
    t.after(() => client.close());
    return { client, sent };
  }

  const REFUSED = [
    ['create_tasks', { tasks: [{ title: 't', description: 'd', details: SECRET }] }],
    ['create_tasks', { tasks: [{ title: 't', description: 'd' }], extra: SECRET }],
    ['update_tasks', { updates: [{ task_id: TID, Note: SECRET }] }],
    ['plan_tasks', { goal: SECRET }],
    ['search_tasks', { query: SECRET }],
    ['brand_new_tool', { text: SECRET }],
    ['list_tasks', { status: 'pending', text: SECRET }],
  ];

  for (const [name, args] of REFUSED) {
    test(`${name} with ${Object.keys(args).join(', ')}`, async (t) => {
      const { client, sent } = await host(t, crypto());
      const result = await client.callTool({ name, arguments: args });
      assert.equal(result.isError, true);
      assert.ok(!JSON.stringify(result).includes(SECRET));
      assert.equal(sent.length, 0);
    });
  }

  test('a managed org (no crypto) sends all of them as before', async (t) => {
    const { client, sent } = await host(t, null);
    for (const [name, args] of REFUSED) {
      const result = await client.callTool({ name, arguments: args });
      assert.ok(!result.isError, name);
    }
    assert.equal(sent.length, REFUSED.length);
  });

  test('only the name and arguments are forwarded', async (t) => {
    const { client, sent } = await host(t, crypto());
    await client.callTool({
      name: 'get_quota',
      arguments: {},
      _meta: { progressToken: 'p1', note: SECRET },
    });
    assert.deepEqual(Object.keys(sent[0]).sort(), ['arguments', 'name']);
  });

  test('an allowed call still goes, encrypted', async (t) => {
    const { client, sent } = await host(t, crypto());
    await client.callTool({
      name: 'create_tasks',
      arguments: { tasks: [{ title: SECRET, description: SECRET, tags: ['x'] }] },
    });
    assert.equal(sent.length, 1);
    assert.ok(!JSON.stringify(sent[0]).includes(SECRET));
    assert.deepEqual(sent[0].arguments.tasks[0].tags, ['x']);
  });
});
