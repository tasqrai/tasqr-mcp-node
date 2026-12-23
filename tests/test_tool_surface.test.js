// The crypto tables checked against the server's real tool surface.
//
// test_tool_tables pins Node to Python; it cannot see the server. This compares
// the tables with tests/fixtures/server_tool_surface.json, a byte-for-byte copy of
// services/mcp/tests/fixtures/tool_surface.json in the server repo, which that repo's
// test_tool_surface.py regenerates and pins against the deployed tools. So a server
// change fails there first; copying the new snapshot here then fails this test until
// the tables say how each new tool, argument or field is sent.
//
// An encrypting client refuses anything outside its tables, so drift here is an
// outage for encrypted orgs, not a leak. This test is what makes it a build failure
// instead. Mirrors tests/test_tool_surface.py in the Python port.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  ENCRYPT_LIST_TOOLS,
  PLAIN_ITEM_FIELDS,
  PLAIN_TOOLS,
  REFUSED_TOOLS,
} from '../src/crypto.js';

const { tools: server } = JSON.parse(
  readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), 'fixtures/server_tool_surface.json'),
    'utf8',
  ),
);

const sorted = (xs) => [...xs].sort();

describe('crypto tables cover the server tool surface exactly', () => {
  test('every server tool is in exactly one table, and no table names a missing tool', () => {
    const tables = [
      ...Object.keys(ENCRYPT_LIST_TOOLS),
      ...Object.keys(PLAIN_TOOLS),
      ...REFUSED_TOOLS,
    ];
    assert.equal(new Set(tables).size, tables.length, 'a tool is in more than one table');
    assert.deepEqual(sorted(tables), sorted(Object.keys(server)));
  });

  test('readable tools allow exactly the server arguments', () => {
    for (const [tool, allowed] of Object.entries(PLAIN_TOOLS)) {
      assert.deepEqual(sorted(allowed), server[tool].args, tool);
    }
  });

  test('encrypted tools take only their list argument', () => {
    for (const [tool, [listKey]] of Object.entries(ENCRYPT_LIST_TOOLS)) {
      assert.deepEqual(server[tool].args, [listKey], tool);
    }
  });

  test('every item field is encrypted or readable, never both, never neither', () => {
    for (const [tool, [, encrypted]] of Object.entries(ENCRYPT_LIST_TOOLS)) {
      const plain = PLAIN_ITEM_FIELDS[tool];
      const both = encrypted.filter((f) => plain.includes(f));
      assert.deepEqual(both, [], `${tool}: encrypted and readable`);
      assert.deepEqual(sorted([...encrypted, ...plain]), server[tool].item_fields, tool);
    }
    assert.deepEqual(
      sorted(Object.keys(PLAIN_ITEM_FIELDS)),
      sorted(Object.keys(ENCRYPT_LIST_TOOLS)),
    );
  });
});
