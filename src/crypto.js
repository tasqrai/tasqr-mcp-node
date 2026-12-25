import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { logEvent } from './logging.js';

const ENC_MARKER = '__tasqr_enc__';
const ENC_VERSION = 2;

// Tools whose args hold a list of task-like objects; each item is encrypted with the
// given field list. A single task is just a list of one. (Every task tool the server
// exposes is array-taking — there is no single-object encrypt table.)
export const ENCRYPT_LIST_TOOLS = {
  create_tasks: ['tasks', ['title', 'description', 'metadata']],
  update_tasks: ['updates', ['title', 'description', 'metadata', 'output', 'note']],
};

// The fields of an ENCRYPT_LIST_TOOLS item that go to the server as they are. The
// server needs each to store, route or count the work. An item key in neither this
// list nor the tool's encrypt list is refused, never sent (it could be anything,
// a typo of 'description' included).
export const PLAIN_ITEM_FIELDS = {
  create_tasks: [
    'task_id',
    'ref',
    'parent_task_id',
    'assignee',
    'priority',
    'tags',
    'project',
    'blocked_by',
  ],
  update_tasks: [
    'task_id',
    'status',
    'assignee',
    'priority',
    'tags',
    'project',
    'blocked_by',
    'cost',
    'agent_id',
  ],
};

// Every other tool an encrypting proxy will send, with the only arguments each may
// carry, all sent as they are: ids, filters, and tag, team and member settings the
// server has to read. A tool in no table is refused, so a tool the server adds stays
// unusable for encrypted orgs until a release says how to send it. That is the
// point: before 0.1.6 such a tool's arguments went out in plain text.
export const PLAIN_TOOLS = {
  get_tasks: ['task_ids'],
  list_tasks: [
    'assignee',
    'cursor',
    'full',
    'limit',
    'parent_task_id',
    'priority_max',
    'project',
    'status',
    'tags',
  ],
  claim_next_task: ['include_context', 'lease_seconds', 'project', 'tags'],
  get_quota: [],
  get_insights: [],
  list_runbooks: ['tags'],
  get_runbook: ['name', 'suggestion_id', 'version'],
  delete_runbook: ['base_version', 'name'],
  get_standup: ['cadence', 'period', 'scope'],
  list_projects: ['include_archived'],
  list_tags: [],
  create_tags: ['tags'],
  update_tags: ['tags'],
  delete_tags: ['names'],
  list_teams: [],
  get_team: ['name'],
  create_team: ['description', 'idp_only', 'name', 'tags'],
  update_team: ['description', 'idp_only', 'name', 'tags'],
  delete_team: ['name'],
  add_team_member: ['email', 'team'],
  remove_team_member: ['email', 'team'],
  list_members: [],
  update_member: ['email', 'profile_tags', 'role', 'seated'],
  get_profile: [],
  get_org_dek: [],
  put_org_dek: ['kms_key_id', 'wrapped_dek'],
  update_profile: ['profile_tags'],
  submit_feedback: ['message', 'type'],
};

// Tools refused outright for an encrypted org: each sends text that would leave
// unencrypted. search_tasks and plan_tasks carry task text (a query, a goal) the
// server can't use for such an org. create_runbook, update_runbook and
// suggest_runbook_change carry a runbook's topic and body: read-only runbooks for
// now, until bodies are encrypted.
export const REFUSED_TOOLS = [
  'create_runbook',
  'plan_tasks',
  'search_tasks',
  'suggest_runbook_change',
  'update_runbook',
];

// Names from the caller, bounded and escaped before they go into an error: an agent
// reads it. Never a value. Byte-identical to the Python port's json.dumps: 64 code
// points, then everything outside ASCII as \uXXXX (bidi overrides and zero-width
// characters included).
function names(keys) {
  const show = (k) =>
    JSON.stringify([...String(k)].slice(0, 64).join('')).replace(
      /[\u0080-\uffff]/g,
      (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'),
    );
  const shown = keys.slice(0, 5).map(show);
  const more = keys.length > 5 ? ` and ${keys.length - 5} more` : '';
  return shown.join(', ') + more;
}

// The readable item fields carry ids, enums, numbers and short names, never text, so
// a value of the wrong shape is refused here, before the server would refuse it
// having already received it: an agent that puts text in the wrong field must not
// have it sent readable. These mirror the server's own checks (task_write_field_error,
// plan_task_batch, task_cost.normalize_cost), only the shapes.
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STATUSES = [
  'pending',
  'in_progress',
  'blocked',
  'paused',
  'completed',
  'failed',
  'canceled',
  'feedback',
];
const COST_KEYS = ['amount', 'currency', 'estimated', 'tokens', 'session_ids'];
const TOKEN_KEYS = ['input', 'output', 'cache_write', 'cache_read'];
const MODEL_RE = /^[A-Za-z0-9._:/@[\]-]{1,128}$/;
const SESSION_RE = /^[A-Za-z0-9._-]{1,64}$/;

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isStrings = (v) => Array.isArray(v) && v.every((x) => typeof x === 'string');
const isInt = (v) => Number.isInteger(v);

function costShapeError(cost) {
  if (!isObject(cost)) return "'cost' must be an object";
  if (unknownKeys(cost, COST_KEYS).length) return `'cost' takes only ${COST_KEYS.join(', ')}`;
  if ('amount' in cost && typeof cost.amount !== 'number') return "'cost.amount' must be a number";
  if (
    'currency' in cost &&
    !(typeof cost.currency === 'string' && /^[A-Za-z]{3}$/.test(cost.currency))
  ) {
    return "'cost.currency' must be a three-letter code";
  }
  if ('estimated' in cost && typeof cost.estimated !== 'boolean') {
    return "'cost.estimated' must be true or false";
  }
  if ('tokens' in cost) {
    const ok =
      isObject(cost.tokens) &&
      Object.entries(cost.tokens).every(
        ([model, counts]) =>
          MODEL_RE.test(model) &&
          isObject(counts) &&
          !unknownKeys(counts, TOKEN_KEYS).length &&
          Object.values(counts).every(isInt),
      );
    if (!ok) return "'cost.tokens' must map model names to whole-number token counts";
  }
  if ('session_ids' in cost) {
    if (!isStrings(cost.session_ids) || !cost.session_ids.every((x) => SESSION_RE.test(x))) {
      return "'cost.session_ids' must be a list of session ids";
    }
  }
  return null;
}

function readableShapeError(field, value) {
  if (value == null) return null;
  switch (field) {
    case 'task_id':
    case 'parent_task_id':
      return typeof value === 'string' && UUID_RE.test(value)
        ? null
        : `'${field}' must be a canonical lowercase UUID`;
    case 'tags':
    case 'blocked_by':
      return isStrings(value) ? null : `'${field}' must be a list of strings`;
    case 'priority':
      return isInt(value) ? null : "'priority' must be a whole number";
    case 'status':
      return STATUSES.includes(value) ? null : `'status' must be one of ${STATUSES.join(', ')}`;
    case 'ref':
    case 'project':
    case 'assignee':
    case 'agent_id':
      return typeof value === 'string' ? null : `'${field}' must be a string`;
    case 'cost':
      return costShapeError(value);
    default:
      return null;
  }
}

function unknownKeys(obj, allowed) {
  return Object.keys(obj)
    .filter((k) => !allowed.includes(k))
    .sort();
}

const UPDATE_HINT =
  'Your organization encrypts task text on this machine, so tasqr-mcp sends only what it knows how to protect. If Tasqr has added it, update tasqr-mcp.';

// Tools whose responses need decryption. get_tasks and list_tasks both return a
// {tasks:[...]} envelope, handled by the tasks-list branch in decryptResult (which
// also covers history notes and dependency titles).
// Exported (like ENCRYPT_LIST_TOOLS) so tests can pin the exact contents against
// tests/fixtures/crypto_tool_tables.json — both lookups fail open, so a stale
// table is a silent-plaintext bug, not a test failure.
export const DECRYPT_TOOLS = new Set(['get_tasks', 'list_tasks', 'claim_next_task']);
export const TASK_DEC_FIELDS = ['title', 'description', 'metadata', 'output'];

/** A client-side crypto invariant was violated (not a GCM tag failure). */
export class ClientCryptoError extends Error {}

/**
 * The marker's version is not the one this client speaks.
 *
 * v2 is the only format ever published. v1 was a dead pre-release format;
 * nothing reads or writes it.
 */
export class UnsupportedCiphertextError extends ClientCryptoError {}

export function isEncMarker(value) {
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    return ENC_MARKER in value && 'n' in value && 'ct' in value;
  }
  if (typeof value !== 'string') return false;
  try {
    const obj = JSON.parse(value);
    return (
      typeof obj === 'object' && obj !== null && ENC_MARKER in obj && 'n' in obj && 'ct' in obj
    );
  } catch {
    return false;
  }
}

export class ClientCrypto {
  #dek;
  #orgId;

  constructor(dek, orgId) {
    if (!orgId) {
      throw new ClientCryptoError('org_id is required — the AAD binds every ciphertext to it');
    }
    if (dek?.length !== 32) {
      // createCipheriv would throw at the first encrypt anyway; fail here so a
      // malformed DEK is caught at init, identically to the Python port.
      throw new ClientCryptoError(`DEK must be 32 bytes (AES-256), got ${dek?.length}`);
    }
    this.#dek = dek; // Buffer (32 bytes)
    this.#orgId = orgId;
  }

  static async init(cfg, { _fetchDek } = {}) {
    const fetchOrGenerateDek = _fetchDek ?? (await import('./credentials.js')).fetchOrGenerateDek;
    const [dek, source, orgId] = await fetchOrGenerateDek(cfg);
    logEvent('dek_loaded', { source });
    return new ClientCrypto(dek, orgId);
  }

  /**
   * The associated data that binds a ciphertext to its slot.
   *
   * Must be reconstructible byte-for-byte at decrypt time: org_id comes from
   * /org/dek verbatim, task_id from the record the blob arrived in (for
   * dependency titles, the *blocker's* id), field is the fixed field name.
   */
  _aad(taskId, field) {
    return Buffer.from(`v${ENC_VERSION}|${this.#orgId}|${taskId}|${field}`, 'utf8');
  }

  _encryptStr(plaintext, taskId, field) {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.#dek, nonce);
    cipher.setAAD(this._aad(taskId, field));
    const ct = Buffer.concat([
      cipher.update(plaintext, 'utf8'),
      cipher.final(),
      cipher.getAuthTag(),
    ]);
    const marker = {
      [ENC_MARKER]: ENC_VERSION,
      n: nonce.toString('base64'),
      ct: ct.toString('base64'),
    };
    return JSON.stringify(marker);
  }

  _decryptStr(markerOrObj, taskId, field) {
    const markerStr =
      typeof markerOrObj === 'object' && markerOrObj !== null
        ? JSON.stringify(markerOrObj)
        : markerOrObj;
    const marker = JSON.parse(markerStr);
    const version = marker[ENC_MARKER];
    if (version !== ENC_VERSION) {
      throw new UnsupportedCiphertextError(
        `This value was encrypted with tasqr-mcp ciphertext format v${version}; ` +
          `this client only reads v${ENC_VERSION}. Upgrade tasqr-mcp on every ` +
          'machine in your org (v1 was a pre-release format that no released ' +
          'client reads or writes).',
      );
    }
    const nonce = Buffer.from(marker.n, 'base64');
    const ctWithTag = Buffer.from(marker.ct, 'base64');
    const authTag = ctWithTag.slice(ctWithTag.length - 16);
    const ct = ctWithTag.slice(0, ctWithTag.length - 16);
    const decipher = createDecipheriv('aes-256-gcm', this.#dek, nonce);
    decipher.setAAD(this._aad(taskId, field));
    decipher.setAuthTag(authTag);
    try {
      return decipher.update(ct) + decipher.final('utf8');
    } catch {
      // Node's GCM failure ("Unsupported state or unable to authenticate data")
      // names neither the field nor the task — and the rejection is meant to be
      // a *signal*, so say what actually happened.
      throw new ClientCryptoError(
        `Failed to authenticate the encrypted '${field}' of task ${taskId} — the ` +
          'ciphertext was moved, tampered with, or sealed for a different slot. ' +
          'Refusing to decrypt.',
      );
    }
  }

  _encryptFields(d, fields, taskId) {
    d = { ...d };
    const encrypted = [];
    for (const field of fields) {
      if (!(field in d) || d[field] == null) continue;
      const plaintext =
        field === 'metadata' || field === 'output' ? JSON.stringify(d[field]) : String(d[field]);
      const encStr = this._encryptStr(plaintext, taskId, field);
      d[field] = field === 'metadata' || field === 'output' ? JSON.parse(encStr) : encStr;
      encrypted.push(field);
    }
    return [d, encrypted];
  }

  /**
   * Return a copy of args with sensitive fields encrypted, or refuse the call.
   *
   * Fails closed: only the tools, arguments and item fields in the tables above are
   * sent. Anything else throws ClientCryptoError naming it (never its value), and the
   * proxy sends nothing.
   *
   * create_tasks items get a client-minted task_id (canonical UUID) if they don't
   * already carry one — the id must exist at encrypt time for the AAD to bind it,
   * so the proxy mints it and the server stores it as the task's primary key.
   * update_tasks items bind to the task_id they already carry.
   */
  encryptArgs(toolName, args) {
    if (args == null || typeof args !== 'object' || Array.isArray(args)) {
      throw new ClientCryptoError('Tool arguments must be an object.');
    }
    if (REFUSED_TOOLS.includes(toolName)) {
      throw new ClientCryptoError(
        `${toolName} isn't available with client-side encryption: it would send text ` +
          'to Tasqr unencrypted.',
      );
    }
    if (Object.hasOwn(PLAIN_TOOLS, toolName)) {
      const extra = unknownKeys(args, PLAIN_TOOLS[toolName]);
      if (extra.length) {
        throw new ClientCryptoError(
          `${toolName}: refused unknown argument${extra.length > 1 ? 's' : ''} ` +
            `${names(extra)}. Nothing was sent. ${UPDATE_HINT}`,
        );
      }
      if (toolName === 'get_tasks' && args.task_ids != null && !isStrings(args.task_ids)) {
        throw new ClientCryptoError(
          "get_tasks: 'task_ids' must be a list of strings. It would be sent unencrypted, so " +
            'nothing was sent.',
        );
      }
      return args;
    }
    if (!Object.hasOwn(ENCRYPT_LIST_TOOLS, toolName)) {
      throw new ClientCryptoError(
        `Refused the tool ${names([toolName])}: tasqr-mcp doesn't know it. Nothing was ` +
          `sent. ${UPDATE_HINT}`,
      );
    }
    const [listKey, fields] = ENCRYPT_LIST_TOOLS[toolName];
    const extraArgs = unknownKeys(args, [listKey]);
    if (extraArgs.length) {
      throw new ClientCryptoError(
        `${toolName}: refused unknown argument${extraArgs.length > 1 ? 's' : ''} ` +
          `${names(extraArgs)} beside '${listKey}'. Nothing was sent. ${UPDATE_HINT}`,
      );
    }
    const allowedItemKeys = [...fields, ...PLAIN_ITEM_FIELDS[toolName]];
    const items = args[listKey];
    // Refused, never passed through: anything this loop cannot read would leave the
    // machine unencrypted.
    if (!Array.isArray(items)) {
      throw new ClientCryptoError(`'${listKey}' must be a list of objects.`);
    }
    args = { ...args };
    const touched = new Set();
    args[listKey] = items.map((item, i) => {
      if (item == null || typeof item !== 'object' || Array.isArray(item)) {
        throw new ClientCryptoError(`${listKey}[${i}] must be an object.`);
      }
      item = { ...item };
      // Not in the encrypt list for a create, and the server ignores them. Checked
      // before the allow list below for the clearer message.
      if (toolName === 'create_tasks') {
        for (const field of ['output', 'note']) {
          if (item[field] != null) {
            throw new ClientCryptoError(
              `${listKey}[${i}]: '${field}' cannot be set on a new task.`,
            );
          }
        }
      }
      // A create the server ignores unknown keys on, so one set to null carries
      // nothing and is dropped rather than refused (an update refuses it either way).
      if (toolName === 'create_tasks') {
        for (const k of unknownKeys(item, allowedItemKeys)) if (item[k] == null) delete item[k];
      }
      const unknown = unknownKeys(item, allowedItemKeys);
      if (unknown.length) {
        throw new ClientCryptoError(
          `${listKey}[${i}]: refused unknown field${unknown.length > 1 ? 's' : ''} ` +
            `${names(unknown)}. Nothing was sent. Fields: ${[...allowedItemKeys].sort().join(', ')}. ` +
            UPDATE_HINT,
        );
      }
      for (const field of PLAIN_ITEM_FIELDS[toolName]) {
        const err = readableShapeError(field, item[field]);
        if (err) {
          throw new ClientCryptoError(
            `${listKey}[${i}]: ${err}. It would be sent unencrypted, so nothing was sent.`,
          );
        }
      }
      // The server rejects a non-object metadata/output, but it only ever sees our
      // ciphertext marker (always an object), so for a BYOK org the check has to
      // happen here or a string is silently accepted.
      for (const field of ['metadata', 'output']) {
        const value = fields.includes(field) ? item[field] : undefined;
        if (value != null && (typeof value !== 'object' || Array.isArray(value))) {
          throw new ClientCryptoError(`${listKey}[${i}]: '${field}' must be an object`);
        }
      }
      if (toolName === 'create_tasks' && !item.task_id) {
        item.task_id = randomUUID();
      }
      if (!item.task_id || typeof item.task_id !== 'string') {
        throw new ClientCryptoError(
          `${listKey}[${i}] has no task_id — cannot bind its ciphertext. ` +
            'Include the task_id in every update item.',
        );
      }
      const [encItem, encrypted] = this._encryptFields(item, fields, item.task_id);
      encrypted.forEach((f) => touched.add(f));
      return encItem;
    });
    if (touched.size) logEvent('encrypt', { tool: toolName, fields: [...touched].sort() });
    return args;
  }

  static #requireId(taskId, what) {
    if (!taskId || typeof taskId !== 'string') {
      throw new ClientCryptoError(
        `Response carries an encrypted ${what} but no task_id to rebuild its AAD from — ` +
          'refusing to guess.',
      );
    }
    return taskId;
  }

  /**
   * Decrypt encrypted fields in a task object. Safe to run on any object.
   *
   * AAD reconstruction: the task's own fields and its history notes were sealed
   * under the task's id; a dependency summary's title is the *blocker's*
   * ciphertext, sealed under the blocker's id (dep.task_id).
   */
  _decryptTask(task) {
    task = { ...task };
    const taskId = task.task_id;
    for (const field of TASK_DEC_FIELDS) {
      if (isEncMarker(task[field])) {
        const plain = this._decryptStr(task[field], ClientCrypto.#requireId(taskId, field), field);
        task[field] = field === 'metadata' || field === 'output' ? JSON.parse(plain) : plain;
      }
    }
    if (Array.isArray(task.history)) {
      task.history = task.history.map((ev) => {
        if (isEncMarker(ev.note)) {
          return {
            ...ev,
            note: this._decryptStr(ev.note, ClientCrypto.#requireId(taskId, 'note'), 'note'),
          };
        }
        return ev;
      });
    }
    if (Array.isArray(task.dependencies)) {
      task.dependencies = task.dependencies.map((dep) => {
        if (isEncMarker(dep.title)) {
          return {
            ...dep,
            title: this._decryptStr(
              dep.title,
              ClientCrypto.#requireId(dep.task_id, 'dependency title'),
              'title',
            ),
          };
        }
        return dep;
      });
    }
    return task;
  }

  _decryptPayload(data) {
    if (Array.isArray(data)) return data.map((t) => this._decryptTask(t));
    if (!data || typeof data !== 'object') return data;
    if (data.task && typeof data.task === 'object') {
      // claim_next_task: {"claimed": true, "task": {...}}
      return { ...data, task: this._decryptTask(data.task) };
    }
    if (Array.isArray(data.tasks)) {
      // list_tasks: {"tasks": [...], "count": N, "cursor": ...} and
      // get_tasks: {"tasks": [...], "count": N, "not_found": [...]}
      // (a single-id get_tasks task carries its history in that object).
      return { ...data, tasks: data.tasks.map((t) => this._decryptTask(t)) };
    }
    // Defensive fallback for a bare task object (no current tool returns one).
    return this._decryptTask(data);
  }

  /**
   * Decrypt a CallToolResult.
   *
   * Tools that declare an outputSchema return the payload TWICE — serialized JSON in
   * `content` and the same object in `structuredContent` (MCP spec: a tool returning
   * structured content SHOULD also return the serialized JSON in a TextContent block).
   * Both carry ciphertext, so both must be decrypted and left in agreement. Passing
   * structuredContent through untouched leaks ciphertext to any client that prefers
   * the structured channel — and the outputSchema still validates, because an
   * encrypted marker serialized into a string field is still a string.
   */
  decryptResult(toolName, result) {
    if (!DECRYPT_TOOLS.has(toolName)) return result;
    const out = { ...result };
    let touched = false;

    // Structured channel (already-decoded object — no JSON parsing needed).
    const structured = result?.structuredContent;
    if (structured && typeof structured === 'object') {
      out.structuredContent = this._decryptPayload(structured);
      touched = true;
    }

    // Text channel (serialized JSON). Leave non-text/unparseable content untouched.
    const item = result?.content?.[0];
    if (item?.type === 'text') {
      let data;
      try {
        data = JSON.parse(item.text);
      } catch {
        data = undefined;
      }
      if (data !== undefined) {
        out.content = [{ type: 'text', text: JSON.stringify(this._decryptPayload(data)) }];
        touched = true;
      }
    }

    if (!touched) return result;
    logEvent('decrypt', { tool: toolName, fields: TASK_DEC_FIELDS });
    return out;
  }
}
