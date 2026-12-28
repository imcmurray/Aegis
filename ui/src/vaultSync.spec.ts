/**
 * Reading remote VaultSync state. Run with `npm run test:cbor`.
 *
 * The node API, `fetch` and `location` are fakes; nothing touches the network.
 */

import {
  ContractKey,
  GetRequest,
  StateUpdate,
  UpdateData,
  UpdateDataType,
  UpdateRequest,
} from "@freenetorg/freenet-stdlib";
import { leadingCborItem, MAX_SYNC_STATE } from "./leadingCborItem";
import {
  contractInstanceId,
  freenetVaultSyncRoundTrip,
  getRemoteVaultSyncStateFound,
  instanceIdB58,
  isContractNotFound,
  loadVaultSyncHistory,
} from "./vaultSync";
import type { FreenetContractApi } from "./vaultSync";
import { parseVaultSyncHistory } from "./vaultSyncHistory";

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(`assert failed: ${msg}`);
}

function same(actual: unknown, expected: unknown, msg: string): void {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  assert(a === e, `${msg}: expected ${e}, got ${a}`);
}

type Proc = { exit(c: number): void };
const proc = (globalThis as unknown as { process: Proc }).process;

const NOT_VALID = "remote sync state is not valid CBOR";
const TOO_LARGE = "remote sync state is larger than the size limit";

function thrown(fn: () => unknown, message: string, label: string): void {
  try {
    fn();
  } catch (e) {
    assert(e instanceof Error, `${label}: not an Error`);
    same(e.message, message, label);
    return;
  }
  assert(false, `${label}: did not throw`);
}

/** `item`, alone and with trailing bytes, gives back exactly `item`. */
function exact(item: number[], label: string): void {
  // Junk, a second item, and a lone break.
  for (const tail of [[], [0x1c, 0xff, 0x00], item, [0xff]]) {
    const input = item.concat(tail);
    same(Array.from(leadingCborItem(input)), item, `${label} (number[])`);
    same(
      Array.from(leadingCborItem(new Uint8Array(input))),
      item,
      `${label} (Uint8Array)`,
    );
  }
}

const zeros = (n: number): number[] => new Array<number>(n).fill(0);
const nested = (head: number, depth: number): number[] =>
  new Array<number>(depth).fill(head).concat(0);

/* ---------- leadingCborItem ---------- */

function returns_the_item_and_drops_what_follows(): void {
  const item = [0xa1, 0x61, 0x61, 0x82, 0x01, 0x02];
  exact(item, "map");
  same(Array.from(leadingCborItem([])), [], "empty number[]");
  same(Array.from(leadingCborItem(new Uint8Array(0))), [], "empty Uint8Array");

  const input = new Uint8Array(item.concat(9, 9));
  const out = leadingCborItem(input);
  input[0] = 0;
  same(out[0], 0xa1, "result is a copy");

  const long = new Uint8Array(MAX_SYNC_STATE + 100).fill(0xff);
  long.set(item);
  same(Array.from(leadingCborItem(long)), item, "tail past the size limit");
  same(MAX_SYNC_STATE, 16 * 1024 * 1024, "limit value");
}

function finds_the_end_of_every_kind_of_item(): void {
  const cases: [string, number[]][] = [
    ["uint inline", [0x17]],
    ["uint 1", [0x18, 0xff]],
    ["uint 2", [0x19, 0xff, 0xff]],
    ["uint 4", [0x1a, 0xff, 0xff, 0xff, 0xff]],
    ["uint 8", [0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]],
    ["negative", [0x38, 0x80]],
    ["bytes inline", [0x43, 0xff, 0xff, 0xff]],
    ["bytes len1", [0x58, 30, ...zeros(30)]],
    ["bytes len2", [0x59, 0x01, 0x2c, ...zeros(300)]],
    ["bytes len4", [0x5a, 0x00, 0x01, 0x11, 0x70, ...zeros(70_000)]],
    ["bytes len8", [0x5b, 0, 0, 0, 0, 0, 0, 0, 2, 0xff, 0xff]],
    ["text len1", [0x78, 24, ...zeros(24)]],
    ["text len2", [0x79, 0x00, 0x02, 0x61, 0x62]],
    ["text len4", [0x7a, 0, 0, 0, 1, 0x61]],
    ["empty array", [0x80]],
    ["empty map", [0xa0]],
    ["nested", [0x82, 0xa2, 0x01, 0x81, 0x80, 0x02, 0xa0, 0x81, 0x41, 0x80]],
    ["array len1", [0x98, 2, 0x01, 0x02]],
    ["map len2", [0xb9, 0x00, 0x01, 0x01, 0x02]],
    ["tag", [0xc1, 0x1a, 1, 2, 3, 4]],
    ["tags on an array", [0xd8, 0x20, 0xd9, 0xd9, 0xf7, 0x82, 0x00, 0x00]],
    ["tag in array", [0x82, 0xc1, 0x00, 0x00]],
    ["false", [0xf4]],
    ["null", [0xf6]],
    ["simple", [0xf8, 0xff]],
    ["half float", [0xf9, 0x3c, 0x00]],
    ["float", [0xfa, 0xff, 0xff, 0xff, 0xff]],
    ["double", [0xfb, 0, 0, 0, 0, 0, 0, 0, 0]],
    ["indefinite bytes", [0x5f, 0x42, 0xff, 0xff, 0x41, 0x00, 0xff]],
    ["indefinite text", [0x7f, 0x61, 0x61, 0x78, 0x01, 0x62, 0xff]],
    ["empty indefinite string", [0x5f, 0xff]],
    ["indefinite array", [0x9f, 0x01, 0x9f, 0xff, 0x82, 0x02, 0x03, 0xff]],
    ["indefinite map", [0xbf, 0x61, 0x61, 0x9f, 0xff, 0x01, 0xbf, 0xff, 0xff]],
    ["indefinite in definite", [0x82, 0x9f, 0x00, 0xff, 0x00]],
    ["tag on indefinite", [0xc1, 0x9f, 0xff]],
    ["256 levels", nested(0x81, 256)],
    ["256 tags", nested(0xc1, 256)],
  ];
  for (const [label, item] of cases) exact(item, label);
}

function item_may_be_exactly_max_bytes_and_no_larger(): void {
  const item = [0x44, 1, 2, 3, 4]; // 5 bytes
  for (const input of [item, item.concat(0, 0, 0)]) {
    same(Array.from(leadingCborItem(input, 5)), item, "exactly max");
    thrown(() => leadingCborItem(input, 4), TOO_LARGE, "max + 1");
  }
  thrown(() => leadingCborItem([0x82, 0x00, 0x00], 2), TOO_LARGE, "array");
  thrown(() => leadingCborItem([0x19, 0x00, 0x00], 2), TOO_LARGE, "argument");
  thrown(() => leadingCborItem([0x9f, 0x00, 0xff], 2), TOO_LARGE, "indefinite");
  thrown(() => leadingCborItem([0x5f, 0x41, 0, 0xff], 3), TOO_LARGE, "chunked");

  // At the real limit: a byte string that fills it, then one byte more.
  const make = (total: number): Uint8Array => {
    const buf = new Uint8Array(total + 10);
    const n = total - 5;
    buf.set([0x5a, n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
    return buf;
  };
  same(leadingCborItem(make(MAX_SYNC_STATE)).length, MAX_SYNC_STATE, "16 MiB");
  thrown(
    () => leadingCborItem(make(MAX_SYNC_STATE + 1)),
    TOO_LARGE,
    "16 MiB + 1",
  );
}

function malformed_or_incomplete_items_throw(): void {
  const cases: [string, number[]][] = [
    ["lone break", [0xff]],
    ["break in definite array", [0x81, 0xff]],
    ["break in definite map", [0xa1, 0x00, 0xff]],
    ["break after tag", [0xc1, 0xff]],
    ["break after tag in indefinite array", [0x9f, 0xc1, 0xff]],
    ["break in definite array inside indefinite", [0x9f, 0x81, 0xff]],
    ["indefinite map, key without value", [0xbf, 0x01, 0xff]],
    ["indefinite uint", [0x1f]],
    ["indefinite negative", [0x3f]],
    ["indefinite tag", [0xdf, 0x00]],
    ["chunk of another type", [0x5f, 0x61, 0x61, 0xff]],
    ["text chunk of another type", [0x7f, 0x41, 0x00, 0xff]],
    ["non-string chunk", [0x5f, 0x00, 0xff]],
    ["indefinite chunk", [0x5f, 0x5f, 0xff, 0xff]],
    ["truncated argument", [0x19, 0x00]],
    ["truncated string", [0x43, 0x00]],
    ["truncated array", [0x82, 0x00]],
    ["truncated map", [0xa1, 0x00]],
    ["truncated tag", [0xc1]],
    ["truncated chunked string", [0x5f, 0x41, 0x00]],
    ["unterminated indefinite array", [0x9f, 0x00]],
    ["8-byte string length", [0x5b, 0, 0, 0, 1, 0, 0, 0, 0, 0]],
    ["huge string length", [0x7b, 255, 255, 255, 255, 255, 255, 255, 255]],
    ["huge array length", [0x9b, 255, 255, 255, 255, 255, 255, 255, 255]],
    ["huge map length", [0xbb, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0]],
    ["257 levels", nested(0x81, 257)],
    ["257 tags", nested(0xc1, 257)],
    ["257 indefinite", new Array<number>(257).fill(0x9f)],
    ["very deep", nested(0x81, 2_000_000)],
  ];
  for (const info of [28, 29, 30]) {
    for (let major = 0; major < 8; major++) {
      const head = (major << 5) | info;
      cases.push([`additional info ${head}`, [head, ...zeros(16)]]);
    }
    cases.push([`chunk info ${info}`, [0x5f, 0x40 | info, 0xff]]);
  }
  for (const [label, input] of cases) {
    thrown(() => leadingCborItem(input), NOT_VALID, label);
    thrown(() => leadingCborItem(new Uint8Array(input)), NOT_VALID, label);
  }
  // Malformed within the first `max` bytes of a longer input.
  thrown(() => leadingCborItem([0x1c, 0, 0, 0], 2), NOT_VALID, "long input");
}

/* ---------- client ---------- */

(globalThis as unknown as { location: { href: string } }).location = {
  href: "http://localhost/",
};
(globalThis as unknown as { fetch: unknown }).fetch = async (url: string) => ({
  ok: true,
  status: 200,
  json: async () =>
    url.endsWith("aegis_vault_sync.history.json")
      ? []
      : {
          code_hash_bytes: new Array<number>(32).fill(7),
          code_hash_b58: "x",
        },
  arrayBuffer: async () => new Uint8Array([0, 97, 115, 109]).buffer,
  url,
});

const ITEM = [0xa1, 0x61, 0x61, 0x01];
const PARAMS = [0xa0];
const CLEAN = [0xa1, 0x61, 0x62, 0x02];

type Calls = { get: number; put: unknown[]; update: unknown[] };

function fakeApi(
  get: () => Promise<{ state?: number[] | Uint8Array }>,
): { api: FreenetContractApi; calls: Calls } {
  const calls: Calls = { get: 0, put: [], update: [] };
  const api: FreenetContractApi = {
    get: () => {
      calls.get++;
      return get();
    },
    put: async (r) => {
      calls.put.push(r);
    },
    update: async (r) => {
      calls.update.push(r);
    },
  };
  return { api, calls };
}

async function rejects(p: Promise<unknown>, message: string): Promise<void> {
  try {
    await p;
  } catch (e) {
    assert(e instanceof Error, "not an Error");
    same(e.message, message, "rejection");
    return;
  }
  assert(false, "did not reject");
}

async function get_returns_only_the_leading_item(): Promise<void> {
  const params = new Uint8Array(PARAMS);
  for (const state of [ITEM.concat(9, 9, 9), new Uint8Array(ITEM.concat(9))]) {
    const { api } = fakeApi(async () => ({ state }));
    const r = await getRemoteVaultSyncStateFound(api, params);
    same([Array.from(r.state), r.found], [ITEM, true], "item + tail");
  }
  for (const resp of [{}, { state: [] }]) {
    const { api } = fakeApi(async () => resp);
    const r = await getRemoteVaultSyncStateFound(api, params);
    same([r.state.length, r.found], [0, true], "no state");
  }
  const bad = fakeApi(async () => ({ state: [0x82, 0x00] }));
  await rejects(getRemoteVaultSyncStateFound(bad.api, params), NOT_VALID);

  const miss = fakeApi(async () => {
    throw new Error("not found");
  });
  const r = await getRemoteVaultSyncStateFound(miss.api, params);
  same([r.state.length, r.found], [0, false], "failed get");
}

/** The bytes carried by an UpdateRequest holding a StateUpdate. */
function updateState(req: unknown): number[] {
  const u = req as { data: { updateData: { state: number[] } } };
  return Array.from(u.data.updateData.state);
}

async function round_trip_merges_the_item_and_updates(): Promise<void> {
  for (const action of ["merged", "up_to_date"]) {
    const { api, calls } = fakeApi(async () => ({
      state: ITEM.concat(0xff, 0x00),
    }));
    const seen: number[][] = [];
    await freenetVaultSyncRoundTrip(api, async (remote) => {
      seen.push(Array.from(remote));
      return {
        type: "synced",
        action: seen.length === 1 ? "up_to_date" : action,
        detail: "d",
        remote_revisions: 1,
        contract_state: CLEAN,
        sync_params: PARAMS,
        owner_verifying_key: zeros(32),
      };
    });
    same(seen, [[], ITEM], `${action}: syncFn input`);
    same([calls.put.length, calls.update.length], [0, 1], `${action}: publish`);
    same(updateState(calls.update[0]), CLEAN, `${action}: published bytes`);
  }
}

async function round_trip_with_unreadable_state_publishes_nothing(): Promise<void> {
  const { api, calls } = fakeApi(async () => ({ state: [0x82, 0x00] }));
  let synced = 0;
  await rejects(
    freenetVaultSyncRoundTrip(api, async () => {
      synced++;
      return {
        type: "synced",
        action: "pushed",
        detail: "d",
        remote_revisions: 1,
        contract_state: CLEAN,
        sync_params: PARAMS,
        owner_verifying_key: zeros(32),
      };
    }),
    NOT_VALID,
  );
  same([synced, calls.put.length, calls.update.length], [1, 0, 0], "no publish");
}

/* ---------- history: files, parser, loader ---------- */

const HASH_NOW = new Uint8Array(32).fill(7); // what the fake hash file answers
const HASH_NEWER = new Uint8Array(32).fill(8);
const HASH_OLDER = new Uint8Array(32).fill(9);
const PREFIX = "vault-sync history: ";

const entry = (version: string, hash: Uint8Array): unknown => ({
  version,
  code_hash_b58: instanceIdB58(hash),
});
/** Newest first. */
const HISTORY = [entry("2.1.0", HASH_NEWER), entry("2.0.0", HASH_OLDER)];
const ONE = [entry("2.1.0", HASH_NEWER)];

const address = (codeHash: Uint8Array): string =>
  instanceIdB58(contractInstanceId(codeHash, new Uint8Array(PARAMS)));
const NOW = address(HASH_NOW);
const NEWER = address(HASH_NEWER);
const OLDER = address(HASH_OLDER);

async function committed_history_is_staged_and_valid(): Promise<void> {
  const spec: string = "node:fs";
  const fs = (await import(/* @vite-ignore */ spec)) as {
    readFileSync(p: URL, enc: "utf8"): string;
  };
  const read = (rel: string): string =>
    fs.readFileSync(new URL(rel, import.meta.url), "utf8");
  const source = read("../../contracts/vault-sync/history.json");
  same(read("../public/aegis_vault_sync.history.json"), source, "identical copy");
  const hash = JSON.parse(read("../public/aegis_vault_sync.hash.json")) as {
    code_hash_bytes: number[];
  };
  const json = JSON.parse(source) as unknown[];
  const parsed = parseVaultSyncHistory(json, new Uint8Array(hash.code_hash_bytes));
  same(parsed.length, json.length, "no entry dropped");
}

function parser_returns_hashes_in_file_order(): void {
  same(parseVaultSyncHistory([], HASH_NOW), [], "empty");
  const extra = { ...(HISTORY[0] as object), note: "ignored" };
  const out = parseVaultSyncHistory([extra, HISTORY[1]], HASH_NOW);
  same(
    out.map((e) => [e.version, Array.from(e.codeHash)]),
    [
      ["2.1.0", Array.from(HASH_NEWER)],
      ["2.0.0", Array.from(HASH_OLDER)],
    ],
    "entries",
  );
}

function parser_throws_on_every_problem(): void {
  const good = HISTORY[0];
  const b58 = instanceIdB58(HASH_OLDER);
  const bad: [string, unknown, number | null][] = [
    ["object", {}, null],
    ["null", null, null],
    ["string", "[]", null],
    ["number entry", [good, 1], 1],
    ["null entry", [null], 0],
    ["array entry", [good, []], 1],
    ["string entry", ["x"], 0],
    ["no version", [good, { code_hash_b58: b58 }], 1],
    ["empty version", [{ version: "", code_hash_b58: b58 }], 0],
    ["numeric version", [{ version: 2, code_hash_b58: b58 }], 0],
    ["no hash", [good, { version: "1" }], 1],
    ["numeric hash", [{ version: "1", code_hash_b58: 5 }], 0],
    ["not base58", [good, { version: "1", code_hash_b58: "0OIl" }], 1],
    ["empty hash", [{ version: "1", code_hash_b58: "" }], 0],
    ["31 bytes", [entry("1", new Uint8Array(31).fill(3))], 0],
    ["33 bytes", [good, entry("1", new Uint8Array(33).fill(3))], 1],
    ["repeated hash", [good, HISTORY[1], entry("1", HASH_NEWER)], 2],
    ["current hash", [good, entry("1", HASH_NOW)], 1],
  ];
  for (const [label, json, index] of bad) {
    let message: string | null = null;
    try {
      parseVaultSyncHistory(json, HASH_NOW);
    } catch (e) {
      assert(e instanceof Error, `${label}: not an Error`);
      message = e.message;
    }
    assert(message !== null, `${label}: did not throw`);
    assert(message.startsWith(PREFIX), `${label}: prefix in "${message}"`);
    assert(message.length > PREFIX.length, `${label}: names the problem`);
    if (index !== null) {
      assert(
        new RegExp(`\\b${index}\\b`).test(message.slice(PREFIX.length)),
        `${label}: entry index ${index} in "${message}"`,
      );
    }
  }
}

const globals = globalThis as unknown as {
  fetch: (url: string) => Promise<unknown>;
};

/** Run `fn` with another answer for the history file only. */
async function withHistoryFile(
  answer: () => Promise<unknown>,
  fn: () => Promise<void>,
): Promise<void> {
  const before = globals.fetch;
  globals.fetch = (url) =>
    url.endsWith("aegis_vault_sync.history.json") ? answer() : before(url);
  try {
    await fn();
  } finally {
    globals.fetch = before;
  }
}

const file = (json: unknown) => async (): Promise<unknown> => ({
  ok: true,
  status: 200,
  json: async () => json,
});

const BROKEN_FILES: [string, () => Promise<unknown>][] = [
  [
    "fetch failure",
    async () => {
      throw new TypeError("Failed to fetch");
    },
  ],
  ["not ok", async () => ({ ok: false, status: 404, json: async () => [] })],
  [
    "not JSON",
    async () => ({
      ok: true,
      status: 200,
      json: async () => JSON.parse("<html>") as unknown,
    }),
  ],
  ["not an array", file({})],
];

async function loader_rejects_with_the_prefix_and_is_not_cached(): Promise<void> {
  for (const [label, answer] of BROKEN_FILES) {
    await withHistoryFile(answer, async () => {
      const message = await loadVaultSyncHistory(HASH_NOW).then(
        () => null,
        (e: unknown) => (e as Error).message,
      );
      assert(message?.startsWith(PREFIX), `${label}: got ${message}`);
    });
  }
  for (const [json, length] of [[HISTORY, 2], [[], 0], [ONE, 1]] as const) {
    await withHistoryFile(file(json), async () => {
      same((await loadVaultSyncHistory(HASH_NOW)).length, length, "fresh load");
    });
  }
}

function only_the_missing_contract_error_is_not_found(): void {
  // What freenet-stdlib 0.4.0 rejects a Get with on a NotFound response.
  same(isContractNotFound(new Error("Contract not found")), true, "missing");
  for (const e of [
    new Error("Request timeout"),
    new Error("get missing"),
    new Error("boom"),
    new Error("WebSocket closed"),
    undefined,
    null,
    {},
  ]) {
    same(isContractNotFound(e), false, String(e));
  }
}

/* ---------- round trip against an in-memory node ---------- */

type Kind = "get" | "put" | "update";
type Op = { kind: Kind; addr: string; code: number[]; state?: number[] };
type Hook = (op: Op) => void | Promise<void>;
type ReqKey = { instance: { data: number[] }; code: number[] };

/** States are CBOR arrays of integers below 24, at most 23 of them. */
const cborSet = (items: Iterable<number>): number[] => {
  const all = [...new Set(items)].sort((a, b) => a - b);
  return [0x80 + all.length, ...all];
};
const union = (a: number[], b: number[]): number[] =>
  cborSet([...a.slice(1), ...b.slice(1)]);

function fakeNode(initial: [string, number[]][] = []) {
  const store = new Map<string, number[]>(initial);
  const ops: Op[] = [];
  const node = {
    store,
    ops,
    /** Runs before the node acts; may throw or wait. */
    hook: (() => {}) as Hook,
    api: {} as FreenetContractApi,
    /** "kind addr" for every request, in order. */
    log: (): string[] => ops.map((o) => `${o.kind} ${o.addr}`),
    sent: (kind: Kind): Op[] => ops.filter((o) => o.kind === kind),
  };
  const run = async (kind: Kind, key: ReqKey, state?: number[]): Promise<void> => {
    const op: Op = {
      kind,
      addr: instanceIdB58(new Uint8Array(key.instance.data)),
      code: Array.from(key.code),
      state,
    };
    ops.push(op);
    await node.hook(op);
  };
  node.api = {
    get: async (r) => {
      const { key } = r as { key: ReqKey };
      await run("get", key);
      const held = store.get(instanceIdB58(new Uint8Array(key.instance.data)));
      if (!held) throw new Error("Contract not found");
      return { state: held.slice() };
    },
    put: async (r) => {
      const q = r as {
        container: { contract: { key: ReqKey } };
        wrappedState: number[];
      };
      const key = q.container.contract.key;
      await run("put", key, Array.from(q.wrappedState));
      store.set(
        instanceIdB58(new Uint8Array(key.instance.data)),
        Array.from(q.wrappedState),
      );
    },
    update: async (r) => {
      const { key } = r as { key: ReqKey };
      const state = updateState(r);
      await run("update", key, state);
      const addr = instanceIdB58(new Uint8Array(key.instance.data));
      const held = store.get(addr);
      if (!held) throw new Error("update of an unknown contract");
      store.set(addr, union(held, state));
    },
  };
  return node;
}

const failOn =
  (kind: Kind, addr: string, message: string): Hook =>
  (op) => {
    if (op.kind === kind && op.addr === addr) throw new Error(message);
  };

type Answer = Awaited<
  ReturnType<Parameters<typeof freenetVaultSyncRoundTrip>[1]>
>;

/** Call n (probe = 0) answers state [n], unless `over` says otherwise. */
function scripted(over: (n: number) => Partial<Answer> | Error = () => ({})) {
  const seen: number[][] = [];
  const fn = async (remote: Uint8Array): Promise<Answer> => {
    const n = seen.length;
    seen.push(Array.from(remote));
    const o = over(n);
    if (o instanceof Error) throw o;
    return {
      type: "synced",
      action: "merged",
      detail: `d${n}`,
      remote_revisions: n,
      contract_state: cborSet([n]),
      sync_params: PARAMS,
      owner_verifying_key: zeros(32),
      ...o,
    };
  };
  return { fn, seen };
}

/** A round trip with the client's console.log output collected, not printed. */
async function sync(
  api: FreenetContractApi,
  syncFn: (remote: Uint8Array) => Promise<Answer>,
  history: unknown,
  logs: string[] = [],
): Promise<string> {
  const log = console.log;
  console.log = (...args: unknown[]) => {
    logs.push(args.map(String).join(" "));
  };
  try {
    return await freenetVaultSyncRoundTrip(api, syncFn, { history });
  } finally {
    console.log = log;
  }
}

const UNREAD = " · an older copy of this vault was not read";
const BEHIND = " · devices on earlier app versions do not have these changes yet";
const PENDING = " (stored on this node; network still confirming)";

const summary = (
  action: string,
  detail: string,
  rev: number,
  mesh: "put" | "update",
): string =>
  `${action}: ${detail} (${rev} rev) · mesh ${mesh} · owner 00000000… · id ${NOW.slice(0, 10)}…`;

const A = cborSet([10]);
const B = cborSet([11]);
const C = cborSet([12]);
const threeCopies = (): [string, number[]][] => [
  [NOW, C],
  [NEWER, A],
  [OLDER, B],
];

async function malformed_history_sends_no_node_request(): Promise<void> {
  for (const bad of [{}, null, [{}], [entry("1", HASH_NOW)]]) {
    const node = fakeNode(threeCopies());
    const s = scripted();
    const message = await sync(node.api, s.fn, bad).then(
      () => null,
      (e: unknown) => (e as Error).message,
    );
    assert(message?.startsWith(PREFIX), `opts.history: got ${message}`);
    same([node.ops.length, s.seen.length], [0, 1], "only the probe");
  }
  for (const [label, answer] of BROKEN_FILES) {
    await withHistoryFile(answer, async () => {
      const node = fakeNode(threeCopies());
      const message = await sync(node.api, scripted().fn, undefined).then(
        () => null,
        (e: unknown) => (e as Error).message,
      );
      assert(message?.startsWith(PREFIX), `${label}: got ${message}`);
      same(node.ops.length, 0, `${label}: node requests`);
    });
  }
  // No owner key: returns before the history is looked at.
  const node = fakeNode();
  const s = scripted(() => ({ owner_verifying_key: [] }));
  const out = await sync(node.api, s.fn, {});
  assert(out.endsWith("no owner key for mesh"), out);
  same(node.ops.length, 0, "no owner key: node requests");
}

async function default_history_is_the_staged_file(): Promise<void> {
  await withHistoryFile(file(ONE), async () => {
    const node = fakeNode([[NEWER, A]]);
    await sync(node.api, scripted().fn, undefined);
    same(node.sent("update").map((o) => o.addr), [NEWER], "earlier updated");
  });
}

async function empty_history_with_a_contract_is_unchanged(): Promise<void> {
  const node = fakeNode([[NOW, C]]);
  const s = scripted();
  const out = await sync(node.api, s.fn, []);
  same(node.log(), [`get ${NOW}`, `update ${NOW}`], "requests");
  same(node.ops[1]!.state, cborSet([1]), "published bytes");
  same(s.seen, [[], C], "syncFn input");
  same(out, summary("merged", "d1", 1, "update"), "summary");
}

async function empty_history_without_a_contract_is_unchanged(): Promise<void> {
  const node = fakeNode();
  const s = scripted();
  const out = await sync(node.api, s.fn, []);
  same(node.log(), [`get ${NOW}`, `put ${NOW}`], "requests");
  same(s.seen, [[]], "syncFn input");
  same(out, summary("merged", "d0", 0, "put"), "summary");

  const slow = fakeNode();
  slow.hook = (op) => {
    if (op.kind !== "put") return;
    slow.store.set(op.addr, op.state!);
    throw new Error("Request timeout");
  };
  same(
    await sync(slow.api, scripted().fn, []),
    summary("merged", "d0", 0, "put").replace("mesh put", `mesh put${PENDING}`),
    "timeout, state held",
  );
  same(slow.log(), [`get ${NOW}`, `put ${NOW}`, `get ${NOW}`], "read back");
}

async function all_gets_are_sent_before_any_is_answered(): Promise<void> {
  const node = fakeNode(threeCopies());
  let release = (): void => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  node.hook = (op) => (op.kind === "get" ? gate : undefined);
  const s = scripted();
  const done = sync(node.api, s.fn, HISTORY);
  const deadline = Date.now() + 10_000;
  while (node.ops.length < 3 && Date.now() < deadline) {
    await new Promise<void>((resolve) => setTimeout(resolve, 5));
  }
  const sent = node.log().sort();
  const calls = s.seen.length;
  release();
  await done;
  same(sent, [`get ${NOW}`, `get ${NEWER}`, `get ${OLDER}`].sort(), "Gets");
  same(calls, 1, "nothing merged before the answers");
  const code = (addr: string): number[] =>
    node.ops.find((o) => o.addr === addr)!.code;
  same(code(NOW), Array.from(HASH_NOW), "current key");
  same(code(NEWER), Array.from(HASH_NEWER), "newer key");
  same(code(OLDER), Array.from(HASH_OLDER), "older key");
}

async function merges_earlier_then_current_and_publishes_in_order(): Promise<void> {
  const node = fakeNode(threeCopies());
  const s = scripted();
  const out = await sync(node.api, s.fn, HISTORY);
  same(s.seen, [[], A, B, C], "syncFn order");
  const published = node.ops.filter((o) => o.kind !== "get");
  same(
    published.map((o) => `${o.kind} ${o.addr}`),
    [`update ${NOW}`, `update ${NEWER}`, `update ${OLDER}`],
    "publish order",
  );
  for (const o of published) same(o.state, cborSet([3]), "published bytes");
  same(published[1]!.code, Array.from(HASH_NEWER), "newer update key");
  same(published[2]!.code, Array.from(HASH_OLDER), "older update key");
  same(out, summary("merged", "d3", 3, "update"), "summary");
}

async function earlier_state_is_put_to_a_missing_current_contract(): Promise<void> {
  const node = fakeNode([
    [NEWER, A],
    [OLDER, B],
  ]);
  const s = scripted();
  const out = await sync(node.api, s.fn, HISTORY);
  same(s.seen, [[], A, B], "syncFn order");
  same(
    node.ops.filter((o) => o.kind !== "get").map((o) => [o.kind, o.addr, o.state]),
    [
      ["put", NOW, cborSet([2])],
      ["update", NEWER, cborSet([2])],
      ["update", OLDER, cborSet([2])],
    ],
    "publish",
  );
  same(out, summary("merged", "d2", 2, "put"), "summary");
}

/** A device whose vault is a set of integers. */
function device(items: number[]) {
  const set = new Set(items);
  const fn = async (remote: Uint8Array): Promise<Answer> => {
    const theirs = Array.from(remote).slice(1);
    const pulled = theirs.some((x) => !set.has(x));
    theirs.forEach((x) => set.add(x));
    return {
      type: "synced",
      action: pulled ? "pulled" : "up_to_date",
      detail: "d",
      remote_revisions: set.size,
      contract_state: cborSet(set),
      sync_params: PARAMS,
      owner_verifying_key: zeros(32),
    };
  };
  return { set, fn };
}

async function two_app_versions_see_each_others_edits(): Promise<void> {
  const node = fakeNode([[NEWER, cborSet([1])]]);
  const key = new ContractKey(
    contractInstanceId(HASH_NEWER, new Uint8Array(PARAMS)),
    HASH_NEWER,
  );
  // Device A is on the earlier app: it uses only the earlier address.
  const a = device([1]);
  const syncA = async (): Promise<void> => {
    const resp = await node.api.get(new GetRequest(key, false, false, false));
    const merged = await a.fn(new Uint8Array(resp.state!));
    await node.api.update(
      new UpdateRequest(
        key,
        new UpdateData(
          UpdateDataType.StateUpdate,
          new StateUpdate(Array.from(merged.contract_state!)),
        ),
      ),
    );
  };
  // Device B is on the new app: HASH_NOW is current, HASH_NEWER is earlier.
  const b = device([1]);

  a.set.add(2);
  await syncA();
  await sync(node.api, b.fn, ONE);
  assert(b.set.has(2), "A's edit reaches B");

  b.set.add(3);
  await sync(node.api, b.fn, ONE);
  await syncA();
  assert(a.set.has(3), "B's edit reaches A");
}

async function missing_earlier_contract_is_left_alone(): Promise<void> {
  for (const initial of [[], [[NOW, C]]] as [string, number[]][][]) {
    const node = fakeNode(initial);
    const out = await sync(node.api, scripted().fn, HISTORY);
    same(
      node.ops.filter((o) => o.kind !== "get" && o.addr !== NOW),
      [],
      "no publish to a missing contract",
    );
    same([...node.store.keys()], [NOW], "not created");
    assert(!out.includes(UNREAD) && !out.includes(BEHIND), out);
  }
}

async function failed_earlier_get_gives_both_notes(): Promise<void> {
  for (const message of ["boom", "Request timeout", "get missing"]) {
    const node = fakeNode(threeCopies());
    node.hook = failOn("get", NEWER, message);
    const s = scripted();
    const out = await sync(node.api, s.fn, HISTORY);
    same(s.seen, [[], B, C], `${message}: syncFn input`);
    same(
      node.ops.filter((o) => o.kind !== "get").map((o) => o.addr),
      [NOW, OLDER],
      `${message}: publish`,
    );
    same(out, summary("merged", "d2", 2, "update") + UNREAD + BEHIND, message);
  }
}

async function unreadable_earlier_state_is_still_updated(): Promise<void> {
  const node = fakeNode([
    [NOW, C],
    [NEWER, [0x82, 0x00]],
  ]);
  // The fake union cannot merge into an unreadable state; only record it.
  node.hook = (op) => {
    if (op.kind === "update" && op.addr === NEWER) node.store.set(NEWER, A);
  };
  const s = scripted();
  const out = await sync(node.api, s.fn, ONE);
  same(s.seen, [[], C], "syncFn input");
  same(node.sent("update").map((o) => o.addr), [NOW, NEWER], "updates");
  same(node.sent("put"), [], "no Put");
  same(out, summary("merged", "d1", 1, "update") + UNREAD, "summary");
}

async function empty_earlier_state_is_updated_without_a_merge(): Promise<void> {
  const node = fakeNode([[NEWER, []]]);
  const s = scripted();
  const out = await sync(node.api, s.fn, ONE);
  same(s.seen, [[]], "syncFn input");
  same(node.sent("update").map((o) => o.addr), [NEWER], "updates");
  same(out, summary("merged", "d0", 0, "put"), "summary");
}

async function refused_earlier_state_does_not_stop_the_sync(): Promise<void> {
  const failures: [string, Partial<Answer> | Error][] = [
    ["error", { type: "error", message: "nope" }],
    ["rejection", new Error("nope")],
    ["other type", { type: "status" }],
  ];
  for (const [label, failure] of failures) {
    // The older one fails, after a successful newer one; no current contract.
    const node = fakeNode([
      [NEWER, A],
      [OLDER, B],
    ]);
    const s = scripted((n) => (n === 2 ? failure : {}));
    const out = await sync(node.api, s.fn, HISTORY);
    same(s.seen, [[], A, B], `${label}: syncFn input`);
    same(
      node.ops.filter((o) => o.kind !== "get").map((o) => [o.addr, o.state]),
      [
        [NOW, cborSet([1])],
        [NEWER, cborSet([1])],
        [OLDER, cborSet([1])],
      ],
      `${label}: last successful state`,
    );
    same(out, summary("merged", "d1", 1, "put") + UNREAD, label);

    // The newer one fails: later states are still merged.
    const full = fakeNode(threeCopies());
    const t = scripted((n) => (n === 1 ? failure : {}));
    const out2 = await sync(full.api, t.fn, HISTORY);
    same(t.seen, [[], A, B, C], `${label}: goes on`);
    same(out2, summary("merged", "d3", 3, "update") + UNREAD, `${label}: note`);
  }
}

async function failed_earlier_update_is_reported_once(): Promise<void> {
  for (const failing of [[NEWER], [OLDER], [NEWER, OLDER]]) {
    const node = fakeNode(threeCopies());
    node.hook = (op) => {
      if (op.kind === "update" && failing.includes(op.addr)) {
        throw new Error("refused");
      }
    };
    const out = await sync(node.api, scripted().fn, HISTORY);
    same(node.sent("update").map((o) => o.addr), [NOW, NEWER, OLDER], "all sent");
    same(out, summary("merged", "d3", 3, "update") + BEHIND, "summary");
    same(node.sent("put"), [], "no Put");
  }
}

async function current_failures_send_nothing_to_earlier_addresses(): Promise<void> {
  const cases: [string, Partial<Answer> | Error, string][] = [
    ["error", { type: "error", message: "bad merge" }, "bad merge"],
    ["no message", { type: "error" }, "sync merge failed"],
    ["other type", { type: "status" }, "unexpected merge response: status"],
    ["rejection", new Error("broke"), "broke"],
  ];
  for (const [label, failure, message] of cases) {
    const node = fakeNode(threeCopies());
    const s = scripted((n) => (n === 3 ? failure : {}));
    await rejects(sync(node.api, s.fn, HISTORY), message);
    same(node.ops.filter((o) => o.kind !== "get"), [], `${label}: no publish`);
  }

  const unreadable = fakeNode([
    [NOW, [0x82, 0x00]],
    [NEWER, A],
  ]);
  const s = scripted();
  await rejects(sync(unreadable.api, s.fn, ONE), NOT_VALID);
  same(s.seen, [[]], "only the probe");
  same(unreadable.ops.filter((o) => o.kind !== "get"), [], "no publish");

  for (const [kind, initial] of [
    ["update", threeCopies()],
    ["put", threeCopies().slice(1)],
  ] as const) {
    const node = fakeNode([...initial]);
    node.hook = failOn(kind, NOW, "publish refused");
    await rejects(sync(node.api, scripted().fn, HISTORY), "publish refused");
    same(
      node.ops.filter((o) => o.kind !== "get").map((o) => o.addr),
      [NOW],
      `${kind}: nothing to earlier addresses`,
    );
  }
}

async function failed_current_get_still_puts(): Promise<void> {
  const node = fakeNode([[NEWER, A]]);
  node.hook = failOn("get", NOW, "boom");
  const out = await sync(node.api, scripted().fn, ONE);
  same(node.sent("put").map((o) => o.addr), [NOW], "Put current");
  same(node.sent("update").map((o) => o.addr), [NEWER], "Update earlier");
  same(out, summary("merged", "d1", 1, "put"), "summary");
}

async function earlier_update_timeout_is_checked_at_that_address(): Promise<void> {
  for (const stored of [true, false]) {
    const node = fakeNode(threeCopies());
    node.hook = (op) => {
      if (op.kind !== "update" || op.addr !== NEWER) return;
      if (stored) node.store.set(NEWER, op.state!);
      throw new Error("Request timeout");
    };
    const out = await sync(node.api, scripted().fn, HISTORY);
    same(
      node.log().slice(3),
      [`update ${NOW}`, `update ${NEWER}`, `get ${NEWER}`, `update ${OLDER}`],
      `stored=${stored}: requests`,
    );
    same(
      out,
      summary("merged", "d3", 3, "update") + (stored ? "" : BEHIND),
      `stored=${stored}: summary`,
    );
  }
}

async function summary_reports_the_step_that_did_the_work(): Promise<void> {
  const still = { action: "up_to_date" };
  // Actions of the probe, newer, older and current calls.
  const cases: [string[], string, string][] = [
    [["pushed", "pulled", "up_to_date", "up_to_date"], "pulled", "d1"],
    [["pushed", "up_to_date", "up_to_date", "up_to_date"], "pushed", "d0"],
    [["pushed", "pulled", "merged", "up_to_date"], "merged", "d2"],
    [["pushed", "pulled", "merged", "pulled"], "pulled", "d3"],
    [["up_to_date", "", "up_to_date", "up_to_date"], "up_to_date", "d3"],
  ];
  for (const [actions, action, detail] of cases) {
    const node = fakeNode(threeCopies());
    const s = scripted((n) => ({ action: actions[n] }));
    const out = await sync(node.api, s.fn, HISTORY);
    // The revision count is that of the last call.
    same(out, summary(action, detail, 3, "update"), actions.join(","));
  }
  const node = fakeNode([[NEWER, A]]);
  const s = scripted((n) => (n === 1 ? still : { action: "pushed" }));
  same(
    await sync(node.api, s.fn, ONE),
    summary("pushed", "d0", 1, "put"),
    "probe action, no current state",
  );
}

async function nothing_to_publish_mentions_only_an_unread_copy(): Promise<void> {
  const empty = { contract_state: [] };
  const node = fakeNode([[NEWER, A]]);
  node.hook = failOn("get", OLDER, "boom");
  const out = await sync(node.api, scripted(() => empty).fn, HISTORY);
  same(out, `merged: d1 (1 rev) — nothing to publish${UNREAD}`, "with failure");
  same(node.ops.filter((o) => o.kind !== "get"), [], "no publish");

  const ok = fakeNode([[NEWER, A]]);
  same(
    await sync(ok.api, scripted(() => empty).fn, HISTORY),
    "merged: d1 (1 rev) — nothing to publish",
    "without failure",
  );
}

async function earlier_failures_are_logged_without_state_bytes(): Promise<void> {
  const node = fakeNode(threeCopies());
  node.hook = (op) => {
    if (op.kind === "get" && op.addr === NEWER) throw new Error("boom");
    if (op.kind === "update" && op.addr === OLDER) throw new Error("refused");
  };
  const logs: string[] = [];
  await sync(node.api, scripted().fn, HISTORY, logs);
  for (const cause of ["boom", "refused"]) {
    const line = logs.find((l) => l.includes(cause));
    assert(line?.startsWith("[aegis/vault-sync]"), `${cause}: ${line}`);
  }
  for (const line of logs) {
    assert(!line.includes(String(B)) && !line.includes(String(C)), line);
  }
}

const tests: (() => void | Promise<void>)[] = [
  committed_history_is_staged_and_valid,
  parser_returns_hashes_in_file_order,
  parser_throws_on_every_problem,
  loader_rejects_with_the_prefix_and_is_not_cached,
  only_the_missing_contract_error_is_not_found,
  malformed_history_sends_no_node_request,
  default_history_is_the_staged_file,
  empty_history_with_a_contract_is_unchanged,
  empty_history_without_a_contract_is_unchanged,
  all_gets_are_sent_before_any_is_answered,
  merges_earlier_then_current_and_publishes_in_order,
  earlier_state_is_put_to_a_missing_current_contract,
  two_app_versions_see_each_others_edits,
  missing_earlier_contract_is_left_alone,
  failed_earlier_get_gives_both_notes,
  unreadable_earlier_state_is_still_updated,
  empty_earlier_state_is_updated_without_a_merge,
  refused_earlier_state_does_not_stop_the_sync,
  failed_earlier_update_is_reported_once,
  current_failures_send_nothing_to_earlier_addresses,
  failed_current_get_still_puts,
  earlier_update_timeout_is_checked_at_that_address,
  summary_reports_the_step_that_did_the_work,
  nothing_to_publish_mentions_only_an_unread_copy,
  earlier_failures_are_logged_without_state_bytes,
  returns_the_item_and_drops_what_follows,
  finds_the_end_of_every_kind_of_item,
  item_may_be_exactly_max_bytes_and_no_larger,
  malformed_or_incomplete_items_throw,
  get_returns_only_the_leading_item,
  round_trip_merges_the_item_and_updates,
  round_trip_with_unreadable_state_publishes_nothing,
];

async function main(): Promise<void> {
  let failed = 0;
  for (const t of tests) {
    try {
      await t();
      console.log(`ok   vaultSync: ${t.name}`);
    } catch (e) {
      failed++;
      console.log(`FAIL vaultSync: ${t.name}: ${(e as Error).message}`);
    }
  }
  proc.exit(failed === 0 ? 0 : 1);
}

void main();
