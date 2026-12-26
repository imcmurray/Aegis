/**
 * Reading remote VaultSync state. Run with `npm run test:cbor`.
 *
 * The node API, `fetch` and `location` are fakes; nothing touches the network.
 */

import { leadingCborItem, MAX_SYNC_STATE } from "./leadingCborItem";
import {
  freenetVaultSyncRoundTrip,
  getRemoteVaultSyncStateFound,
} from "./vaultSync";
import type { FreenetContractApi } from "./vaultSync";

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
  json: async () => ({
    code_hash_bytes: new Array<number>(32).fill(7),
    code_hash_b58: "x",
  }),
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

const tests: (() => void | Promise<void>)[] = [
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
