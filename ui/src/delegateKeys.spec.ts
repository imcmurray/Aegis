/**
 * Delegate key and peer host resolution. Run with `npm run test:cbor`.
 */

import { delegateKeysFromHashFile, resolveDelegateKeys, wsOverride } from "./delegateKeys";
import { bs58Decode, delegateInstanceKey } from "./delegateHistory";
import { loopbackHost } from "./loopback";
import { instanceIdB58 } from "./vaultSync";

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(`assert failed: ${msg}`);
}

function same(a: unknown, b: unknown, msg: string): void {
  assert(JSON.stringify(a) === JSON.stringify(b), `${msg}: ${JSON.stringify(a)}`);
}

type Fs = {
  readFileSync(p: URL, enc: "utf8"): string;
  readdirSync(p: URL, opts: { recursive: true }): string[];
};

const shippedHash = new Uint8Array(32).map((_, i) => i + 1);
const shippedKey = delegateInstanceKey(shippedHash);
const shipped = {
  code_hash_b58: instanceIdB58(shippedHash),
  code_hash_bytes: [...shippedHash],
  instance_key_b58: instanceIdB58(shippedKey),
  instance_key_bytes: [...shippedKey],
};
const shippedTarget = {
  keyBytes: shipped.instance_key_bytes,
  hashBytes: shipped.code_hash_bytes,
  keyB58: shipped.instance_key_b58,
  hashB58: shipped.code_hash_b58,
};

const urlKey = instanceIdB58(new Uint8Array(32).fill(7));
const urlHash = instanceIdB58(new Uint8Array(32).fill(8));
const storedKey = instanceIdB58(new Uint8Array(32).fill(9));
const storedHash = instanceIdB58(new Uint8Array(32).fill(10));
const search = `?mode=freenet&delegateKey=${urlKey}&codeHash=${urlHash}&ws=127.0.0.1:7510`;
const storageGet = (k: string): string | null =>
  k === "aegis.delegateKey" ? storedKey : k === "aegis.codeHash" ? storedHash : null;

const unusable: (() => Promise<unknown>)[] = [
  async () => null,
  async () => ({}),
  async () => "nonsense",
  async () => ({ ...shipped, code_hash_bytes: shipped.code_hash_bytes.slice(1) }),
  async () => ({ ...shipped, code_hash_bytes: [...shipped.code_hash_bytes, 1] }),
  async () => {
    throw new Error("fetch failed");
  },
];

async function main(): Promise<void> {
  // Hash file parsing: the instance key is derived when absent.
  same(delegateKeysFromHashFile(shipped), shippedTarget, "full hash file");
  same(
    delegateKeysFromHashFile({
      code_hash_b58: shipped.code_hash_b58,
      code_hash_bytes: shipped.code_hash_bytes,
    }),
    shippedTarget,
    "derived instance key",
  );
  assert(delegateKeysFromHashFile(null) === null, "null hash file");
  assert(delegateKeysFromHashFile({ code_hash_b58: "x" }) === null, "no hash bytes");

  // Peer address: `host[:port]` for loopback hosts, otherwise null.
  const accepted = [
    ["127.0.0.1:7509", "127.0.0.1:7509"],
    ["ws://127.0.0.1:7509", "127.0.0.1:7509"],
    ["WSS://127.0.0.1:7509", "127.0.0.1:7509"],
    ["127.0.0.1:7509/x", "127.0.0.1:7509"],
    ["127.0.0.2:7509", "127.0.0.2:7509"],
    ["127.1:7509", "127.0.0.1:7509"],
    ["localhost:7509", "localhost:7509"],
    ["LOCALHOST:7509", "localhost:7509"],
    ["[::1]:7509", "[::1]:7509"],
    ["127.0.0.1:443", "127.0.0.1:443"],
  ] as const;
  const refused = [
    "",
    "peer.example:1",
    "ws://peer.example:1",
    "WSS://peer.example:1",
    "0.0.0.0:7509",
    "[::]:7509",
    "[::ffff:127.0.0.1]:7509",
    "192.168.1.10:7509",
    "127.0.0.1.example:7509",
    "localhost.example:7509",
    "a.localhost:7509",
    "localhost.:7509",
    "127.0.0.1@peer.example",
    "user@127.0.0.1:7509",
    ":secret@127.0.0.1:7509",
    "peer.example\\@127.0.0.1",
    "peer.example/127.0.0.1",
    "http://127.0.0.1:7509",
    "127.0.0.1:notaport",
  ];
  const wsSearch = (value: string) => `?mode=freenet&ws=${encodeURIComponent(value)}`;
  for (const [input, host] of accepted) {
    same(loopbackHost(input), host, `host of ${input}`);
    same(wsOverride(true, wsSearch(input)), host, `dev ?ws=${input}`);
    same(wsOverride(false, wsSearch(input)), null, `production ?ws=${input}`);
  }
  for (const input of refused) {
    same(loopbackHost(input), null, `no host for ${JSON.stringify(input)}`);
    same(wsOverride(true, wsSearch(input)), null, `dev ?ws=${JSON.stringify(input)}`);
    same(wsOverride(false, wsSearch(input)), null, `production ?ws=${JSON.stringify(input)}`);
  }
  same(wsOverride(true, "?ws=127.0.0.1:7510"), "127.0.0.1:7510", "dev loopback ?ws=");
  same(wsOverride(true, "?ws=peer.example:1"), null, "dev non-loopback ?ws=");

  // 16: production returns exactly the shipped keys.
  const read: string[] = [];
  const spied = (k: string) => {
    read.push(k);
    return storageGet(k);
  };
  const prod = await resolveDelegateKeys({
    dev: false,
    search,
    loadHashFile: async () => shipped,
    storageGet: spied,
  });
  same(prod, shippedTarget, "production uses the shipped file");
  same(read, [], "production reads no stored keys");
  assert(wsOverride(false, search) === null, "production ignores ?ws=");

  // 17: production without a usable hash file has no keys.
  for (const loadHashFile of unusable) {
    const got = await resolveDelegateKeys({ dev: false, search, loadHashFile, storageGet });
    assert(got === null, `production must not fall back: ${JSON.stringify(got)}`);
  }

  // 18: dev order is URL pair, hash file, storage.
  const dev = await resolveDelegateKeys({
    dev: true,
    search,
    loadHashFile: async () => shipped,
    storageGet,
  });
  assert(dev?.keyB58 === urlKey && dev.hashB58 === urlHash, "dev: URL pair wins");
  same(dev.keyBytes, [...bs58Decode(urlKey)], "dev: URL key bytes");
  assert(wsOverride(true, search) === "127.0.0.1:7510", "dev honours ?ws=");
  assert(wsOverride(true, "?mode=dev") === null, "dev without ?ws=");

  for (const partial of ["", `?delegateKey=${urlKey}`, `?codeHash=${urlHash}`]) {
    const got = await resolveDelegateKeys({
      dev: true,
      search: partial,
      loadHashFile: async () => shipped,
      storageGet,
    });
    same(got, shippedTarget, `dev: hash file beats storage (${partial})`);
  }
  for (const loadHashFile of unusable) {
    const got = await resolveDelegateKeys({ dev: true, search: "", loadHashFile, storageGet });
    assert(got?.keyB58 === storedKey && got.hashB58 === storedHash, "dev: storage fallback");
  }

  // 16, against the committed hash file.
  const fsName: string = "node:fs";
  const fs = (await import(/* @vite-ignore */ fsName)) as Fs;
  const committed = JSON.parse(
    fs.readFileSync(new URL("../public/aegis_vault_delegate.hash.json", import.meta.url), "utf8"),
  ) as typeof shipped;
  const real = await resolveDelegateKeys({
    dev: false,
    search,
    loadHashFile: async () => committed,
    storageGet,
  });
  assert(
    real?.keyB58 === committed.instance_key_b58 && real.hashB58 === committed.code_hash_b58,
    "production uses the committed hash file",
  );

  // 19: source check.
  const srcDir = new URL("./", import.meta.url);
  const sources = fs
    .readdirSync(srcDir, { recursive: true })
    .filter((f) => f.endsWith(".ts") && !f.endsWith(".spec.ts"));
  assert(sources.includes("freenet.ts") && sources.includes("peerStatus.ts"), "sources found");
  const text = (f: string) => fs.readFileSync(new URL(f, srcDir), "utf8");
  const readsParam = /\.(get|getAll|has)\(\s*["'`](delegateKey|codeHash|ws)["'`]/;
  const readsStored = /(storageGet|getItem)\(\s*["'`]aegis\.(delegateKey|codeHash)["'`]/;
  for (const f of sources) {
    if (f === "delegateKeys.ts") continue;
    assert(!readsParam.test(text(f)), `${f} reads a delegate override parameter`);
    assert(!readsStored.test(text(f)), `${f} reads stored delegate keys`);
  }
  assert(!text("delegateKeys.ts").includes("import.meta.env."), "build flag is passed in");

  const freenet = text("freenet.ts");
  assert(/dev:\s*import\.meta\.env\.DEV/.test(freenet), "freenet.ts passes DEV to key lookup");
  assert(/wsOverride\(\s*import\.meta\.env\.DEV/.test(freenet), "freenet.ts passes DEV for ws");
  assert(
    /wsOverride\(\s*import\.meta\.env\.DEV/.test(text("peerStatus.ts")),
    "peerStatus.ts passes DEV for ws",
  );
  // Registration stores the keys in dev builds only.
  const writes = freenet.match(/storageSet\(\s*"aegis\.(delegateKey|codeHash)"/g) ?? [];
  const guarded = /if \(import\.meta\.env\.DEV\) \{([^}]*)\}/.exec(freenet)?.[1] ?? "";
  assert(
    writes.length === 2 && writes.every((w) => guarded.includes(w)),
    "key storage writes are dev only",
  );

  console.log("delegateKeys.spec.ts: all checks passed");
}

main().catch((e) => {
  console.error(e);
  (globalThis as unknown as { process: { exit(c: number): void } }).process.exit(1);
});
