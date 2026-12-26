/**
 * Dev server token handling in the UI. Run with `npm run test:cbor`.
 */

import { DevVaultClient } from "./devClient";
import { DEV_TOKEN_HEADER, devToken, tokenFromHash } from "./devToken";

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(`assert failed: ${msg}`);
}

function same(a: unknown, b: unknown, msg: string): void {
  assert(JSON.stringify(a) === JSON.stringify(b), `${msg}: ${JSON.stringify(a)}`);
}

const A = "a1".repeat(32);
const B = "b2".repeat(32);

const loc = { pathname: "/", search: "?mode=dev", hash: "" };
const replaced: string[] = [];
const hist = {
  state: { keep: 1 } as unknown,
  replaceState(state: unknown, _title: string, url: string): void {
    same(state, { keep: 1 }, "history state kept");
    replaced.push(url);
    const h = url.indexOf("#");
    const beforeHash = h < 0 ? url : url.slice(0, h);
    const q = beforeHash.indexOf("?");
    loc.hash = h < 0 ? "" : url.slice(h);
    loc.pathname = q < 0 ? beforeHash : beforeHash.slice(0, q);
    loc.search = q < 0 ? "" : beforeHash.slice(q);
  },
};

function define(name: string, get: () => unknown): void {
  Object.defineProperty(globalThis, name, { configurable: true, get });
}

function mapStorage() {
  const items = new Map<string, string>();
  return {
    items,
    getItem: (k: string): string | null => items.get(k) ?? null,
    setItem: (k: string, v: string): void => void items.set(k, v),
    removeItem: (k: string): void => void items.delete(k),
  };
}

define("location", () => loc);
define("history", () => hist);
const session = mapStorage();
define("sessionStorage", () => session);
const local = mapStorage();
define("localStorage", () => local);

type Sent = { url: string; headers: Record<string, string> };
const sent: Sent[] = [];
let status = 200;
define("fetch", () => async (url: string, init?: RequestInit) => {
  const headers: Record<string, string> = {};
  new Headers(init?.headers).forEach((v, k) => (headers[k] = v));
  sent.push({ url: String(url), headers });
  return new Response(status === 401 ? "missing or wrong dev token" : "ok", { status });
});

const logged: string[] = [];
for (const level of ["log", "info", "warn", "error", "debug"] as const) {
  console[level] = (...args: unknown[]) => void logged.push(args.map(String).join(" "));
}

const header = DEV_TOKEN_HEADER.toLowerCase();

function lastSent(): Sent {
  const last = sent[sent.length - 1];
  assert(last, "a request was sent");
  return last;
}

function parsing(): void {
  same(DEV_TOKEN_HEADER, "X-Aegis-Dev-Token", "header name");
  same(tokenFromHash(`#devToken=${A}`), A, "hash with #");
  same(tokenFromHash(`devToken=${A}`), A, "hash without #");
  same(tokenFromHash(`#a=1&devToken=${A}`), A, "after another parameter");
  same(tokenFromHash(`#devToken=${A}&a=1`), A, "before another parameter");
  for (const bad of [
    "",
    "#",
    "#devToken",
    "#devToken=",
    `#devToken=${A.slice(1)}`,
    `#devToken=${A}0`,
    `#devToken=${A.toUpperCase()}`,
    `#devToken=${"g".repeat(64)}`,
    `#devToken=${A}%20`,
    `#token=${A}`,
    `#xdevToken=${A}`,
  ]) {
    same(tokenFromHash(bad), null, `rejects ${JSON.stringify(bad)}`);
  }
}

function keeping(): void {
  const base = "http://keep.test:1";
  loc.pathname = "/app/";
  loc.search = "?mode=dev&devUrl=http://keep.test:1";
  loc.hash = `#a=1&devToken=${A}&b=x%20y`;
  same(devToken(base), A, "fragment token");
  same(loc.pathname, "/app/", "path kept");
  same(loc.search, "?mode=dev&devUrl=http://keep.test:1", "query kept");
  same(loc.hash, "#a=1&b=x%20y", "only devToken removed");
  same(devToken(base), A, "later call without fragment token");
  same(devToken("http://other.test:1"), null, "different base");
  same(devToken("http://keep.test:10"), null, "base sharing a prefix");
  assert(
    [...session.items].some(([k, v]) => k.includes(base) && v === A),
    "stored in sessionStorage under a key with the base URL",
  );
  same(local.items.size, 0, "nothing in localStorage");

  loc.hash = `#devToken=${B}`;
  same(devToken(base), B, "new fragment token replaces the stored one");
  same(loc.hash, "", "empty fragment removed");
  assert(!replaced[replaced.length - 1]!.includes("#"), "no trailing #");
  same(devToken(base), B, "replacement is stored");

  const before = replaced.length;
  loc.hash = "#section";
  same(devToken(base), B, "unrelated fragment");
  same(loc.hash, "#section", "unrelated fragment untouched");
  same(replaced.length, before, "no history change without a token");
  loc.hash = "";
}

function storageThrows(name: string, get: () => unknown): void {
  define("sessionStorage", get);
  const base = `http://${name}.test:1`;
  loc.hash = `#devToken=${A}`;
  same(devToken(base), A, `${name}: fragment token`);
  same(loc.hash, "", `${name}: removed from address`);
  same(devToken(base), A, `${name}: later call`);
  same(devToken(`http://${name}-other.test:1`), null, `${name}: different base`);
  loc.hash = `#devToken=${B}`;
  same(devToken(base), B, `${name}: replaced`);
  same(devToken(base), B, `${name}: replacement kept`);
  same(local.items.size, 0, `${name}: nothing in localStorage`);
  define("sessionStorage", () => session);
}

async function client(): Promise<void> {
  const base = "http://client.test:1";
  const vault = new DevVaultClient(base);
  loc.search = "?mode=dev";
  loc.hash = "";

  status = 200;
  await vault.request({ op: "status" });
  same(lastSent().url, `${base}/v1/vault`, "vault URL");
  assert(!(header in lastSent().headers), "no header without a token");

  // The fragment changes after construction, without a reload.
  loc.hash = `#devToken=${A}`;
  await vault.request({ op: "status" });
  same(lastSent().headers[header], A, "header carries the fragment token");
  await vault.request({ op: "status" });
  same(lastSent().headers[header], A, "header carries the stored token");
  loc.hash = `#devToken=${B}`;
  await vault.request({ op: "status" });
  same(lastSent().headers[header], B, "header carries the newest token");

  status = 401;
  const res = await vault.request({ op: "status" });
  assert(res.type === "error", "401 is an error");
  same(res.code, "internal", "401 code");
  assert(/URL/.test(res.message) && /print/i.test(res.message), `401 message: ${res.message}`);
  assert(res.message.includes("aegis-dev-vault-server"), `names the server: ${res.message}`);
  assert(!res.message.includes("bad response"), "401 is not decoded");
  assert(!res.message.includes(B), "no token in message");

  const none = await new DevVaultClient("http://notoken.test:1").request({ op: "status" });
  assert(!(header in lastSent().headers), "no token for another base");
  assert(none.type === "error" && /print/i.test(none.message), "401 without a token");

  // The default base comes from `devUrl` in the query.
  status = 200;
  loc.search = "?mode=dev&devUrl=http://127.0.0.1:8799";
  loc.hash = `#devToken=${A}`;
  await new DevVaultClient().request({ op: "status" });
  same(lastSent().url, "http://127.0.0.1:8799/v1/vault", "devUrl base");
  same(lastSent().headers[header], A, "token for devUrl base");

  status = 200;
  same(await DevVaultClient.probe(base), true, "probe");
  same(lastSent().url, `${base}/health`, "probe URL");
  assert(!(header in lastSent().headers), "probe sends no token");

  assert(!logged.some((l) => l.includes(A) || l.includes(B)), "no token in console output");
}

async function main(): Promise<void> {
  parsing();
  keeping();
  storageThrows("methods", () => ({
    getItem: () => {
      throw new Error("denied");
    },
    setItem: () => {
      throw new Error("denied");
    },
  }));
  storageThrows("access", () => {
    throw new Error("denied");
  });
  await client();
}

void main();
