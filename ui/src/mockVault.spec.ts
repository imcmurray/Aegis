/**
 * Mock backend passphrase generator. Run with `npm run test:cbor`.
 */

import { MockVaultClient } from "./mockVault";

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(`assert failed: ${msg}`);
}

type Fs = { readFileSync(p: URL, enc: "utf8"): string };

const WORDS = ["alpha", "bravo", "coral", "delta", "ember", "flint", "grove", "harbor"];

async function main(): Promise<void> {
  const original = Math.random;
  Math.random = () => {
    throw new Error("Math.random must not be used");
  };
  try {
    const client = new MockVaultClient();
    for (let n = 0; n < 20; n++) {
      const res = await client.request({
        op: "generate_password",
        policy: {
          length: 20,
          uppercase: true,
          lowercase: true,
          digits: true,
          symbols: true,
          memorable: true,
          word_count: 5,
        },
      });
      assert(res.type === "password", `response type is password, got ${res.type}`);
      assert(/^[a-z]+\d(-[a-z]+\d){4}$/.test(res.password), `format of ${res.password}`);
      for (const part of res.password.split("-")) {
        assert(WORDS.includes(part.slice(0, -1)), `${part} uses a mock word`);
      }
    }
  } finally {
    Math.random = original;
  }

  const client = new MockVaultClient();
  const generate = async (wordCount: number): Promise<string> => {
    const res = await client.request({
      op: "generate_password",
      policy: {
        length: 20,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        memorable: true,
        word_count: wordCount,
      },
    });
    assert(res.type === "password", `response type is password, got ${res.type}`);
    return res.password;
  };

  // The mock keeps its own minimum of 3 words.
  for (const [asked, expected] of [[0, 3], [3, 3], [6, 6]] as const) {
    const got = (await generate(asked)).split("-").length;
    assert(got === expected, `word_count ${asked} gives ${expected} parts, got ${got}`);
  }

  // Word and digit each come from their own Web Crypto value.
  const webCrypto = crypto as unknown as { getRandomValues(a: Uint32Array): Uint32Array };
  const originalFill = webCrypto.getRandomValues;
  let next = 0;
  webCrypto.getRandomValues = (a) => {
    for (let i = 0; i < a.length; i++) a[i] = next++;
    return a;
  };
  try {
    const got = await generate(5);
    const want = "alpha1-coral3-ember5-grove7-alpha9";
    assert(got === want, `stubbed values give ${want}, got ${got}`);
  } finally {
    webCrypto.getRandomValues = originalFill;
  }

  const fsName: string = "node:fs";
  const fs = (await import(/* @vite-ignore */ fsName)) as Fs;
  const source = fs.readFileSync(new URL("./mockVault.ts", import.meta.url), "utf8");
  assert(!source.includes("Math.random"), "mockVault.ts does not use Math.random");

  console.log("mockVault.spec: ok");
}

void main().catch((e) => {
  console.error(e);
  (globalThis as unknown as { process: { exit(c: number): void } }).process.exit(1);
});
