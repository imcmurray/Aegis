/**
 * Recovery Kit and key rotation wording. Run with `npm run test:cbor`.
 */

import * as copy from "./recoveryCopy";

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(`assert failed: ${msg}`);
}

type Fs = { readFileSync(p: URL, enc: "utf8"): string };

const required: Record<string, RegExp[]> = {
  KIT_IMPORT_EXISTING_HINT: [
    /kit/i,
    /secret sets a new passphrase/i,
    /old passphrase is not needed/i,
    /recovery secret is not the new passphrase/i,
    /only this vault's current kit is accepted/i,
  ],
  KIT_SECTION_HINT: [
    /256-bit/,
    /secret/i,
    /separately|somewhere else|apart/i,
    /not a \.aegis backup/i,
    /new kit replaces the previous one for this vault/i,
  ],
  CONFIRM_GENERATE: [/this vault will stop accepting any previous kit and secret/i, /shown once/i],
  CONFIRM_REVOKE: [
    /this vault will stop accepting the kit and secret/i,
    /only the master passphrase unlocks it until a new kit is generated/i,
  ],
  KEYS_UNCHANGED_NOTE: [
    /vault keys do not change/i,
    /copy of the vault files/i,
    /old kit and its secret/i,
    /until the keys are rotated/i,
  ],
  ROTATE_OFFER: [/new keys/i, /copies made before the rotation keep the old ones/i],
  ROTATE_OFFER_BUTTON: [/^Go to key rotation$/],
  KIT_AFTER_ROTATION: [
    /kit files from before the rotation are no longer accepted/i,
    /newly downloaded/i,
  ],
  KIT_AFTER_ROTATION_FAILED: [
    /keys were rotated/i,
    /new kit file was not downloaded/i,
    /Recovery Kit section to download or generate/i,
  ],
};

async function main(): Promise<void> {
  const strings = copy as unknown as Record<string, unknown>;
  for (const [name, patterns] of Object.entries(required)) {
    const value = strings[name];
    assert(typeof value === "string" && value.length > 0, `${name} is a string`);
    for (const p of patterns) assert(p.test(value), `${name} matches ${p}`);
  }

  for (const name of ["CONFIRM_GENERATE", "CONFIRM_REVOKE", "ROTATE_OFFER"]) {
    assert(
      (strings[name] as string).includes(copy.KEYS_UNCHANGED_NOTE),
      `${name} contains KEYS_UNCHANGED_NOTE`,
    );
  }
  assert(copy.ROTATE_OFFER.startsWith(copy.KEYS_UNCHANGED_NOTE), "offer starts with the note");

  const fsName: string = "node:fs";
  const fs = (await import(/* @vite-ignore */ fsName)) as Fs;
  const text = (f: string) => fs.readFileSync(new URL(f, import.meta.url), "utf8");

  const source = text("./recoveryCopy.ts");
  assert(!/^\s*import\b/m.test(source), "recoveryCopy has no imports");
  assert(!/\b(document|window)\./.test(source), "recoveryCopy has no DOM access");
  assert(source.split("${KEYS_UNCHANGED_NOTE}").length === 4, "note is reused by constant");

  const mainTs = text("./main.ts");
  const imported = /import\s*\{([^}]*)\}\s*from\s*"\.\/recoveryCopy"/.exec(mainTs);
  assert(imported, "main.ts imports recoveryCopy");
  const rest = mainTs.replace(imported[0], "");
  for (const name of Object.keys(required)) {
    if (name === "KEYS_UNCHANGED_NOTE") continue; // used through the strings built from it
    assert(new RegExp(`\\b${name}\\b`).test(imported[1]), `main.ts imports ${name}`);
    assert(new RegExp(`\\b${name}\\b`).test(rest), `main.ts uses ${name}`);
  }
  for (const gone of [
    "will no longer restore this vault identity",
    "Any previous Recovery Kit and secret will stop working",
    "or an old key epoch is rejected",
  ]) {
    assert(!mainTs.includes(gone), `main.ts does not contain "${gone}"`);
  }

  console.log("recoveryCopy.spec: ok");
}

void main().catch((e) => {
  console.error(e);
  (globalThis as unknown as { process: { exit(c: number): void } }).process.exit(1);
});
