/**
 * VaultSync contract history (D24). Pure parser: no DOM, no network.
 *
 * `contracts/vault-sync/history.json` lists earlier released sync contracts
 * (newest first). A contract's address is blake3(code_hash || params), so each
 * entry names an address where devices on an earlier app version still sync.
 */

import { bytesToHex } from "@noble/hashes/utils";
import { bs58Decode } from "./base58";

export interface VaultSyncHistoryEntry {
  /** Last app version that shipped this contract. */
  version: string;
  code_hash_b58: string;
}

/** An earlier released contract, with its decoded 32-byte code hash. */
export interface EarlierVaultSyncContract {
  version: string;
  codeHash: Uint8Array;
}

function fail(problem: string): never {
  throw new Error(`vault-sync history: ${problem}`);
}

/** Strict: throws an Error on any problem. Keeps file order (newest first). */
export function parseVaultSyncHistory(
  json: unknown,
  currentCodeHash: Uint8Array,
): EarlierVaultSyncContract[] {
  if (!Array.isArray(json)) fail("not an array");
  const current = bytesToHex(currentCodeHash);
  const seen = new Set<string>();
  // Array.from also visits holes, so no entry is skipped.
  return Array.from(json as unknown[], (item, i) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      fail(`entry ${i} is not an object`);
    }
    const { version, code_hash_b58 } = item as Partial<
      Record<keyof VaultSyncHistoryEntry, unknown>
    >;
    if (typeof version !== "string" || version === "") {
      fail(`entry ${i} has no version`);
    }
    if (typeof code_hash_b58 !== "string") fail(`entry ${i} has no code_hash_b58`);
    let codeHash: Uint8Array;
    try {
      codeHash = bs58Decode(code_hash_b58);
    } catch {
      fail(`entry ${i} code hash is not valid base58`);
    }
    if (codeHash.length !== 32) fail(`entry ${i} code hash is not 32 bytes`);
    const hex = bytesToHex(codeHash);
    if (hex === current) fail(`entry ${i} has the current contract's code hash`);
    if (seen.has(hex)) fail(`entry ${i} repeats an earlier code hash`);
    seen.add(hex);
    return { version, codeHash };
  });
}
