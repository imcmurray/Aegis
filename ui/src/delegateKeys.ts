/**
 * Which vault delegate the UI talks to, and which peer it connects to.
 *
 * Production builds use only the delegate named in the hash file they ship.
 * Dev builds also accept URL overrides and stored keys. Pure helpers: no DOM,
 * and the build flag is passed in by the caller.
 */

import { bs58Decode, delegateInstanceKey, type DelegateTarget } from "./delegateHistory";
import { loopbackHost } from "./loopback";
import { instanceIdB58 } from "./vaultSync";

export type DelegateHashFile = {
  code_hash_b58: string;
  code_hash_bytes: number[];
  instance_key_b58?: string;
  instance_key_bytes?: number[];
};

const is32Bytes = (v: unknown): v is number[] =>
  Array.isArray(v) &&
  v.length === 32 &&
  v.every((b) => Number.isInteger(b) && b >= 0 && b <= 255);

/** null unless code_hash_bytes has 32 bytes. Derives the instance key if absent. */
export function delegateKeysFromHashFile(json: unknown): DelegateTarget | null {
  if (!json || typeof json !== "object") return null;
  const j = json as Partial<DelegateHashFile>;
  if (typeof j.code_hash_b58 !== "string" || !is32Bytes(j.code_hash_bytes)) return null;
  const given = is32Bytes(j.instance_key_bytes) ? j.instance_key_bytes : null;
  const key = given
    ? new Uint8Array(given)
    : delegateInstanceKey(new Uint8Array(j.code_hash_bytes));
  return {
    keyBytes: [...key],
    hashBytes: [...j.code_hash_bytes],
    keyB58: (given && j.instance_key_b58) || instanceIdB58(key),
    hashB58: j.code_hash_b58,
  };
}

function fromB58(keyB58: string, hashB58: string): DelegateTarget | null {
  try {
    return {
      keyBytes: Array.from(bs58Decode(keyB58)),
      hashBytes: Array.from(bs58Decode(hashB58)),
      keyB58,
      hashB58,
    };
  } catch (e) {
    console.warn("[aegis/freenet] bad base58 keys", e);
    return null;
  }
}

/**
 * Production: the shipped hash file, or null.
 * Dev, in order: ?delegateKey=&codeHash=, the hash file, stored keys.
 */
export async function resolveDelegateKeys(opts: {
  dev: boolean;
  search: string;
  loadHashFile: () => Promise<unknown | null>;
  storageGet: (key: string) => string | null;
}): Promise<DelegateTarget | null> {
  if (opts.dev) {
    const params = new URLSearchParams(opts.search);
    const urlKey = params.get("delegateKey");
    const urlHash = params.get("codeHash");
    if (urlKey && urlHash) {
      const k = fromB58(urlKey, urlHash);
      if (k) return k;
    }
  }

  // The delegate this build ships. It must win over stored keys: every web
  // container on a node shares the node's origin, so keys cached by an older
  // Aegis build would otherwise pin this one to a stale (or unregistered)
  // delegate. Older vaults are reached through the D20 history, not here.
  try {
    const shipped = delegateKeysFromHashFile(await opts.loadHashFile());
    if (shipped) return shipped;
  } catch {
    /* unreadable hash file */
  }

  if (!opts.dev) return null;

  // Keys saved by a manual register (dev setups without a staged hash file).
  const storedKey = opts.storageGet("aegis.delegateKey");
  const storedHash = opts.storageGet("aegis.codeHash");
  if (storedKey && storedHash) return fromB58(storedKey, storedHash);
  return null;
}

/** The ?ws= host in dev builds when it is loopback, otherwise null. */
export function wsOverride(dev: boolean, search: string): string | null {
  const ws = dev ? new URLSearchParams(search).get("ws") : null;
  return ws === null ? null : loopbackHost(ws);
}
