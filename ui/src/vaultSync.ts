/**
 * VaultSync contract client (Freenet mesh multi-device).
 *
 * Identity = vault owner verifying key. v1 is Ed25519-only
 * (`AEGIS_VAULT_SYNC_V1`). v2 params are hybrid (`AEGIS_VAULT_SYNC_V2`) —
 * that string is the Freenet contract discriminator, not D10 file magic.
 * External v2 sync bytes use `AEGIS_SYNC_V2 || 0x02 || CBOR`. Only an
 * unlocked session that holds the current-epoch keys can produce valid
 * signed revisions.
 *
 * Contract instance id = blake3(code_hash || VaultSyncParams_cbor)
 * (matches freenet-stdlib ContractInstanceId::from_params_and_code).
 *
 * A new contract release therefore has a new address. A sync also reads and
 * updates the earlier addresses in the history file (D24).
 */

import { blake3 } from "@noble/hashes/blake3";
import { bytesToHex } from "@noble/hashes/utils";
import { leadingCborItem } from "./leadingCborItem";
import {
  parseVaultSyncHistory,
  type EarlierVaultSyncContract,
} from "./vaultSyncHistory";

export type FreenetContractApi = {
  put: (req: unknown) => Promise<unknown>;
  get: (req: unknown) => Promise<{ state?: number[] | Uint8Array }>;
  update: (req: unknown) => Promise<unknown>;
};

export type VaultSyncArtifacts = {
  codeHash: Uint8Array;
  wasm: Uint8Array;
  codeHashB58: string;
};

let artifactsCache: VaultSyncArtifacts | null = null;

/** Load staged vault-sync WASM + hash (from release / public/). */
export async function loadVaultSyncArtifacts(): Promise<VaultSyncArtifacts> {
  if (artifactsCache) return artifactsCache;
  const hashUrl = new URL("aegis_vault_sync.hash.json", location.href).href;
  const wasmUrl = new URL("aegis_vault_sync.wasm", location.href).href;

  // Prefer dedicated sync hash file; fall back to hashing WASM if missing.
  let codeHash: Uint8Array;
  let codeHashB58: string;
  try {
    const hj = await (await fetch(hashUrl)).json();
    if (Array.isArray(hj.code_hash_bytes) && hj.code_hash_bytes.length === 32) {
      codeHash = new Uint8Array(hj.code_hash_bytes);
      codeHashB58 = String(hj.code_hash_b58 ?? "");
    } else {
      throw new Error("bad hash json");
    }
  } catch {
    const wasmRes = await fetch(wasmUrl);
    if (!wasmRes.ok) throw new Error(`vault-sync wasm missing (${wasmRes.status})`);
    const wasm = new Uint8Array(await wasmRes.arrayBuffer());
    codeHash = blake3(wasm);
    codeHashB58 = "";
    artifactsCache = { codeHash, wasm, codeHashB58 };
    return artifactsCache;
  }

  const wasmRes = await fetch(wasmUrl);
  if (!wasmRes.ok) throw new Error(`vault-sync wasm missing (${wasmRes.status})`);
  const wasm = new Uint8Array(await wasmRes.arrayBuffer());
  artifactsCache = { codeHash, wasm, codeHashB58 };
  return artifactsCache;
}

/** Fetch and strictly parse `aegis_vault_sync.history.json`. Not cached. */
export async function loadVaultSyncHistory(
  currentCodeHash: Uint8Array,
): Promise<EarlierVaultSyncContract[]> {
  const url = new URL("aegis_vault_sync.history.json", location.href).href;
  let json: unknown;
  try {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`status ${res.status}`);
    json = await res.json();
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    throw new Error(`vault-sync history: cannot load the file (${why})`);
  }
  return parseVaultSyncHistory(json, currentCodeHash);
}

/**
 * True only if a failed Get says that the contract does not exist.
 * freenet-stdlib 0.4.0 rejects with this message on a NotFound response.
 */
export function isContractNotFound(e: unknown): boolean {
  return e instanceof Error && e.message === "Contract not found";
}

/** blake3(code_hash || params) → 32-byte instance id. */
export function contractInstanceId(
  codeHash: Uint8Array,
  paramsCbor: Uint8Array,
): Uint8Array {
  const cat = new Uint8Array(codeHash.length + paramsCbor.length);
  cat.set(codeHash, 0);
  cat.set(paramsCbor, codeHash.length);
  return blake3(cat);
}

export function shortOwnerId(ownerVk: Uint8Array): string {
  if (ownerVk.length < 4) return "(none)";
  return bytesToHex(ownerVk.slice(0, 4));
}

export function instanceIdB58(instance: Uint8Array): string {
  // bitcoin base58
  const ALPHABET =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let zeros = 0;
  for (const b of instance) {
    if (b === 0) zeros++;
    else break;
  }
  const digits = [0];
  for (const b of instance) {
    let carry = b;
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j]! << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = "1".repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) out += ALPHABET[digits[i]!];
  return out;
}

function toNumArr(u: Uint8Array): number[] {
  return Array.from(u);
}

/**
 * Get remote VaultSync state for this owner, or empty if not on the peer yet.
 */
export async function getRemoteVaultSyncState(
  api: FreenetContractApi,
  paramsCbor: Uint8Array,
): Promise<Uint8Array> {
  return (await getRemoteVaultSyncStateFound(api, paramsCbor)).state;
}

/**
 * Like getRemoteVaultSyncState, but also reports whether the contract exists,
 * so a sync does not search the network for it a second time before publishing.
 */
export async function getRemoteVaultSyncStateFound(
  api: FreenetContractApi,
  paramsCbor: Uint8Array,
): Promise<{ state: Uint8Array; found: boolean }> {
  const art = await loadVaultSyncArtifacts();
  const instance = contractInstanceId(art.codeHash, paramsCbor);
  const stdlib = await import("@freenetorg/freenet-stdlib");
  const { ContractKey, GetRequest } = stdlib as {
    ContractKey: new (instance: Uint8Array, code?: Uint8Array) => {
      get_contract_key: () => unknown;
      encode: () => string;
    };
    GetRequest: new (
      key: unknown,
      fetchContract?: boolean,
      subscribe?: boolean,
      blockingSubscribe?: boolean,
    ) => unknown;
  };
  const key = new ContractKey(instance, art.codeHash);
  let st: number[] | Uint8Array | undefined;
  try {
    const resp = await api.get(new GetRequest(key, false, false, false));
    st = resp.state;
  } catch (e) {
    console.log("[aegis/vault-sync] get miss/empty:", e);
    return { state: new Uint8Array(0), found: false };
  }
  // Outside the try: an unreadable state is an error, not a missing contract.
  return { state: leadingCborItem(st ?? []), found: true };
}

/**
 * Put or update VaultSync state for this owner.
 * First publish uses Put (with WASM); later updates use Update(State).
 */
export async function publishVaultSyncState(
  api: FreenetContractApi,
  paramsCbor: Uint8Array,
  stateCbor: Uint8Array,
  opts?: { forcePut?: boolean; exists?: boolean },
): Promise<{ instanceB58: string; didPut: boolean; pending: boolean }> {
  const art = await loadVaultSyncArtifacts();
  const instance = contractInstanceId(art.codeHash, paramsCbor);
  const instanceB58 = instanceIdB58(instance);

  const stdlib = await import("@freenetorg/freenet-stdlib");
  const {
    ContractKey,
    ContractContainer,
    ContractType,
    WasmContractV1,
    PutRequest,
    GetRequest,
  } = stdlib as {
    ContractKey: new (instance: Uint8Array, code?: Uint8Array) => {
      get_contract_key: () => unknown;
      encode: () => string;
    };
    ContractContainer: new (t: unknown, c: unknown) => unknown;
    ContractType: { WasmContractV1: unknown };
    WasmContractV1: new (
      data: unknown,
      parameters: number[],
      key: unknown,
    ) => unknown;
    PutRequest: new (
      container: unknown,
      state: number[],
      related: unknown,
      subscribe?: boolean,
      blocking?: boolean,
    ) => unknown;
    GetRequest: new (
      key: unknown,
      fetchContract?: boolean,
      subscribe?: boolean,
      blockingSubscribe?: boolean,
    ) => unknown;
  };

  // ContractCode shape used by WasmContractV1
  const common = await import("@freenetorg/freenet-stdlib/common");
  const { ContractCodeT } = common as {
    ContractCodeT: new (data: number[], codeHash: number[]) => unknown;
  };
  // freenet-stdlib 0.4: Put.related_contracts is a required table; null fails
  // to encode ("FlatBuffers: field 8 must be set") and the Put is never sent.
  const clientRequest = await import("@freenetorg/freenet-stdlib/client-request");
  const { RelatedContractsT } = clientRequest as {
    RelatedContractsT: new (contracts?: unknown[]) => unknown;
  };

  const key = new ContractKey(instance, art.codeHash);
  const stateArr = toNumArr(stateCbor);
  const paramsArr = toNumArr(paramsCbor);

  let exists = opts?.exists ?? false;
  if (!opts?.forcePut && opts?.exists === undefined) {
    try {
      await api.get(new GetRequest(key, false, false, false));
      exists = true;
    } catch {
      exists = false;
    }
  }

  if (exists) {
    const pending = await sendUpdate(api, key, stateCbor);
    console.log("[aegis/vault-sync] updated", instanceB58.slice(0, 12) + "…");
    return { instanceB58, didPut: false, pending };
  }

  const code = new ContractCodeT(toNumArr(art.wasm), toNumArr(art.codeHash));
  const wasmContract = new WasmContractV1(code, paramsArr, key);
  const container = new ContractContainer(
    ContractType.WasmContractV1,
    wasmContract,
  );
  let pending = false;
  await api
    .put(new PutRequest(container, stateArr, new RelatedContractsT([]), true, false))
    .catch(async (e: unknown) => {
      await confirmLocal(api, key, stateCbor, e);
      pending = true;
    });
  console.log("[aegis/vault-sync] put", instanceB58.slice(0, 12) + "…");
  return { instanceB58, didPut: true, pending };
}

/**
 * The node stores the state locally at once but answers a Put/Update only
 * after network routing finishes (46 s to 2 min observed on 0.2.162), while
 * freenet-stdlib gives up on every request after a fixed 30 s. On that
 * timeout, read the contract back: the node serves its local copy at once,
 * and if it already holds exactly our state, the publish succeeded.
 * Otherwise rethrows `e`.
 */
async function confirmLocal(
  api: FreenetContractApi,
  key: unknown,
  stateCbor: Uint8Array,
  e: unknown,
): Promise<void> {
  if (!(e instanceof Error) || e.message !== "Request timeout") throw e;
  const stdlib = await import("@freenetorg/freenet-stdlib");
  const { GetRequest } = stdlib as {
    GetRequest: new (
      key: unknown,
      fetchContract?: boolean,
      subscribe?: boolean,
      blockingSubscribe?: boolean,
    ) => unknown;
  };
  let held: Uint8Array;
  try {
    const resp = await api.get(new GetRequest(key, false, false, false));
    held = toBytes(resp.state);
  } catch {
    throw e;
  }
  if (!bytesEqual(held, stateCbor)) throw e;
  console.log("[aegis/vault-sync] node holds our state; network confirmation still pending");
}

/** Update(State) at `key`. Resolves to true if network confirmation is pending. */
async function sendUpdate(
  api: FreenetContractApi,
  key: unknown,
  stateCbor: Uint8Array,
): Promise<boolean> {
  const stdlib = await import("@freenetorg/freenet-stdlib");
  const { UpdateRequest, UpdateData, UpdateDataType, StateUpdate } = stdlib as {
    UpdateRequest: new (key: unknown, update: unknown) => unknown;
    UpdateData: new (t: unknown, body: unknown) => unknown;
    UpdateDataType: { StateUpdate: unknown };
    StateUpdate: new (state: number[]) => unknown;
  };
  const update = new UpdateData(
    UpdateDataType.StateUpdate,
    new StateUpdate(toNumArr(stateCbor)),
  );
  let pending = false;
  await api.update(new UpdateRequest(key, update)).catch(async (e: unknown) => {
    await confirmLocal(api, key, stateCbor, e);
    pending = true;
  });
  return pending;
}

/** Contract key of this vault's sync contract under an earlier code hash. */
async function earlierContractKey(
  codeHash: Uint8Array,
  paramsCbor: Uint8Array,
): Promise<unknown> {
  const stdlib = await import("@freenetorg/freenet-stdlib");
  const { ContractKey } = stdlib as {
    ContractKey: new (instance: Uint8Array, code?: Uint8Array) => unknown;
  };
  return new ContractKey(contractInstanceId(codeHash, paramsCbor), codeHash);
}

type EarlierRead =
  | { kind: "absent" }
  /** The Get failed, so it is unknown whether the contract exists. */
  | { kind: "unknown" }
  /** The contract exists, but its state cannot be read. */
  | { kind: "unreadable" }
  | { kind: "state"; state: Uint8Array };

/** Read one earlier address. Never rejects. */
async function readEarlierVaultSync(
  api: FreenetContractApi,
  contract: EarlierVaultSyncContract,
  paramsCbor: Uint8Array,
): Promise<EarlierRead> {
  const label = `[aegis/vault-sync] earlier contract (${contract.version})`;
  let st: number[] | Uint8Array | undefined;
  try {
    const key = await earlierContractKey(contract.codeHash, paramsCbor);
    const stdlib = await import("@freenetorg/freenet-stdlib");
    const { GetRequest } = stdlib as {
      GetRequest: new (
        key: unknown,
        fetchContract?: boolean,
        subscribe?: boolean,
        blockingSubscribe?: boolean,
      ) => unknown;
    };
    st = (await api.get(new GetRequest(key, false, false, false))).state;
  } catch (e) {
    if (isContractNotFound(e)) return { kind: "absent" };
    console.log(`${label}: get failed:`, e);
    return { kind: "unknown" };
  }
  try {
    return { kind: "state", state: leadingCborItem(st ?? []) };
  } catch (e) {
    console.log(`${label}: unreadable state:`, e);
    return { kind: "unreadable" };
  }
}

/**
 * Update an earlier address where a contract was found. Never a Put: an earlier
 * contract is not created again.
 */
async function updateEarlierVaultSync(
  api: FreenetContractApi,
  contract: EarlierVaultSyncContract,
  paramsCbor: Uint8Array,
  stateCbor: Uint8Array,
): Promise<void> {
  const key = await earlierContractKey(contract.codeHash, paramsCbor);
  await sendUpdate(api, key, stateCbor);
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Full network sync round-trip for Freenet mode.
 * Caller supplies unlocked-session SyncWithRemote via `syncFn`.
 */
export async function freenetVaultSyncRoundTrip(
  api: FreenetContractApi,
  syncFn: (remoteState: Uint8Array) => Promise<{
    type: string;
    action?: string;
    detail?: string;
    remote_revisions?: number;
    contract_state?: number[] | Uint8Array;
    owner_verifying_key?: number[] | Uint8Array;
    sync_params?: number[] | Uint8Array;
    message?: string;
  }>,
  opts?: {
    /** Parsed JSON of a history file, for tests. Goes through the same strict
     *  parser. Default: load the staged file. */
    history?: unknown;
  },
): Promise<string> {
  // Probe with empty remote to get params (requires unlocked vault)
  const probe = await syncFn(new Uint8Array(0));
  if (probe.type === "error") {
    throw new Error(probe.message ?? "sync failed");
  }
  if (probe.type !== "synced") {
    throw new Error(`unexpected sync response: ${probe.type}`);
  }

  const params = toBytes(probe.sync_params);
  const ownerVk = toBytes(probe.owner_verifying_key);
  if (params.length === 0 || ownerVk.length !== 32) {
    // Local-only path produced no identity (shouldn't happen on freenet dispatch)
    return `local ${probe.action}: ${probe.detail} (${probe.remote_revisions ?? 0} rev) — no owner key for mesh`;
  }

  // Loaded before any node request, so that a bad history sends nothing.
  const { codeHash } = await loadVaultSyncArtifacts();
  const history =
    opts?.history === undefined
      ? await loadVaultSyncHistory(codeHash)
      : parseVaultSyncHistory(opts.history, codeHash);

  // All Gets are sent together: a slow address does not delay the others.
  const [{ state: remote, found }, earlier] = await Promise.all([
    getRemoteVaultSyncStateFound(api, params),
    Promise.all(
      history.map(async (contract) => ({
        contract,
        read: await readEarlierVaultSync(api, contract, params),
      })),
    ),
  ]);
  let readFailed = earlier.some(
    ({ read }) => read.kind === "unknown" || read.kind === "unreadable",
  );

  // Successful answers in call order. Merge earlier states first, then current.
  const answers = [probe];
  for (const { contract, read } of earlier) {
    if (read.kind !== "state" || read.state.length === 0) continue;
    const label = `[aegis/vault-sync] earlier contract (${contract.version}): merge failed:`;
    try {
      const answer = await syncFn(read.state);
      if (answer.type === "synced") {
        answers.push(answer);
        continue;
      }
      console.log(label, answer.message ?? answer.type);
    } catch (e) {
      console.log(label, e);
    }
    readFailed = true;
  }
  if (remote.length > 0) {
    const answer = await syncFn(remote);
    if (answer.type === "error") {
      throw new Error(answer.message ?? "sync merge failed");
    }
    if (answer.type !== "synced") {
      throw new Error(`unexpected merge response: ${answer.type}`);
    }
    answers.push(answer);
  }
  const merged = answers[answers.length - 1]!;
  const unreadNote = readFailed ? " · an older copy of this vault was not read" : "";

  const state = toBytes(merged.contract_state);
  const paramsFinal = toBytes(merged.sync_params);
  if (state.length === 0 || paramsFinal.length === 0) {
    return `${merged.action}: ${merged.detail} (${merged.remote_revisions} rev) — nothing to publish${unreadNote}`;
  }

  // The probe (empty remote) already folds local changes into the delegate's
  // persistent sync buffer and reports "pushed"; a later call then sees them
  // as present and says "up_to_date". Report the step that did the work.
  const shown =
    merged.action === "up_to_date"
      ? ([...answers]
          .reverse()
          .find((a) => a.action && a.action !== "up_to_date") ?? merged)
      : merged;

  const { instanceB58, didPut, pending } = await publishVaultSyncState(
    api,
    paramsFinal,
    state,
    { exists: found },
  );

  let publishFailed = false;
  for (const { contract, read } of earlier) {
    if (read.kind === "absent") continue;
    if (read.kind === "unknown") {
      publishFailed = true;
      continue;
    }
    try {
      await updateEarlierVaultSync(api, contract, params, state);
    } catch (e) {
      console.log(
        `[aegis/vault-sync] earlier contract (${contract.version}): update failed:`,
        e,
      );
      publishFailed = true;
    }
  }
  const unpublishedNote = publishFailed
    ? " · devices on earlier app versions do not have these changes yet"
    : "";

  const ownerShort = shortOwnerId(ownerVk);
  return (
    `${shown.action}: ${shown.detail} (${merged.remote_revisions} rev) · ` +
    `mesh ${didPut ? "put" : "update"}${pending ? " (stored on this node; network still confirming)" : ""} · owner ${ownerShort}… · id ${instanceB58.slice(0, 10)}…` +
    unreadNote +
    unpublishedNote
  );
}

function toBytes(raw: number[] | Uint8Array | undefined | null): Uint8Array {
  if (!raw) return new Uint8Array(0);
  if (raw instanceof Uint8Array) return raw;
  return new Uint8Array(raw);
}
