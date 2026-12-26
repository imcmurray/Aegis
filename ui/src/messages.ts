/**
 * Mirror of aegis-common VaultRequest / VaultResponse.
 */

import { storageGet, storageSet } from "./storage";
export type KdfProfile = "interactive" | "mobile" | "high" | "test";

export interface GeneratorPolicy {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  memorable: boolean;
  word_count: number;
}

export interface Folder {
  id: string;
  name: string;
  parent: string | null;
  created_at: number;
  updated_at: number;
}

export interface PasswordHistoryItem {
  password: string;
  changed_at: number;
}

export interface Entry {
  id: string;
  folder_id: string | null;
  name: string;
  urls: string[];
  username: string;
  password: string;
  notes: string;
  custom_fields: { id: string; name: string; value: string; kind: string }[];
  tags: string[];
  /** Base32 TOTP secret (optional). */
  totp_secret?: string | null;
  /** Previous passwords (newest first). */
  password_history?: PasswordHistoryItem[];
  created_at: number;
  updated_at: number;
}

/** Remote change log (D22): device-local, never synced, never contains secret values. */
export type RemoteChangeKind = "added" | "modified" | "deleted";

export interface FieldChange {
  /** "name"|"username"|"password"|"urls"|"notes"|"tags"|"folder"|"totp"|"custom:<field id>" */
  field: string;
  /** Custom fields only: display name. */
  label?: string;
  old?: string | string[];
  new?: string | string[];
}

export interface RemoteChange {
  entry_id: string;
  kind: RemoteChangeKind;
  changed_at: number;
  recorded_at?: number;
  /** Deleted records only. */
  entry_name?: string;
  fields?: FieldChange[];
}

export interface RemoteChangeSummary {
  kind: RemoteChangeKind;
  changed_at: number;
}

export interface EntrySummary {
  id: string;
  folder_id: string | null;
  name: string;
  urls: string[];
  username: string;
  tags: string[];
  updated_at: number;
  /** Feature flags for list pills (no secret values). */
  has_password?: boolean;
  has_username?: boolean;
  has_totp?: boolean;
  has_notes?: boolean;
  has_url?: boolean;
  custom_field_count?: number;
  has_history?: boolean;
  /** Set when another device added/changed this entry and it has not been opened yet. */
  remote_change?: RemoteChangeSummary;
}

/** Evidence that the caller may replace the current vault (D23). */
export type OwnerProof =
  | { kind: "passphrase"; passphrase: string }
  | { kind: "recovery_kit"; kit: Uint8Array; recovery_secret: string };

export type VaultRequest =
  | { op: "create_vault"; passphrase: string; kdf_profile?: KdfProfile }
  | { op: "unlock"; passphrase: string }
  | { op: "lock" }
  | { op: "status" }
  | { op: "list_summaries"; query?: string | null }
  | { op: "get_entry"; id: string }
  | { op: "upsert_entry"; entry: Entry }
  | { op: "delete_entry"; id: string }
  | { op: "upsert_folder"; folder: Folder }
  | { op: "delete_folder"; id: string }
  | { op: "list_folders" }
  | { op: "generate_password"; policy?: GeneratorPolicy }
  | { op: "generate_totp"; secret: string; period?: number; digits?: number }
  | { op: "export_encrypted"; passphrase: string }
  | {
      op: "import_encrypted";
      blob: number[] | Uint8Array;
      passphrase: string;
      /** Independent live-vault passphrase (D18). Required for v1 and v2 restore. */
      new_passphrase?: string | null;
      /** Wipe existing vault and replace (re-sync another browser). */
      replace?: boolean;
      /** Delegate only, for replace: sent as the envelope's `proof`. */
      owner_proof?: OwnerProof;
    }
  /** Freenet only (D23): move the vault to this web app, after a Freenet prompt. */
  | { op: "take_over_vault"; passphrase: string }
  | {
      op: "preview_import";
      blob: number[] | Uint8Array;
      passphrase: string;
      /** Local master passphrase if different from export passphrase. */
      local_passphrase?: string | null;
    }
  | { op: "get_audit_log"; limit?: number }
  | { op: "sync_now" }
  /** Merge remote VaultSyncState CBOR then sync; returns contract blob to publish. */
  | { op: "sync_with_remote"; remote_state?: number[] | Uint8Array }
  | {
      op: "change_passphrase";
      current_passphrase: string;
      new_passphrase: string;
      kdf_profile?: KdfProfile;
    }
  | { op: "password_health" }
  | { op: "generate_recovery_key"; kdf_profile?: KdfProfile }
  | { op: "export_recovery_kit" }
  | {
      op: "import_recovery_kit";
      kit: number[] | Uint8Array;
      recovery_secret: string;
      new_passphrase: string;
      backup?: number[] | Uint8Array;
      backup_passphrase?: string | null;
    }
  | { op: "unlock_with_recovery"; recovery_key: string }
  | { op: "revoke_recovery_key" }
  | { op: "migrate_vault"; passphrase: string }
  | {
      op: "migrate_vault_with_recovery";
      recovery_key: string;
      new_v2_passphrase: string;
    }
  | { op: "rotate_keys"; passphrase: string; recovery_key?: string | null }
  | { op: "export_share_identity" }
  | {
      op: "create_share";
      entry_id: string;
      recipient_identity: number[] | Uint8Array;
    }
  | {
      op: "open_share";
      envelope: number[] | Uint8Array;
      expected_sender_identity?: number[] | Uint8Array;
    }
  /** Freenet delegate upgrade (D20): export encrypted-at-rest records. */
  | { op: "export_for_upgrade" }
  /** Freenet delegate upgrade (D20): import a snapshot into an empty delegate. */
  | { op: "import_upgrade_snapshot"; snapshot: Uint8Array | number[] }
  /** Link a device (D21), device A: mint a one-time link code + sealed offer. */
  | { op: "create_link_offer" }
  /** Link a device (D21), device A: sign a tombstone for a code. */
  | { op: "sign_link_state"; code: string; seq: number; kind: "tombstone" }
  /** Link a device (D21): derive the link-drop contract params from a code. */
  | { op: "link_locate"; code: string }
  /** Link a device (D21), device B: install a vault from a fetched offer. */
  | {
      op: "accept_link";
      code: string;
      state: Uint8Array | number[];
      passphrase: string;
    }
  /** Remote change log (D22): the user has seen this entry's remote change. */
  | { op: "ack_remote_change"; id: string }
  /** Remote change log (D22): entries another device removed. */
  | { op: "list_removed_remote" }
  /** Remote change log (D22): dismiss the removed-entries notice. */
  | { op: "ack_removed_remote" };

/** Decoded link-drop contract state (see common/src/link.rs). */
export interface LinkDropState {
  seq: number;
  kind: "offer" | "ack" | "tombstone";
  body: Uint8Array;
  sig: Uint8Array;
}

/** Decoded delegate upgrade snapshot (see common/src/upgrade.rs). */
export interface UpgradeSnapshotV1 {
  v: 1;
  vault_id: Uint8Array;
  key_epoch: number;
  records: [Uint8Array, Uint8Array][];
}

/** Entry present on both sides but with differing fields (no secret values). */
export interface ImportEntryChange {
  id: string;
  name: string;
  local_name: string;
  backup_name: string;
  fields: string[];
  local_updated_at: number;
  backup_updated_at: number;
  newer: string;
}

export type HealthKind =
  | "empty"
  | "too_short"
  | "weak_charset"
  | "reused"
  | "common_password";

export interface HealthIssue {
  kind: HealthKind;
  entry_id: string;
  entry_name: string;
  detail: string;
}

export interface HealthReport {
  total_entries: number;
  issue_count: number;
  score: number;
  issues: HealthIssue[];
  reused_groups: number;
  empty_count: number;
  weak_count: number;
}

export type VaultResponse =
  | { type: "ok" }
  | {
      type: "status";
      has_vault: boolean;
      unlocked: boolean;
      vault_id: string | null;
      has_recovery?: boolean;
      vault_format?: string | null;
      needs_migration?: boolean;
    }
  | { type: "unlocked"; vault_id: string }
  | { type: "locked" }
  | { type: "summaries"; entries: EntrySummary[] }
  | { type: "entry"; entry: Entry; remote_change?: RemoteChange }
  | { type: "removed_remote"; entries: RemoteChange[] }
  | { type: "folders"; folders: Folder[] }
  | { type: "password"; password: string }
  | { type: "totp"; code: string; seconds_remaining: number; period: number }
  | { type: "export"; blob: Uint8Array | number[] }
  | {
      type: "import_preview";
      local_available: boolean;
      same_vault_id: boolean;
      local_vault_id: string | null;
      backup_vault_id: string;
      local_entry_count: number;
      backup_entry_count: number;
      local_updated_at: number | null;
      backup_updated_at: number;
      only_local: EntrySummary[];
      only_backup: EntrySummary[];
      changed: ImportEntryChange[];
      unchanged_count: number;
      folders_only_local: string[];
      folders_only_backup: string[];
      note?: string;
    }
  | {
      type: "audit";
      events: { ts: number; kind: string; entry_id?: string; detail: string }[];
    }
  | {
      type: "synced";
      action: string;
      remote_revisions: number;
      detail: string;
      /** VaultSyncState CBOR for contract Put (may be empty). */
      contract_state?: number[] | Uint8Array;
      /** Owner Ed25519 verifying key (32) — display / v1 Freenet identity. v2 hybrid identity is in sync_params. */
      owner_verifying_key?: number[] | Uint8Array;
      /** CBOR VaultSyncParams (v1) or VaultSyncParamsV2 (app AEGIS_VAULT_SYNC_V2). */
      sync_params?: number[] | Uint8Array;
      /** Entries this sync observed as changed by another device (D22). */
      remote_changed?: number;
    }
  | { type: "health"; report: HealthReport }
  | { type: "recovery_key"; recovery_key: string; kit?: Uint8Array | number[] }
  | { type: "migrated"; vault_id: string; recovery_secret: string }
  | {
      type: "rotated";
      vault_id: string;
      key_epoch: number;
      recovery_secret?: string | null;
    }
  | { type: "share_identity"; blob: Uint8Array | number[] }
  | { type: "share_envelope"; blob: Uint8Array | number[] }
  | { type: "upgrade_snapshot"; snapshot: Uint8Array | number[] }
  | {
      type: "link_offer";
      code: string;
      params: Uint8Array | number[];
      state: Uint8Array | number[];
      expires_at: number;
    }
  | { type: "link_state"; state: Uint8Array | number[] }
  | { type: "link_location"; params: Uint8Array | number[] }
  | {
      type: "linked";
      vault_id: string;
      device_id_hash: Uint8Array | number[];
      ack_state: Uint8Array | number[];
    }
  | { type: "error"; code: string; message: string };

/**
 * Freenet delegate IPC envelope (local UI<->delegate only, not persisted).
 * `token` is the opaque delegate-sealed session token (null when locked).
 */
export interface DelegateRequestEnvelope {
  v: 1;
  token: Uint8Array | null;
  req: VaultRequest;
  proof?: OwnerProof;
}

export interface DelegateResponseEnvelope {
  v: 1;
  token: Uint8Array | null;
  resp: VaultResponse;
}

export function emptyEntry(): Entry {
  const now = Math.floor(Date.now() / 1000);
  return {
    id: "",
    folder_id: null,
    name: "",
    urls: [],
    username: "",
    password: "",
    notes: "",
    custom_fields: [],
    tags: [],
    totp_secret: null,
    password_history: [],
    created_at: now,
    updated_at: now,
  };
}

export function emptyFolder(name = "New folder"): Folder {
  const now = Math.floor(Date.now() / 1000);
  return {
    id: "",
    name,
    parent: null,
    created_at: now,
    updated_at: now,
  };
}

export const defaultGeneratorPolicy: GeneratorPolicy = {
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  memorable: false,
  word_count: 5,
};

/** Seconds after copy before we try to clear the system clipboard. */
export const CLIPBOARD_CLEAR_SECONDS = 30;

export function randomFieldId(): string {
  const a = new Uint8Array(8);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Default idle seconds before auto-lock (unlocked vault). */
export const DEFAULT_AUTO_LOCK_SECONDS = 5 * 60;

const AUTO_LOCK_KEY = "aegis.settings.auto_lock_seconds";

export function getAutoLockSeconds(): number {
  const raw = storageGet(AUTO_LOCK_KEY);
  if (!raw) return DEFAULT_AUTO_LOCK_SECONDS;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 60) return DEFAULT_AUTO_LOCK_SECONDS;
  return Math.min(n, 60 * 60); // cap 1 hour
}

export function setAutoLockSeconds(secs: number): void {
  storageSet(AUTO_LOCK_KEY, String(Math.max(60, Math.min(secs, 3600))));
}
