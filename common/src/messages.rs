//! UI ↔ Vault Delegate message protocol (CBOR over ApplicationMessage payload).

use crate::crypto::{GeneratorPolicy, KdfProfile};
use crate::health::HealthReport;
use crate::remote_changes::RemoteChange;
use crate::types::{AuditEvent, Entry, EntryId, EntrySummary, Folder, FolderId};
use serde::{Deserialize, Serialize};

/// One entry that exists on both sides but differs (secret values never included).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportEntryChange {
    pub id: EntryId,
    /// Prefer backup name for display.
    pub name: String,
    pub local_name: String,
    pub backup_name: String,
    /// Field labels that differ: name, username, password, notes, urls, tags, folder, totp, custom_fields, history.
    pub fields: Vec<String>,
    pub local_updated_at: u64,
    pub backup_updated_at: u64,
    /// "local" | "backup" | "same" — which side has newer updated_at.
    pub newer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum VaultRequest {
    /// Create a new vault. Fails if one already exists in this delegate.
    CreateVault {
        passphrase: String,
        #[serde(default)]
        kdf_profile: KdfProfile,
    },
    Unlock {
        passphrase: String,
    },
    Lock,
    /// Whether a vault envelope exists and whether the session is unlocked.
    Status,
    ListSummaries {
        /// Optional substring filter (name, username, url, tags) — applied after decrypt.
        #[serde(default)]
        query: Option<String>,
    },
    GetEntry {
        id: EntryId,
    },
    UpsertEntry {
        entry: Entry,
    },
    DeleteEntry {
        id: EntryId,
    },
    UpsertFolder {
        folder: Folder,
    },
    DeleteFolder {
        id: FolderId,
    },
    ListFolders,
    GeneratePassword {
        #[serde(default)]
        policy: GeneratorPolicy,
    },
    /// Encrypted backup blob (MasterEnvelope + sealed vault), for offline export.
    ExportEncrypted {
        /// Passphrase used to re-wrap export (defaults to requiring unlocked session + this pw).
        passphrase: String,
    },
    ImportEncrypted {
        #[serde(with = "serde_bytes")]
        blob: Vec<u8>,
        /// Backup/export passphrase. Authenticates the file only. Never becomes
        /// the live-vault wrap by default. Historical v1 short passwords remain valid.
        passphrase: String,
        /// Independent live-vault passphrase (D18). Wraps the newly generated
        /// RootSecret. Required for both v1 `.aegis` and `AEGIS_BACKUP_V2` restore.
        /// Omitted/empty fails closed — never defaults to `passphrase`.
        #[serde(default)]
        new_passphrase: Option<String>,
        /// If true, wipe existing vault secrets and replace (re-sync another browser).
        #[serde(default)]
        replace: bool,
    },
    /// Decrypt a backup and compare to local without writing (replace dry-run).
    PreviewImport {
        #[serde(with = "serde_bytes")]
        blob: Vec<u8>,
        /// Passphrase used when the backup was exported.
        passphrase: String,
        /// Unlock local vault for comparison when locked.
        /// When omitted/empty, the export passphrase is tried first.
        #[serde(default)]
        local_passphrase: Option<String>,
    },
    GetAuditLog {
        #[serde(default)]
        limit: Option<u32>,
    },
    /// Push/pull encrypted vault via sync transport (file or secret-store MVR).
    SyncNow,
    /// Multi-device: merge optional remote VaultSyncState (contract CBOR), sync,
    /// return state blob for the UI to Put on the VaultSync contract.
    SyncWithRemote {
        /// CBOR-encoded [`crate::sync_types::VaultSyncState`] from the network.
        /// Empty = no remote yet (first publish). Only the leading CBOR item
        /// is read; bytes after it are ignored.
        #[serde(default, with = "serde_bytes")]
        remote_state: Vec<u8>,
    },
    /// Compute a TOTP code from a Base32 secret (does not log the secret).
    GenerateTotp {
        secret: String,
        #[serde(default)]
        period: Option<u64>,
        #[serde(default)]
        digits: Option<u32>,
    },
    /// Re-wrap MasterSecret under a new passphrase (vault DEK unchanged).
    ChangePassphrase {
        current_passphrase: String,
        new_passphrase: String,
        #[serde(default)]
        kdf_profile: Option<KdfProfile>,
    },
    /// Local password-health report (no network).
    PasswordHealth,
    /// Create/replace recovery key envelope; returns the key once (store offline).
    GenerateRecoveryKey {
        #[serde(default)]
        kdf_profile: Option<KdfProfile>,
    },
    /// Re-download the current Recovery Kit file (does not mint a new secret).
    ExportRecoveryKit,
    /// Identity-preserving recovery.
    ///
    /// Existing v2 vault: kit + secret + `new_passphrase` re-wraps the same
    /// RootSecret (lost-passphrase). Empty store: also requires a v2 backup for
    /// DATA (`backup` + `backup_passphrase`); the kit alone is not a restore.
    ImportRecoveryKit {
        #[serde(with = "serde_bytes")]
        kit: Vec<u8>,
        recovery_secret: String,
        new_passphrase: String,
        #[serde(default, with = "serde_bytes")]
        backup: Vec<u8>,
        #[serde(default)]
        backup_passphrase: Option<String>,
    },
    /// Unlock using a recovery key instead of the master passphrase.
    UnlockWithRecovery {
        recovery_key: String,
    },
    /// Remove recovery key envelope (cannot unlock via recovery afterward).
    RevokeRecoveryKey,
    /// Explicit live v1 → v2 migration (unlocked v1 session + passphrase).
    MigrateVault {
        passphrase: String,
    },
    /// Live v1 → v2 migration using the v1 recovery key (forgotten passphrase).
    MigrateVaultWithRecovery {
        recovery_key: String,
        new_v2_passphrase: String,
    },
    /// Explicit full RootSecret rotation (Phase 6). Never runs on unlock.
    RotateKeys {
        passphrase: String,
        /// If recovery is configured, supplying the current recovery secret
        /// re-wraps the new RootSecret under the same RecoverySecret. Omitted
        /// → a new RecoverySecret is minted and returned once.
        #[serde(default)]
        recovery_key: Option<String>,
    },
    /// Export this vault's hybrid share identity (X25519 + ML-KEM-768, hybrid-signed).
    ExportShareIdentity,
    /// Create a hybrid share envelope for one entry, addressed to a recipient identity.
    CreateShare {
        entry_id: crate::types::EntryId,
        #[serde(with = "serde_bytes")]
        recipient_identity: Vec<u8>,
    },
    /// Open a hybrid share envelope. `expected_sender_identity` is the sender's
    /// exported `SharePublicIdentityV2` (TOFU snapshot: vault_id + key_epoch +
    /// signing keys). Omitted/empty fails closed — wire keys are not trusted
    /// as a named sender.
    OpenShare {
        #[serde(with = "serde_bytes")]
        envelope: Vec<u8>,
        #[serde(default, with = "serde_bytes")]
        expected_sender_identity: Vec<u8>,
    },
    /// Delegate upgrade (D20): export the encrypted-at-rest vault records.
    /// Honoured only inside the IPC envelope with a valid WebApp session token.
    ExportForUpgrade {},
    /// Delegate upgrade (D20): import a snapshot into an empty store.
    ImportUpgradeSnapshot {
        #[serde(with = "serde_bytes")]
        snapshot: Vec<u8>,
    },
    /// Link a device (D21), device A: mint a one-time link code and a sealed,
    /// signed offer. Honoured only inside the IPC envelope with a valid WebApp token.
    CreateLinkOffer {},
    /// Link a device (D21), device A: sign a tombstone (or other small state) for a code.
    SignLinkState {
        code: String,
        seq: u64,
        kind: String,
    },
    /// Link a device (D21): derive the contract parameters from a code (pure).
    LinkLocate {
        code: String,
    },
    /// Link a device (D21), device B: install a vault from a fetched offer.
    AcceptLink {
        code: String,
        #[serde(with = "serde_bytes")]
        state: Vec<u8>,
        passphrase: String,
    },
    /// Web-app takeover (D23): move the vault to the calling web app, after a
    /// confirmation in the Freenet prompt. Delegate only.
    TakeOverVault {
        passphrase: String,
    },
    /// Remote change log (D22): the user has seen this entry's remote change.
    AckRemoteChange {
        id: EntryId,
    },
    /// Remote change log (D22): entries another device removed (not yet dismissed).
    ListRemovedRemote {},
    /// Remote change log (D22): dismiss the removed-entries notice.
    AckRemovedRemote {},
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VaultResponse {
    Ok,
    Status {
        has_vault: bool,
        unlocked: bool,
        vault_id: Option<String>,
        #[serde(default)]
        has_recovery: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_format: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        needs_migration: bool,
    },
    Unlocked {
        vault_id: String,
    },
    Locked,
    Summaries {
        entries: Vec<EntrySummary>,
    },
    Entry {
        entry: Entry,
        /// Pending remote change for this entry (added/modified), if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_change: Option<RemoteChange>,
    },
    /// Entries removed on another device (D22), newest first.
    RemovedRemote {
        entries: Vec<RemoteChange>,
    },
    Folders {
        folders: Vec<Folder>,
    },
    Password {
        password: String,
    },
    Totp {
        code: String,
        /// Seconds remaining in the current period.
        seconds_remaining: u32,
        period: u32,
    },
    Export {
        #[serde(with = "serde_bytes")]
        blob: Vec<u8>,
    },
    /// Safe comparison of local vault vs import backup (no secrets).
    ImportPreview {
        /// Whether local vault data was available for comparison.
        local_available: bool,
        same_vault_id: bool,
        local_vault_id: Option<String>,
        backup_vault_id: String,
        local_entry_count: u32,
        backup_entry_count: u32,
        local_updated_at: Option<u64>,
        backup_updated_at: u64,
        /// Entries only on this browser (lost if replace proceeds).
        only_local: Vec<EntrySummary>,
        /// Entries only in the backup (gained on replace).
        only_backup: Vec<EntrySummary>,
        /// Same id, different content (no secret values).
        changed: Vec<ImportEntryChange>,
        unchanged_count: u32,
        folders_only_local: Vec<String>,
        folders_only_backup: Vec<String>,
        /// Human hint (e.g. could not open local vault).
        #[serde(default)]
        note: String,
    },
    Audit {
        events: Vec<AuditEvent>,
    },
    /// Result of a multi-device sync attempt.
    Synced {
        action: String,
        remote_revisions: u32,
        detail: String,
        /// Full VaultSyncState CBOR — UI should Put/Update this on VaultSync.
        /// Empty when the transport was file-only (dev) and no publish blob was built.
        #[serde(default, with = "serde_bytes")]
        contract_state: Vec<u8>,
        /// Ed25519 owner verifying key (32) — Freenet identity for this vault.
        #[serde(default, with = "serde_bytes")]
        owner_verifying_key: Vec<u8>,
        /// CBOR [`crate::sync_types::VaultSyncParams`] for contract instance address.
        #[serde(default, with = "serde_bytes")]
        sync_params: Vec<u8>,
        /// Entries this sync observed as changed by another device (D22).
        #[serde(default)]
        remote_changed: u32,
    },
    Health {
        report: HealthReport,
    },
    /// Shown only once when generating a recovery key — never logged server-side.
    /// `kit` is the `AEGIS_RECOVERY_V2` file. `recovery_key` is empty on re-export.
    RecoveryKey {
        recovery_key: String,
        #[serde(default, with = "serde_bytes")]
        kit: Vec<u8>,
    },
    /// Live v1→v2 migration result. `recovery_secret` shown once.
    Migrated {
        vault_id: String,
        recovery_secret: String,
    },
    /// Full cryptographic rotation result.
    Rotated {
        vault_id: String,
        key_epoch: u32,
        /// Present only when a new RecoverySecret was minted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery_secret: Option<String>,
    },
    ShareIdentity {
        #[serde(with = "serde_bytes")]
        blob: Vec<u8>,
    },
    ShareEnvelope {
        #[serde(with = "serde_bytes")]
        blob: Vec<u8>,
    },
    /// Delegate upgrade snapshot (D20); already encrypted at rest.
    UpgradeSnapshot {
        #[serde(with = "serde_bytes")]
        snapshot: Vec<u8>,
    },
    /// Link offer (D21): code shown once, contract params and the signed offer state.
    LinkOffer {
        code: String,
        #[serde(with = "serde_bytes")]
        params: Vec<u8>,
        #[serde(with = "serde_bytes")]
        state: Vec<u8>,
        expires_at: u64,
    },
    /// A signed link-drop state (D21).
    LinkState {
        #[serde(with = "serde_bytes")]
        state: Vec<u8>,
    },
    /// Link-drop contract parameters derived from a code (D21).
    LinkLocation {
        #[serde(with = "serde_bytes")]
        params: Vec<u8>,
    },
    /// Device B linked (D21). `ack_state` is the signed acknowledgement to publish.
    Linked {
        vault_id: String,
        #[serde(with = "serde_bytes")]
        device_id_hash: Vec<u8>,
        #[serde(with = "serde_bytes")]
        ack_state: Vec<u8>,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    NotFound,
    AlreadyExists,
    Locked,
    Unlocked,
    AuthFailed,
    InvalidRequest,
    Crypto,
    Storage,
    NotImplemented,
    Internal,
    MigrationRequired,
    VaultSyncMigrationDeferred,
    /// The vault belongs to a different Aegis web app (D23).
    OriginRefused,
}

impl VaultRequest {
    pub fn to_cbor(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out).map_err(|e| e.to_string())?;
        Ok(out)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        ciborium::from_reader(bytes).map_err(|e| e.to_string())
    }
}

impl VaultResponse {
    pub fn to_cbor(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        ciborium::into_writer(self, &mut out).map_err(|e| e.to_string())?;
        Ok(out)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        ciborium::from_reader(bytes).map_err(|e| e.to_string())
    }

    pub fn err(code: ErrorCode, message: impl Into<String>) -> Self {
        VaultResponse::Error {
            code,
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_response_cbor() {
        let req = VaultRequest::Status;
        let bytes = req.to_cbor().unwrap();
        let back = VaultRequest::from_cbor(&bytes).unwrap();
        assert_eq!(req, back);

        let resp = VaultResponse::Status {
            has_vault: true,
            unlocked: false,
            vault_id: Some("abc".into()),
            has_recovery: false,
            vault_format: None,
            needs_migration: false,
        };
        let bytes = resp.to_cbor().unwrap();
        let back = VaultResponse::from_cbor(&bytes).unwrap();
        assert_eq!(resp, back);
    }

    /// Golden vectors for TypeScript CBOR interop (`ui/src/cbor.test` / fixtures).
    #[test]
    fn golden_vectors_stable() {
        let cases: Vec<(&str, VaultRequest)> = vec![
            ("status", VaultRequest::Status),
            ("lock", VaultRequest::Lock),
            (
                "unlock",
                VaultRequest::Unlock {
                    passphrase: "secret".into(),
                },
            ),
            (
                "create_vault",
                VaultRequest::CreateVault {
                    passphrase: "secret".into(),
                    kdf_profile: KdfProfile::Test,
                },
            ),
            (
                "list_summaries_none",
                VaultRequest::ListSummaries { query: None },
            ),
            (
                "list_summaries_q",
                VaultRequest::ListSummaries {
                    query: Some("git".into()),
                },
            ),
            (
                "get_entry",
                VaultRequest::GetEntry {
                    id: "deadbeef".into(),
                },
            ),
            (
                "delete_entry",
                VaultRequest::DeleteEntry {
                    id: "deadbeef".into(),
                },
            ),
            ("list_folders", VaultRequest::ListFolders),
            ("sync_now", VaultRequest::SyncNow),
            ("export_for_upgrade", VaultRequest::ExportForUpgrade {}),
            (
                "import_upgrade_snapshot",
                VaultRequest::ImportUpgradeSnapshot {
                    snapshot: vec![1, 2, 3],
                },
            ),
            ("create_link_offer", VaultRequest::CreateLinkOffer {}),
            (
                "ack_remote_change",
                VaultRequest::AckRemoteChange { id: "e1".into() },
            ),
            ("list_removed_remote", VaultRequest::ListRemovedRemote {}),
            ("ack_removed_remote", VaultRequest::AckRemovedRemote {}),
            (
                "take_over_vault",
                VaultRequest::TakeOverVault {
                    passphrase: "pw".into(),
                },
            ),
            (
                "sign_link_state",
                VaultRequest::SignLinkState {
                    code: "AEGL-X".into(),
                    seq: 3,
                    kind: "tombstone".into(),
                },
            ),
            (
                "link_locate",
                VaultRequest::LinkLocate {
                    code: "AEGL-X".into(),
                },
            ),
            (
                "accept_link",
                VaultRequest::AcceptLink {
                    code: "AEGL-X".into(),
                    state: vec![4, 5, 6],
                    passphrase: "pw".into(),
                },
            ),
            (
                "generate_password",
                VaultRequest::GeneratePassword {
                    policy: GeneratorPolicy {
                        length: 20,
                        uppercase: true,
                        lowercase: true,
                        digits: true,
                        symbols: true,
                        memorable: false,
                        word_count: 5,
                    },
                },
            ),
        ];

        for (name, req) in cases {
            let bytes = req.to_cbor().unwrap();
            let round = VaultRequest::from_cbor(&bytes).unwrap();
            assert_eq!(round, req, "request {name}");
            // Ensure non-empty and starts with a CBOR map (major type 5 → 0xa0-0xbf or 0xb8..)
            assert!(!bytes.is_empty(), "{name} empty");
            let first = bytes[0];
            assert!(
                (0xa0..=0xbf).contains(&first) || first == 0xb8 || first == 0xb9,
                "{name}: expected map, got 0x{first:02x}"
            );
        }

        let resp_cases = vec![
            VaultResponse::Ok,
            VaultResponse::Locked,
            VaultResponse::Unlocked {
                vault_id: "vid".into(),
            },
            VaultResponse::Status {
                has_vault: false,
                unlocked: false,
                vault_id: None,
                has_recovery: false,
                vault_format: None,
                needs_migration: false,
            },
            VaultResponse::Password {
                password: "xY9!".into(),
            },
            VaultResponse::err(ErrorCode::Locked, "vault is locked"),
            VaultResponse::err(ErrorCode::OriginRefused, "other app"),
            VaultResponse::Export {
                blob: vec![0xde, 0xad, 0xbe, 0xef],
            },
            VaultResponse::UpgradeSnapshot {
                snapshot: vec![9, 8, 7],
            },
            VaultResponse::LinkOffer {
                code: "AEGL-X".into(),
                params: vec![1, 2],
                state: vec![3, 4],
                expires_at: 600,
            },
            VaultResponse::RemovedRemote { entries: vec![] },
            VaultResponse::RemovedRemote {
                entries: vec![RemoteChange {
                    entry_id: "e1".into(),
                    kind: crate::remote_changes::RemoteChangeKind::Deleted,
                    changed_at: 5,
                    recorded_at: 6,
                    entry_name: Some("GitHub".into()),
                    fields: vec![],
                }],
            },
            VaultResponse::Entry {
                entry: Entry::new("e1", "GitHub"),
                remote_change: Some(RemoteChange {
                    entry_id: "e1".into(),
                    kind: crate::remote_changes::RemoteChangeKind::Modified,
                    changed_at: 5,
                    recorded_at: 6,
                    entry_name: None,
                    fields: vec![crate::remote_changes::FieldChange {
                        field: "urls".into(),
                        label: None,
                        old: Some(crate::remote_changes::ChangeValue::List(vec!["a".into()])),
                        new: Some(crate::remote_changes::ChangeValue::List(vec!["b".into()])),
                    }],
                }),
            },
            VaultResponse::Synced {
                action: "pulled".into(),
                remote_revisions: 1,
                detail: String::new(),
                contract_state: vec![],
                owner_verifying_key: vec![],
                sync_params: vec![],
                remote_changed: 2,
            },
            VaultResponse::LinkState { state: vec![5, 6] },
            VaultResponse::LinkLocation { params: vec![7, 8] },
            VaultResponse::Linked {
                vault_id: "vid".into(),
                device_id_hash: vec![9; 32],
                ack_state: vec![1, 1],
            },
        ];
        for resp in resp_cases {
            let bytes = resp.to_cbor().unwrap();
            let round = VaultResponse::from_cbor(&bytes).unwrap();
            assert_eq!(round, resp);
        }
    }

    #[test]
    fn export_for_upgrade_golden() {
        let bytes = VaultRequest::ExportForUpgrade {}.to_cbor().unwrap();
        assert_eq!(
            hex::encode(bytes),
            "a1626f70726578706f72745f666f725f75706772616465"
        );
    }

    #[test]
    fn create_link_offer_golden() {
        let bytes = VaultRequest::CreateLinkOffer {}.to_cbor().unwrap();
        assert_eq!(
            hex::encode(bytes),
            "a1626f70716372656174655f6c696e6b5f6f66666572"
        );
    }

    #[test]
    fn print_golden_hex_for_ts() {
        // Run with: cargo test -p aegis-common print_golden_hex -- --nocapture
        let req = VaultRequest::Status;
        println!("STATUS_REQ={}", hex::encode(req.to_cbor().unwrap()));
        let req = VaultRequest::Unlock {
            passphrase: "secret".into(),
        };
        println!("UNLOCK_REQ={}", hex::encode(req.to_cbor().unwrap()));
        let resp = VaultResponse::Status {
            has_vault: true,
            unlocked: false,
            vault_id: Some("abc".into()),
            has_recovery: false,
            vault_format: None,
            needs_migration: false,
        };
        println!("STATUS_RESP={}", hex::encode(resp.to_cbor().unwrap()));
        let resp = VaultResponse::Export {
            blob: vec![1, 2, 3, 4],
        };
        println!("EXPORT_RESP={}", hex::encode(resp.to_cbor().unwrap()));
    }

    /// cbor-x may emit longer definite-length map headers (e.g. 0xb9 00 01 …).
    /// Ensure ciborium still accepts those encodings.
    #[test]
    fn decode_cborx_style_status_map() {
        // b9 00 01 = map(1 as u16), 62 6f 70 = "op", 66 73 74 61 74 75 73 = "status"
        let cborx = hex::decode("b90001626f7066737461747573").unwrap();
        let req = VaultRequest::from_cbor(&cborx).unwrap();
        assert_eq!(req, VaultRequest::Status);

        // Compact form from ciborium
        let compact = hex::decode("a1626f7066737461747573").unwrap();
        assert_eq!(
            VaultRequest::from_cbor(&compact).unwrap(),
            VaultRequest::Status
        );
    }
}
