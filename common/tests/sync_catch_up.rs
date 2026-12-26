//! Sync catch-up and merge tests. Included from `lib.rs` with `#[path]`.
//!
//! B is a clone of A's store, unlocked with a different `device_id`.

use crate::crdt::VersionVector;
use crate::crypto::hybrid_sign::{HybridSyncIdentityV2, HybridSyncSigner};
use crate::crypto::kdf::Argon2ParamsV2;
use crate::crypto::secret::{OperationalKeys, RootSecret};
use crate::crypto::CryptoError;
use crate::messages::{VaultRequest, VaultResponse};
use crate::session_v2::{VaultSessionV2, SECRET_VAULT_V2};
use crate::sync::{merge_docs, StoreSyncBuffer, SyncAction, SyncReport};
use crate::sync_types::{
    encode_cbor as v1_encode, EncryptedRevision, VaultSyncState, MAX_SYNC_STATE,
};
use crate::sync_v2::{
    check_monotonic, decode_cbor, decode_state_v2, encode_cbor, encode_state_v2_file,
    open_doc_from_sync_v2,
    seal_doc_for_sync_v2, sign_revision_v2, sync_vault_v2, verify_revision_against_params,
    verify_transition_v2, EncryptedRevisionV2, StoreSyncBufferV2, SyncAcceptedTableV2,
    VaultSyncParamsV2, VaultSyncStateV2, SECRET_SYNC_ACCEPTED_V2, SECRET_SYNC_COUNTER_V2,
    SECRET_SYNC_STATE_V2, SECRET_SYNC_TRANSITION_V2,
};
use crate::types::{unix_now, Entry, Folder, Tombstone, VaultDocument};
use crate::vault::{dispatch, ActiveSession, MemoryStore, SecretStore, StoreOp};

const PW: &str = "correct horse battery staple";
/// Key epochs of a new vault, and after one and two rotations.
const E1: u32 = crate::crypto::KEY_EPOCH_INITIAL;
const E2: u32 = E1 + 1;
const E3: u32 = E1 + 2;

// ---------------------------------------------------------------- helpers

struct Dev {
    store: MemoryStore,
    session: Option<ActiveSession>,
}

#[derive(Debug)]
struct Synced {
    action: String,
    detail: String,
    state: Vec<u8>,
    revisions: u32,
    remote_changed: u32,
}

impl Dev {
    fn new() -> Self {
        let mut store = MemoryStore::default();
        let s = VaultSessionV2::create_with_params(
            &mut store,
            PW,
            Argon2ParamsV2::insecure_for_tests(),
        )
        .expect("create");
        Dev {
            store,
            session: Some(ActiveSession::V2(s)),
        }
    }

    /// Another device on the same vault, with its own `device_id`.
    fn spawn(&self, device_id: &str) -> Dev {
        let mut store = self.store.clone();
        let mut s = VaultSessionV2::unlock(&mut store, PW).expect("unlock");
        s.doc.meta.device_id = device_id.into();
        s.persist(&mut store).expect("persist device id");
        Dev {
            store,
            session: Some(ActiveSession::V2(s)),
        }
    }

    fn v2(&self) -> &VaultSessionV2 {
        match self.session.as_ref() {
            Some(ActiveSession::V2(s)) => s,
            _ => panic!("v2 session expected"),
        }
    }

    fn v2_mut(&mut self) -> &mut VaultSessionV2 {
        match self.session.as_mut() {
            Some(ActiveSession::V2(s)) => s,
            _ => panic!("v2 session expected"),
        }
    }

    fn doc(&self) -> &VaultDocument {
        &self.v2().doc
    }

    fn device_id(&self) -> String {
        self.doc().meta.device_id.clone()
    }

    fn req(&mut self, r: VaultRequest) -> VaultResponse {
        dispatch(&mut self.store, &mut self.session, r)
    }

    fn ok(&mut self, r: VaultRequest) {
        let resp = self.req(r);
        assert!(matches!(resp, VaultResponse::Ok), "{resp:?}");
    }

    fn add(&mut self, id: &str) {
        self.ok(VaultRequest::UpsertEntry {
            entry: Entry::new(id, id),
        });
    }

    fn delete(&mut self, id: &str) {
        self.ok(VaultRequest::DeleteEntry { id: id.into() });
    }

    /// Edit with an explicit `updated_at`, `offset` seconds after now.
    fn edit_later(&mut self, id: &str, name: &str, offset: u64) {
        let at = unix_now() + offset;
        let s = self.v2_mut();
        let e = s.doc.entries.get_mut(id).expect("entry");
        e.name = name.into();
        e.updated_at = at;
        s.doc.meta.updated_at = at;
    }

    fn name_of(&self, id: &str) -> Option<String> {
        self.doc().entries.get(id).map(|e| e.name.clone())
    }

    fn ids(&self) -> Vec<String> {
        self.doc().entries.keys().cloned().collect()
    }

    fn sync_with(&mut self, remote: &[u8]) -> Synced {
        match self.req(VaultRequest::SyncWithRemote {
            remote_state: remote.to_vec(),
        }) {
            VaultResponse::Synced {
                action,
                detail,
                contract_state,
                remote_revisions,
                remote_changed,
                ..
            } => Synced {
                action,
                detail,
                state: contract_state,
                revisions: remote_revisions,
                remote_changed,
            },
            other => panic!("sync: {other:?}"),
        }
    }

    fn sync(&mut self) -> Synced {
        self.sync_with(&[])
    }

    fn keys(&self) -> &OperationalKeys {
        self.v2().keys_for_test()
    }

    fn vault_id(&self) -> [u8; 16] {
        self.v2().vault_id()
    }

    fn epoch(&self) -> u32 {
        self.v2().key_epoch()
    }

    fn signer(&self) -> HybridSyncSigner {
        HybridSyncSigner::from_operational_keys(self.keys())
    }

    fn identity(&self) -> HybridSyncIdentityV2 {
        self.signer().identity()
    }

    /// A correctly signed revision of this vault holding `doc`.
    fn forge(
        &self,
        device: &str,
        counter: u64,
        parent: [u8; 32],
        doc: &VaultDocument,
    ) -> EncryptedRevisionV2 {
        let ct = seal_doc_for_sync_v2(self.keys(), self.vault_id(), self.epoch(), doc).unwrap();
        sign_revision_v2(
            &self.signer(),
            self.vault_id(),
            self.epoch(),
            device,
            counter,
            parent,
            ct,
        )
        .unwrap()
    }

    fn stored(&self) -> VaultSyncStateV2 {
        decode_state_v2(&self.store.get(SECRET_SYNC_STATE_V2).expect("stored state")).unwrap()
    }

    fn put_stored(&mut self, state: &VaultSyncStateV2) {
        self.store
            .set(SECRET_SYNC_STATE_V2, &encode_cbor(state).unwrap());
    }

    fn accepted(&self) -> SyncAcceptedTableV2 {
        decode_cbor(&self.store.get(SECRET_SYNC_ACCEPTED_V2).expect("accepted")).unwrap()
    }

    fn sync_records(&self) -> Vec<Option<Vec<u8>>> {
        [
            SECRET_SYNC_STATE_V2,
            SECRET_SYNC_ACCEPTED_V2,
            SECRET_SYNC_COUNTER_V2,
            SECRET_SYNC_TRANSITION_V2,
            SECRET_VAULT_V2,
        ]
        .iter()
        .map(|k| self.store.get(k))
        .collect()
    }

    fn rotate(&mut self) {
        let r = self.req(VaultRequest::RotateKeys {
            passphrase: PW.into(),
            recovery_key: None,
        });
        assert!(matches!(r, VaultResponse::Rotated { .. }), "{r:?}");
    }

    fn audit_details(&mut self) -> Vec<String> {
        match self.req(VaultRequest::GetAuditLog { limit: None }) {
            VaultResponse::Audit { events } => events.into_iter().map(|e| e.detail).collect(),
            other => panic!("audit: {other:?}"),
        }
    }
}

fn state_of(revisions: Vec<EncryptedRevisionV2>) -> Vec<u8> {
    encode_cbor(&VaultSyncStateV2 {
        revisions,
        transitions: Vec::new(),
    })
    .unwrap()
}

fn decode(bytes: &[u8]) -> VaultSyncStateV2 {
    decode_state_v2(bytes).unwrap()
}

fn rev_of<'a>(state: &'a VaultSyncStateV2, device: &str, epoch: u32) -> &'a EncryptedRevisionV2 {
    state
        .revisions
        .iter()
        .find(|r| r.device_id == device && r.key_epoch == epoch)
        .unwrap_or_else(|| panic!("no revision for {device} at epoch {epoch}"))
}

/// Same rules as `validate_state_v2` in the VaultSync contract.
fn assert_contract_accepts(bytes: &[u8], identity: &HybridSyncIdentityV2) {
    let state: VaultSyncStateV2 = decode_cbor(bytes).expect("decode");
    let params = VaultSyncParamsV2::from_identity(identity);
    params.validate().expect("params");
    assert!(state.revisions.len() <= 8, "revision limit");
    assert!(state.transitions.len() <= 8, "transition limit");
    for t in &state.transitions {
        verify_transition_v2(t).expect("transition");
        assert!(
            &t.new_identity == identity || &t.old_identity == identity,
            "transition does not touch the params identity"
        );
    }
    for r in &state.revisions {
        verify_revision_against_params(&params, r).expect("revision");
    }
}

/// The document inside `device`'s revision in a published state.
fn published_doc(dev: &Dev, bytes: &[u8]) -> VaultDocument {
    let state = decode(bytes);
    let rev = rev_of(&state, &dev.device_id(), dev.epoch());
    open_doc_from_sync_v2(dev.keys(), dev.vault_id(), dev.epoch(), &rev.ciphertext).unwrap()
}

/// A with entry `e1`, synced once; B has pulled it.
fn pair() -> (Dev, Dev) {
    let mut a = Dev::new();
    a.add("e1");
    let s = a.sync();
    let mut b = a.spawn("device-b");
    b.sync_with(&s.state);
    (a, b)
}

/// A and B with each their own revision, both holding `e1` and `from-b`.
/// Returns B's last contract state.
fn pair_both_published() -> (Dev, Dev, Vec<u8>) {
    let (mut a, mut b) = pair();
    b.add("from-b");
    let s = b.sync();
    assert_eq!(s.action, "pushed");
    a.sync_with(&s.state);
    (a, b, s.state)
}

/// A correctly signed direct successor of A's revision whose parent does not match.
fn wrong_parent_successor(a: &Dev, b: &Dev) -> EncryptedRevisionV2 {
    let prev = b
        .accepted()
        .get(&a.device_id(), a.epoch())
        .expect("B accepted A")
        .counter;
    let mut doc = a.doc().clone();
    doc.entries
        .insert("intruder".into(), Entry::new("intruder", "intruder"));
    a.forge(&a.device_id(), prev + 1, [7u8; 32], &doc)
}

// ---------------------------------------------------------------- AC1, AC2

#[test]
fn device_catches_up_after_missing_several_revisions() {
    let (mut a, mut b) = pair();
    let mut latest = Vec::new();
    for i in 0..4 {
        a.add(&format!("new{i}"));
        latest = a.sync().state;
    }
    let s = b.sync_with(&latest);
    for i in 0..4 {
        assert!(b.doc().entries.contains_key(&format!("new{i}")), "{s:?}");
    }
    assert_eq!(s.action, "pulled", "{s:?}");
    assert!(!s.detail.contains("refused"), "{s:?}");
}

#[test]
fn stored_revision_ahead_of_accepted_counter_is_applied_on_next_sync() {
    let (mut a, mut b) = pair();
    for i in 0..3 {
        a.add(&format!("new{i}"));
        a.sync();
    }
    let n = b.accepted().get(&a.device_id(), E1).unwrap().counter;
    let ahead = a.stored();
    assert_eq!(rev_of(&ahead, &a.device_id(), E1).counter, n + 3);
    b.put_stored(&ahead);

    let s = b.sync();
    assert_eq!(s.action, "pulled", "{s:?}");
    for i in 0..3 {
        assert!(b.doc().entries.contains_key(&format!("new{i}")));
    }
    assert_eq!(b.accepted().get(&a.device_id(), E1).unwrap().counter, n + 3);
}

// ---------------------------------------------------------------- AC3

#[test]
fn check_monotonic_gap_and_successor_rules() {
    let a = Dev::new();
    let doc = a.doc().clone();
    let mut accepted = SyncAcceptedTableV2::default();
    let prev_hash = [3u8; 32];
    accepted.record("d".into(), E1, 5, prev_hash);
    let check = |c: u64, p: [u8; 32]| check_monotonic(&accepted, &a.forge("d", c, p, &doc));

    assert!(check(6, prev_hash).is_ok());
    let e = check(6, [9u8; 32]).unwrap_err().to_string();
    assert!(e.contains("history substitution"), "{e}");
    for c in [5, 4] {
        let e = check(c, prev_hash).unwrap_err().to_string();
        assert!(e.contains("replayed or stale revision"), "{e}");
    }
    assert!(check(7, [9u8; 32]).is_ok());
    assert!(check(700, [0u8; 32]).is_ok());

    let mut top = SyncAcceptedTableV2::default();
    top.record("d".into(), E1, u64::MAX, prev_hash);
    assert!(check_monotonic(&top, &a.forge("d", u64::MAX, prev_hash, &doc)).is_err());

    // First time seen, and the minimum epoch.
    let rev = a.forge("new-device", 40, [9u8; 32], &doc);
    assert!(check_monotonic(&accepted, &rev).is_ok());
    accepted.min_epoch = E2;
    assert!(check_monotonic(&accepted, &rev).is_err());
}

// ---------------------------------------------------------------- AC4, AC5

#[test]
fn successor_with_other_parent_is_reported_as_refused() {
    let (a, mut b, _) = pair_both_published();
    let bad = wrong_parent_successor(&a, &b);
    let before = b.doc().clone();
    let accepted_before = b.accepted();

    let s = b.sync_with(&state_of(vec![bad]));
    assert_eq!(s.action, "refused", "{s:?}");
    assert_eq!(s.detail, "1 revision refused");
    assert_eq!(b.doc().entries, before.entries);
    assert_eq!(b.doc().folders, before.folders);
    assert_eq!(b.doc().deleted, before.deleted);
    assert_eq!(b.accepted(), accepted_before);
    assert!(
        b.audit_details()
            .last()
            .is_some_and(|d| d.contains("1 revision refused")),
        "{:?}",
        b.audit_details()
    );

    // It stays in the stored state and is counted again.
    let s = b.sync();
    assert_eq!(s.action, "refused", "{s:?}");
    assert_eq!(s.detail, "1 revision refused");

    // A later revision from that device replaces it.
    let mut a = a;
    let mut newer = a.doc().clone();
    newer
        .entries
        .insert("after".into(), Entry::new("after", "after"));
    let counter = a.stored().revisions.iter().map(|r| r.counter).max().unwrap() + 10;
    let next = a.forge(&a.device_id(), counter, [1u8; 32], &newer);
    let s = b.sync_with(&state_of(vec![next]));
    assert!(!s.detail.contains("refused"), "{s:?}");
    assert!(b.doc().entries.contains_key("after"));
    a.sync();
}

#[test]
fn publish_with_a_refused_revision_mentions_both() {
    let (a, mut b, _) = pair_both_published();
    let bad = wrong_parent_successor(&a, &b);
    b.add("local-change");
    let s = b.sync_with(&state_of(vec![bad]));
    assert_eq!(s.action, "pushed", "{s:?}");
    assert_eq!(s.detail, "published local vault; 1 revision refused");
    assert!(!b.doc().entries.contains_key("intruder"));
}

#[test]
fn refusals_from_load_path_and_arrival_add_up_in_one_suffix() {
    let (a, mut b, _) = pair_both_published();
    let bad = wrong_parent_successor(&a, &b);
    b.sync_with(&state_of(vec![bad]));
    let mut unsigned = a.forge("device-x", 1, [0; 32], a.doc());
    unsigned.ed25519_signature[0] ^= 1;

    b.add("local-change");
    let s = b.sync_with(&state_of(vec![unsigned.clone()]));
    assert_eq!(s.detail, "published local vault; 2 revisions refused");

    let s = b.sync_with(&state_of(vec![unsigned]));
    assert_eq!(s.action, "refused", "{s:?}");
    assert_eq!(s.detail, "2 revisions refused");
}

#[test]
fn add_refused_accumulates_without_repeating_the_suffix() {
    let report = |action, detail: &str| SyncReport {
        action,
        remote_revisions: 1,
        detail: detail.into(),
        refused: 0,
    };
    let mut r = report(SyncAction::Pulled, "applied remote changes");
    r.add_refused(0);
    assert_eq!(r.detail, "applied remote changes");
    r.add_refused(1);
    assert_eq!(r.detail, "applied remote changes; 1 revision refused");
    r.add_refused(2);
    assert_eq!(r.detail, "applied remote changes; 3 revisions refused");
    assert_eq!((r.action, r.refused), (SyncAction::Pulled, 3));

    let mut r = report(SyncAction::UpToDate, "already in sync");
    r.add_refused(1);
    r.add_refused(1);
    assert_eq!(r.action, SyncAction::Refused);
    assert_eq!(r.detail, "2 revisions refused");
}

#[test]
fn revision_that_cannot_be_opened_is_refused_and_not_accepted() {
    let (a, mut b, _) = pair_both_published();
    let rev = sign_revision_v2(
        &a.signer(),
        a.vault_id(),
        E1,
        "device-x",
        1,
        [0; 32],
        b"not a sync blob".to_vec(),
    )
    .unwrap();
    let before = b.doc().entries.clone();
    let s = b.sync_with(&state_of(vec![rev]));
    assert_eq!(s.action, "refused", "{s:?}");
    assert_eq!(b.doc().entries, before);
    assert!(b.accepted().get("device-x", E1).is_none());
}

// ---------------------------------------------------------------- AC6

#[test]
fn repeat_sync_and_older_remote_copy_are_up_to_date() {
    let mut a = Dev::new();
    a.add("e1");
    let old = a.sync().state;
    a.add("e2");
    let new = a.sync().state;
    let mut b = a.spawn("device-b");
    b.sync_with(&new);

    for dev in [&mut a, &mut b] {
        for remote in [Vec::new(), new.clone(), old.clone()] {
            let s = dev.sync_with(&remote);
            assert_eq!(s.action, "up_to_date", "{s:?}");
            assert_eq!(s.detail, "already in sync");
        }
    }
}

// ---------------------------------------------------------------- AC7-AC10

#[test]
fn entries_and_latest_edits_from_both_devices_are_kept() {
    let (mut a, mut b) = pair();
    a.add("from-a");
    a.sync();
    b.add("from-b");
    b.edit_later("e1", "edited-on-b", 100);
    let sb = b.sync();
    let s = a.sync_with(&sb.state);
    assert_eq!(s.action, "merged", "{s:?}");
    for id in ["e1", "from-a", "from-b"] {
        assert!(a.doc().entries.contains_key(id), "A lost {id}");
    }
    assert_eq!(a.name_of("e1").as_deref(), Some("edited-on-b"));

    a.edit_later("from-b", "edited-on-a", 200);
    let sa = a.sync();
    b.sync_with(&sa.state);
    assert_eq!(a.ids(), b.ids());
    for d in [&a, &b] {
        assert_eq!(d.ids().len(), 3);
        assert_eq!(d.name_of("e1").as_deref(), Some("edited-on-b"));
        assert_eq!(d.name_of("from-b").as_deref(), Some("edited-on-a"));
    }
}

#[test]
fn unsynced_deletion_wins_over_later_change_elsewhere() {
    let (mut a, mut b) = pair();
    a.delete("e1");
    b.edit_later("e1", "changed-later", 500);
    let sb = b.sync();
    a.sync_with(&sb.state);
    assert!(!a.doc().entries.contains_key("e1"));
    assert!(a.doc().deleted.contains_key("e1"));
    let sa = a.sync();
    b.sync_with(&sa.state);
    assert!(!b.doc().entries.contains_key("e1"));
}

#[test]
fn synced_deletion_applies_and_does_not_return() {
    let (mut a, mut b) = pair();
    b.delete("e1");
    let sb = b.sync();
    a.add("unrelated");
    a.edit_later("e1", "later-on-a", 500);
    let sa = a.sync_with(&sb.state);
    assert!(!a.doc().entries.contains_key("e1"));
    let mut a_state = sa.state;
    for _ in 0..3 {
        let b_state = b.sync_with(&a_state).state;
        a_state = a.sync_with(&b_state).state;
        assert!(!a.doc().entries.contains_key("e1"));
        assert!(!b.doc().entries.contains_key("e1"));
    }
    assert_eq!(a.ids(), vec!["unrelated".to_string()]);
    assert_eq!(b.ids(), vec!["unrelated".to_string()]);
}

fn folder(id: &str, updated_at: u64) -> Folder {
    Folder {
        id: id.into(),
        name: id.into(),
        parent: None,
        created_at: updated_at,
        updated_at,
    }
}

#[test]
fn deleted_folder_stays_deleted_on_both_devices() {
    let (mut a, mut b) = pair();
    a.ok(VaultRequest::UpsertFolder {
        folder: folder("f1", 0),
    });
    a.v2_mut().doc.entries.get_mut("e1").unwrap().folder_id = Some("f1".into());
    let sa = a.sync();
    b.sync_with(&sa.state);
    assert!(b.doc().folders.contains_key("f1"));

    a.ok(VaultRequest::DeleteFolder { id: "f1".into() });
    assert!(a.doc().deleted.contains_key("f1"));
    // B makes a later change to the folder and to the entry inside it.
    let later = unix_now() + 500;
    b.v2_mut().doc.folders.get_mut("f1").unwrap().updated_at = later;
    b.edit_later("e1", "later-on-b", 500);
    let sb = b.sync();

    let mut a_state = a.sync_with(&sb.state).state;
    for _ in 0..2 {
        let b_state = b.sync_with(&a_state).state;
        a_state = a.sync_with(&b_state).state;
        for d in [&a, &b] {
            assert!(!d.doc().folders.contains_key("f1"));
            assert_eq!(d.doc().entries["e1"].folder_id, None);
            assert_eq!(d.name_of("e1").as_deref(), Some("later-on-b"));
        }
    }
}

#[test]
fn deleting_an_unknown_folder_writes_no_tombstone() {
    let mut a = Dev::new();
    a.ok(VaultRequest::DeleteFolder { id: "nope".into() });
    assert!(a.doc().deleted.is_empty());
}

#[test]
fn deletion_and_presence_in_separate_revisions_end_deleted_in_either_order() {
    let base = Dev::new();
    let mut with = base.doc().clone();
    with.entries.insert("x".into(), Entry::new("x", "x"));
    let mut without = base.doc().clone();
    without.deleted.insert(
        "x".into(),
        Tombstone {
            deleted_at: 1,
            device_id: "d".into(),
        },
    );
    let present = base.forge("d-present", 1, [0; 32], &with);
    let deleted = base.forge("d-deleted", 1, [0; 32], &without);
    for order in [
        vec![present.clone(), deleted.clone()],
        vec![deleted, present],
    ] {
        let mut c = base.spawn("device-c");
        c.add("own");
        c.sync_with(&state_of(order));
        assert!(!c.doc().entries.contains_key("x"));
        assert!(c.doc().deleted.contains_key("x"));
    }
}

// ---------------------------------------------------------------- AC11, AC12

#[test]
fn empty_document_takes_remote_and_keeps_device_id() {
    let mut a = Dev::new();
    let mut b = a.spawn("device-b");
    a.add("e1");
    let sa = a.sync();
    let s = b.sync_with(&sa.state);
    assert_eq!(s.action, "pulled", "{s:?}");
    assert_eq!(b.device_id(), "device-b");
    assert_eq!(b.doc().entries, a.doc().entries);
    assert_eq!(b.doc().meta.vault_id, a.doc().meta.vault_id);
}

#[test]
fn document_with_only_a_tombstone_is_merged() {
    let mut a = Dev::new();
    let mut b = a.spawn("device-b");
    a.add("gone");
    a.add("kept");
    let sa = a.sync();
    b.v2_mut().doc.deleted.insert(
        "gone".into(),
        Tombstone {
            deleted_at: 1,
            device_id: "device-b".into(),
        },
    );
    b.sync_with(&sa.state);
    assert_eq!(b.ids(), vec!["kept".to_string()]);
    assert!(b.doc().deleted.contains_key("gone"));
}

#[test]
fn merge_docs_combines_meta_even_without_data_changes() {
    let mut local = VaultDocument::default();
    local.meta.vault_id = "local-vault".into();
    local.meta.device_id = "local-device".into();
    local.meta.format_version = 1;
    local.meta.created_at = 50;
    local.meta.updated_at = 100;
    let mut remote = local.clone();
    remote.meta.vault_id = "remote-vault".into();
    remote.meta.device_id = "remote-device".into();
    remote.meta.format_version = 2;
    remote.meta.created_at = 20;
    remote.meta.updated_at = 900;

    let m = merge_docs(&local, &remote, "keep");
    assert_eq!(m.meta.vault_id, "local-vault");
    assert_eq!(m.meta.device_id, "keep");
    assert_eq!(m.meta.format_version, 2);
    assert_eq!(m.meta.created_at, 20);
    assert_eq!(m.meta.updated_at, 900);

    remote.meta.created_at = 0;
    assert_eq!(merge_docs(&local, &remote, "k").meta.created_at, 50);
    local.meta.created_at = 0;
    remote.meta.created_at = 70;
    assert_eq!(merge_docs(&local, &remote, "k").meta.created_at, 70);
}

#[test]
fn merge_docs_newer_wins_and_remote_wins_a_tie() {
    let mut local = VaultDocument::default();
    let mut e = Entry::new("x", "local");
    e.updated_at = 10;
    local.entries.insert("x".into(), e.clone());
    local.folders.insert("f".into(), folder("f", 10));
    let mut remote = local.clone();
    remote.entries.get_mut("x").unwrap().name = "remote".into();
    remote.folders.get_mut("f").unwrap().name = "remote".into();
    let tie = merge_docs(&local, &remote, "k");
    assert_eq!(tie.entries["x"].name, "remote");
    assert_eq!(tie.folders["f"].name, "remote");
    local.entries.get_mut("x").unwrap().updated_at = 11;
    assert_eq!(merge_docs(&local, &remote, "k").entries["x"].name, "local");
}

#[test]
fn meta_only_difference_is_not_published_or_reported_as_pulled() {
    let (a, mut b) = pair();
    let mut doc = a.doc().clone();
    doc.meta.updated_at = unix_now() + 1000;
    let rev = a.forge("device-x", 1, [0; 32], &doc);
    let s = b.sync_with(&state_of(vec![rev]));
    assert_eq!(s.action, "up_to_date", "{s:?}");
    assert_eq!(s.remote_changed, 0);
}

// ---------------------------------------------------------------- AC13-AC15

#[derive(Clone, Copy, Debug)]
enum Bad {
    Signature,
    VaultId,
    Identity,
    CiphertextHash,
    Length,
}

/// A revision under A's device id that must not be stored.
fn bad_revision(a: &Dev, kind: Bad) -> EncryptedRevisionV2 {
    let mut doc = a.doc().clone();
    doc.entries
        .insert("intruder".into(), Entry::new("intruder", "intruder"));
    let device = a.device_id();
    let sign = |signer: &HybridSyncSigner, vault_id: [u8; 16]| {
        let ct = seal_doc_for_sync_v2(a.keys(), vault_id, a.epoch(), &doc).unwrap();
        sign_revision_v2(
            signer,
            vault_id,
            a.epoch(),
            &device,
            u64::MAX,
            [0; 32],
            ct,
        )
        .unwrap()
    };
    match kind {
        Bad::Signature => {
            let mut r = sign(&a.signer(), a.vault_id());
            r.ed25519_signature[0] ^= 1;
            r
        }
        Bad::VaultId => sign(&a.signer(), [0xAB; 16]),
        Bad::Identity => sign(&Dev::new().signer(), a.vault_id()),
        Bad::CiphertextHash => {
            let mut r = sign(&a.signer(), a.vault_id());
            r.ciphertext_hash[0] ^= 1;
            r
        }
        Bad::Length => {
            let mut r = sign(&a.signer(), a.vault_id());
            r.ml_dsa_signature.truncate(5);
            r
        }
    }
}

const BAD: [Bad; 5] = [
    Bad::Signature,
    Bad::VaultId,
    Bad::Identity,
    Bad::CiphertextHash,
    Bad::Length,
];

#[test]
fn unacceptable_remote_revision_is_never_stored() {
    for kind in BAD {
        let (mut a, mut b, _) = pair_both_published();
        a.sync();
        let good = rev_of(&b.stored(), &a.device_id(), E1).clone();
        let bad = bad_revision(&a, kind);

        let s = b.sync_with(&state_of(vec![bad.clone()]));
        assert_eq!(s.action, "refused", "{kind:?}: {s:?}");
        assert_eq!(s.detail, "1 revision refused", "{kind:?}");
        let stored = b.stored();
        assert!(!stored.revisions.contains(&bad), "{kind:?}");
        assert_eq!(rev_of(&stored, &a.device_id(), E1), &good, "{kind:?}");
        assert!(!b.doc().entries.contains_key("intruder"), "{kind:?}");

        b.add("new-edit");
        let s = b.sync();
        assert_eq!(s.action, "pushed", "{kind:?}: {s:?}");
        assert_contract_accepts(&s.state, &b.identity());
        assert!(published_doc(&b, &s.state).entries.contains_key("new-edit"));
    }
}

#[test]
fn unacceptable_stored_revision_is_removed_on_next_sync() {
    for kind in BAD {
        let (a, mut b, _) = pair_both_published();
        let bad = bad_revision(&a, kind);
        let mut state = b.stored();
        state.revisions.retain(|r| r.device_id != a.device_id());
        state.revisions.push(bad.clone());
        b.put_stored(&state);

        let s = b.sync();
        // Cleanup of stored state is not reported as a refusal.
        assert!(!s.detail.contains("refused"), "{kind:?}: {s:?}");
        assert!(!b.stored().revisions.contains(&bad), "{kind:?}");
        assert_contract_accepts(&s.state, &b.identity());
        assert!(!b.doc().entries.contains_key("intruder"));
    }
}

#[test]
fn remote_conflicting_counter_is_counted_and_older_copy_is_not() {
    let (mut a, mut b, _) = pair_both_published();
    let older = a.stored();
    let current = rev_of(&b.stored(), &a.device_id(), E1).clone();
    let conflicting = a.forge(&a.device_id(), current.counter, [9; 32], a.doc());
    let id = b.identity();
    let load = |b: &Dev| StoreSyncBufferV2::load(&b.store, b.vault_id(), E1, &id).unwrap();

    let mut buf = load(&b);
    assert_eq!(buf.merge_remote_cbor(&[]), Ok(0));
    assert!(buf.merge_remote_cbor(b"\xffjunk").is_err());
    assert_eq!(buf.merge_remote_cbor(&state_of(vec![current.clone()])), Ok(0));
    assert_eq!(buf.merge_remote_cbor(&state_of(vec![conflicting])), Ok(1));
    assert_eq!(rev_of(&buf.state, &a.device_id(), E1), &current);

    a.add("newer");
    a.sync();
    b.sync_with(&a.sync().state);
    let newest = rev_of(&b.stored(), &a.device_id(), E1).clone();
    let mut buf = load(&b);
    assert_eq!(buf.merge_remote_cbor(&encode_cbor(&older).unwrap()), Ok(0));
    assert_eq!(rev_of(&buf.state, &a.device_id(), E1), &newest);
}

// ---------------------------------------------------------------- AC16, AC17

/// A and B each have a revision at epoch 1 stored on A.
fn two_devices_in_one_state() -> Dev {
    let (mut a, mut b) = pair();
    b.add("from-b");
    let sb = b.sync();
    a.sync_with(&sb.state);
    a
}

#[test]
fn rotation_keeps_valid_earlier_revisions_locally_only() {
    let mut a = two_devices_in_one_state();
    let old_b = rev_of(&a.stored(), "device-b", E1).clone();
    let mut unverifiable = old_b.clone();
    unverifiable.device_id = "device-z".into();
    a.rotate();
    let mut state = a.stored();
    state.revisions.push(unverifiable);
    a.put_stored(&state);
    a.add("after-rotation");

    let s = a.sync();
    let stored = a.stored();
    assert!(stored.revisions.contains(&old_b));
    assert!(stored.revisions.iter().all(|r| r.device_id != "device-z"));
    assert_contract_accepts(&s.state, &a.identity());
    let view = decode(&s.state);
    assert!(view.revisions.iter().all(|r| r.key_epoch == E2));
    assert_eq!(view.transitions.len(), 1);
    assert_eq!(s.revisions as usize, stored.revisions.len());
}

#[test]
fn remote_revision_from_previous_epoch_is_not_counted_as_refused() {
    let mut a = two_devices_in_one_state();
    let old = a.stored();
    a.rotate();
    a.add("after-rotation");
    a.sync();
    let s = a.sync_with(&encode_cbor(&old).unwrap());
    assert_eq!(s.action, "up_to_date", "{s:?}");
}

#[test]
fn two_rotations_keep_both_earlier_epochs() {
    for sync_between in [true, false] {
        let mut a = two_devices_in_one_state();
        let epoch1 = a.stored().revisions;
        a.rotate();
        let mut epoch2 = Vec::new();
        if sync_between {
            a.add("at-epoch-2");
            a.sync();
            epoch2.push(rev_of(&a.stored(), &a.device_id(), E2).clone());
        }
        a.rotate();
        // Order of stored transitions does not matter.
        let mut state = a.stored();
        state.transitions.reverse();
        a.put_stored(&state);
        a.add("at-epoch-3");

        let s = a.sync();
        let stored = a.stored();
        for r in epoch1.iter().chain(&epoch2) {
            assert!(
                stored.revisions.contains(r),
                "lost {} epoch {} (sync_between={sync_between})",
                r.device_id,
                r.key_epoch
            );
        }
        assert_contract_accepts(&s.state, &a.identity());
        assert!(decode(&s.state).revisions.iter().all(|r| r.key_epoch == E3));
    }
}

// ---------------------------------------------------------------- AC18, AC19

#[test]
fn exhausted_counter_returns_an_error_and_records_nothing_unstored() {
    let mut a = Dev::new();
    a.add("e1");
    let own = a.forge(&a.device_id(), u64::MAX, [0; 32], a.doc());
    let mut state = VaultSyncStateV2 {
        revisions: vec![own],
        transitions: Vec::new(),
    };
    let mut doc = a.doc().clone();
    doc.entries
        .insert("unpublished".into(), Entry::new("unpublished", "u"));
    let mut accepted = SyncAcceptedTableV2::default();
    let mut counter = 0u64;
    let device = a.device_id();
    let r = sync_vault_v2(
        a.keys(),
        a.vault_id(),
        E1,
        &device,
        &mut doc,
        &mut accepted,
        &mut counter,
        &mut state,
    );
    let msg = r.expect_err("must fail").to_string();
    assert!(msg.contains("could not be stored"), "{msg}");
    for e in &accepted.entries {
        assert!(state
            .revisions
            .iter()
            .any(|r| r.revision_hash().unwrap() == e.revision_hash));
    }
}

/// Stored state holds an own revision at the counter limit and another device's
/// revision with a new entry; the local vault has an unpublished entry.
fn device_that_cannot_publish() -> Dev {
    let mut a = Dev::new();
    a.add("e1");
    a.sync();
    let own = a.forge(&a.device_id(), u64::MAX, [0; 32], a.doc());
    let mut other = a.doc().clone();
    other
        .entries
        .insert("remote".into(), Entry::new("remote", "remote"));
    let other = a.forge("device-b", 1, [0; 32], &other);
    a.put_stored(&VaultSyncStateV2 {
        revisions: vec![own, other],
        transitions: Vec::new(),
    });
    a.add("unpublished");
    a
}

#[test]
fn failed_sync_leaves_document_and_stored_records_unchanged() {
    let mut a = device_that_cannot_publish();
    let doc = a.doc().clone();
    let records = a.sync_records();
    let r = a.req(VaultRequest::SyncNow);
    assert!(matches!(r, VaultResponse::Error { .. }), "{r:?}");
    assert_eq!(a.doc(), &doc);
    assert_eq!(a.sync_records(), records);
}

struct FailSyncCommit(MemoryStore);

impl SecretStore for FailSyncCommit {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key)
    }
    fn set(&mut self, key: &[u8], value: &[u8]) {
        self.0.set(key, value)
    }
    fn remove(&mut self, key: &[u8]) {
        self.0.remove(key)
    }
    fn commit(&mut self, ops: &[StoreOp]) -> Result<(), String> {
        let sync_state = ops
            .iter()
            .any(|o| matches!(o, StoreOp::Put { key, .. } if key.as_slice() == SECRET_SYNC_STATE_V2));
        if sync_state {
            return Err("injected".into());
        }
        self.0.commit(ops)
    }
}

#[test]
fn failed_sync_commit_restores_the_document() {
    let (mut a, mut b) = pair();
    a.add("e2");
    let sa = a.sync();
    let doc = b.doc().clone();
    let records = b.sync_records();
    let mut store = FailSyncCommit(b.store.clone());
    let r = dispatch(
        &mut store,
        &mut b.session,
        VaultRequest::SyncWithRemote {
            remote_state: sa.state,
        },
    );
    assert!(matches!(r, VaultResponse::Error { .. }), "{r:?}");
    assert_eq!(b.doc(), &doc);
    b.store = store.0;
    assert_eq!(b.sync_records(), records);
}

// ---------------------------------------------------------------- AC20, AC21

#[test]
fn ninth_device_publishes_into_a_full_state() {
    let mut a = Dev::new();
    a.add("e1");
    let others: Vec<_> = (0..8u64)
        .map(|i| a.forge(&format!("other-{i}"), 100 + i, [0; 32], a.doc()))
        .collect();
    let mut b = a.spawn("device-nine");
    b.add("mine");
    let s = b.sync_with(&state_of(others));
    assert_contract_accepts(&s.state, &b.identity());
    assert!(published_doc(&b, &s.state).entries.contains_key("mine"));
    assert!(decode(&s.state).revisions.len() <= 8);
    let again = b.sync();
    assert_eq!(again.action, "up_to_date", "{again:?}");
}

fn keys_of(v: &ciborium::Value) -> Vec<String> {
    let mut k: Vec<String> = v
        .as_map()
        .expect("map")
        .iter()
        .map(|(k, _)| k.as_text().expect("text key").to_string())
        .collect();
    k.sort();
    k
}

#[test]
fn published_state_keeps_its_field_set_and_parent_chain() {
    let mut a = Dev::new();
    let mut previous = [0u8; 32];
    for i in 0..3u64 {
        a.add(&format!("n{i}"));
        let s = a.sync();
        let state = decode(&s.state);
        let rev = rev_of(&state, &a.device_id(), E1);
        assert_eq!(rev.counter, i + 1);
        assert_eq!(rev.parent_hash, previous);
        previous = rev.revision_hash().unwrap();

        let v: ciborium::Value = ciborium::from_reader(s.state.as_slice()).unwrap();
        assert_eq!(keys_of(&v), ["revisions", "transitions"]);
        let revs = v.as_map().unwrap()[0].1.as_array().unwrap();
        assert_eq!(
            keys_of(&revs[0]),
            [
                "ciphertext",
                "ciphertext_hash",
                "counter",
                "crypto_suite",
                "device_id",
                "ed25519_signature",
                "ed25519_vk",
                "format_version",
                "key_epoch",
                "ml_dsa_signature",
                "ml_dsa_vk",
                "parent_hash",
                "vault_id",
            ]
        );
    }
}

#[test]
fn counter_and_parent_follow_own_stored_and_accepted_revisions() {
    let mut a = Dev::new();
    a.add("e1");
    a.sync();

    // A newer verified own revision in the state: go above it and chain to it.
    let ahead = a.forge(&a.device_id(), 10, [0; 32], a.doc());
    a.add("e2");
    let s = a.sync_with(&state_of(vec![ahead.clone()]));
    let state = decode(&s.state);
    let rev = rev_of(&state, &a.device_id(), E1);
    assert_eq!(rev.counter, 11);
    assert_eq!(rev.parent_hash, ahead.revision_hash().unwrap());

    // No own revision in the state: chain to the accepted hash.
    let prev_hash = rev.revision_hash().unwrap();
    a.put_stored(&VaultSyncStateV2::default());
    a.store.remove(SECRET_SYNC_COUNTER_V2);
    a.add("e3");
    let s = a.sync();
    let state = decode(&s.state);
    let rev = rev_of(&state, &a.device_id(), E1);
    assert_eq!(rev.counter, 12);
    assert_eq!(rev.parent_hash, prev_hash);

    // An unverified own revision does not move the counter.
    let mut bad = a.forge(&a.device_id(), 500, [0; 32], a.doc());
    bad.ed25519_signature[0] ^= 1;
    a.add("e4");
    let s = a.sync_with(&state_of(vec![bad]));
    assert_eq!(rev_of(&decode(&s.state), &a.device_id(), E1).counter, 13);
}

// ---------------------------------------------------------------- leading item

/// `item` followed by junk that takes the total past the size limit.
fn with_long_tail(item: &[u8]) -> Vec<u8> {
    let mut v = item.to_vec();
    v.resize(MAX_SYNC_STATE + 1 + item.len(), 0xff);
    v
}

fn with_tail(item: &[u8], tail: &[u8]) -> Vec<u8> {
    [item, tail].concat()
}

/// A structurally valid state whose encoding is exactly `len` bytes long.
/// Signatures are not valid; only the decoder reads it.
fn state_of_len(len: usize) -> Vec<u8> {
    // One template for both calls: the encoded length of its keys and
    // signatures differs from vault to vault.
    let template = template_revision();
    let make = |n: usize| {
        state_of(vec![EncryptedRevisionV2 {
            ciphertext: vec![0; n],
            ..template.clone()
        }])
    };
    let probe = 1_000_000;
    let out = make(probe + len - make(probe).len());
    assert_eq!(out.len(), len);
    out
}

fn template_revision() -> EncryptedRevisionV2 {
    let a = Dev::new();
    a.forge("d", 1, [0; 32], a.doc())
}

fn assert_clean(bytes: &[u8]) {
    assert!(bytes.len() <= MAX_SYNC_STATE);
    let state: VaultSyncStateV2 = decode_cbor(bytes).expect("decode");
    assert_eq!(encode_cbor(&state).unwrap(), bytes, "extra bytes");
}

/// A published state and its framed file form.
fn bare_and_framed() -> (Vec<u8>, Vec<u8>) {
    let mut a = Dev::new();
    a.add("e1");
    let bare = a.sync().state;
    let framed = encode_state_v2_file(&decode(&bare)).unwrap();
    (bare, framed)
}

#[test]
fn state_decodes_to_the_leading_item_whatever_follows() {
    assert_eq!(MAX_SYNC_STATE, 16 * 1024 * 1024);
    let (bare, framed) = bare_and_framed();
    let expected = decode(&bare);
    let second = state_of(Vec::new());
    for input in [&bare, &framed] {
        assert_eq!(decode_state_v2(input), Ok(expected.clone()));
        for tail in [&[0u8][..], &[0xff, 0x1c, 0x9f], &second] {
            assert_eq!(
                decode_state_v2(&with_tail(input, tail)),
                Ok(expected.clone())
            );
        }
        assert_eq!(decode_state_v2(&with_long_tail(input)), Ok(expected.clone()));
    }
}

#[test]
fn state_item_may_be_exactly_the_size_limit_and_no_larger() {
    let fits = state_of_len(MAX_SYNC_STATE);
    assert!(decode_state_v2(&fits).is_ok());
    assert!(decode_state_v2(&with_tail(&fits, &[1, 2, 3])).is_ok());
    // The limit is on the CBOR item, not on the file frame around it.
    let framed = crate::crypto::encode_sync_v2(&fits);
    assert!(decode_state_v2(&framed).is_ok());

    let over = state_of_len(MAX_SYNC_STATE + 1);
    for input in [
        over.clone(),
        with_tail(&over, &[1, 2, 3]),
        crate::crypto::encode_sync_v2(&over),
    ] {
        assert_eq!(decode_state_v2(&input), Err(CryptoError::ResourceLimit));
    }
}

#[test]
fn declared_length_past_the_limit_is_a_resource_limit() {
    // {"revisions": [{"device_id": <text of 32 MiB>
    let mut v = b"\xa1\x69revisions\x81\xa1\x69device_id\x7a".to_vec();
    v.extend_from_slice(&(32 * 1024 * 1024u32).to_be_bytes());
    v.resize(MAX_SYNC_STATE + 1, b'a');
    assert_eq!(decode_state_v2(&v), Err(CryptoError::ResourceLimit));
}

#[test]
fn truncated_state_below_the_limit_is_a_serde_error() {
    let (bare, framed) = bare_and_framed();
    let large = state_of_len(MAX_SYNC_STATE + 1);
    for input in [
        &bare[..bare.len() - 1],
        &framed[..framed.len() - 1],
        &bare[..1],
        &large[..MAX_SYNC_STATE],
        &[][..],
    ] {
        let r = decode_state_v2(input);
        assert!(
            matches!(r, Err(CryptoError::Serde(_))),
            "len {}: {:?}",
            input.len(),
            r.err()
        );
    }
}

#[test]
fn malformed_item_in_a_large_input_is_a_serde_error() {
    let r = decode_state_v2(&with_long_tail(&[0x1c]));
    assert!(matches!(r, Err(CryptoError::Serde(_))), "{:?}", r.err());
}

#[test]
fn file_magic_is_checked_before_the_item() {
    let other = crate::crypto::encode_vault_v2(&state_of(Vec::new()));
    let mut version = crate::crypto::encode_sync_v2(&state_of(Vec::new()));
    version[crate::crypto::MAGIC_SYNC_V2.len()] = 3;
    for input in [other.clone(), with_long_tail(&other)] {
        assert_eq!(decode_state_v2(&input), Err(CryptoError::InvalidMagic));
    }
    for input in [version.clone(), with_long_tail(&version)] {
        assert_eq!(
            decode_state_v2(&input),
            Err(CryptoError::UnsupportedVersion(3))
        );
    }
}

#[test]
fn sync_reads_the_leading_item_and_publishes_clean_state() {
    let (mut a, mut b) = pair();
    a.add("e2");
    let sa = a.sync();

    let s = b.sync_with(&with_long_tail(&sa.state));
    assert!(b.doc().entries.contains_key("e2"), "{}", s.detail);
    assert!(!s.detail.contains("refused"), "{}", s.detail);
    assert_ne!(s.action, "refused");
    assert_clean(&s.state);
    assert_contract_accepts(&s.state, &b.identity());

    let again = b.sync_with(&with_long_tail(&s.state));
    assert_eq!(again.action, "up_to_date", "{}", again.detail);
    assert_clean(&again.state);
    assert_contract_accepts(&again.state, &b.identity());
}

#[test]
fn trailing_bytes_do_not_change_the_sync_result() {
    let (mut a, b) = pair();
    a.add("e2");
    let remote = a.sync().state;
    // Two identical copies of B.
    let mut clean = b.spawn("device-b");
    let mut tailed = b.spawn("device-b");
    for d in [&mut clean, &mut tailed] {
        d.add("local");
    }
    let x = clean.sync_with(&remote);
    let y = tailed.sync_with(&with_tail(&remote, &[0xff, 0x00, 0x1c]));
    assert_eq!(
        (&x.action, &x.detail, x.revisions, x.remote_changed),
        (&y.action, &y.detail, y.revisions, y.remote_changed)
    );
    assert_eq!(clean.ids(), tailed.ids());
    assert_clean(&y.state);
}

#[test]
fn stored_state_is_read_up_to_the_end_of_its_item() {
    let (mut a, mut b) = pair();
    a.add("e2");
    a.sync();
    let stored = a.store.get(SECRET_SYNC_STATE_V2).unwrap();
    b.store
        .set(SECRET_SYNC_STATE_V2, &with_long_tail(&stored));
    let s = b.sync();
    assert!(b.doc().entries.contains_key("e2"), "{}", s.detail);
    assert_clean(&s.state);
    assert_clean(&b.store.get(SECRET_SYNC_STATE_V2).unwrap());
}

#[test]
fn over_limit_remote_item_fails_the_sync_and_changes_nothing() {
    let (_, mut b) = pair();
    b.add("local");
    let doc = b.doc().clone();
    let records = b.sync_records();
    let r = b.req(VaultRequest::SyncWithRemote {
        remote_state: state_of_len(MAX_SYNC_STATE + 1),
    });
    assert!(matches!(r, VaultResponse::Error { .. }), "expected an error");
    assert_eq!(b.doc(), &doc);
    assert_eq!(b.sync_records(), records);
}

// ---------------------------------------------------------------- v1 buffer

fn v1_revision(ciphertext_len: usize) -> VaultSyncState {
    VaultSyncState {
        revisions: vec![EncryptedRevision {
            version_vector: VersionVector::new(),
            device_id: "device-a".into(),
            signature: vec![0; 64],
            ciphertext: vec![5; ciphertext_len],
            content_hash: [7; 32],
        }],
    }
}

fn v1_merged(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf = StoreSyncBuffer::load(&MemoryStore::default()).unwrap();
    buf.merge_remote_cbor(bytes)?;
    buf.encode_cbor()
}

#[test]
fn v1_merge_reads_only_the_leading_item() {
    let state = v1_encode(&v1_revision(3)).unwrap();
    let expected = v1_merged(&state).unwrap();
    assert_eq!(expected, state);
    for input in [
        with_tail(&state, &[0xff, 0x1c, 0x9f]),
        with_tail(&state, &state),
        with_long_tail(&state),
    ] {
        assert_eq!(v1_merged(&input).unwrap(), expected);
    }

    let empty = v1_merged(&[]).unwrap();
    assert_eq!(empty, v1_encode(&VaultSyncState::default()).unwrap());
}

#[test]
fn v1_merge_limits_the_item_size() {
    let probe = 1_000_000;
    let base = v1_encode(&v1_revision(probe)).unwrap().len();
    let at = |len: usize| v1_encode(&v1_revision(probe + len - base)).unwrap();

    let fits = at(MAX_SYNC_STATE);
    assert_eq!(fits.len(), MAX_SYNC_STATE);
    assert!(v1_merged(&fits).is_ok());

    let over = at(MAX_SYNC_STATE + 1);
    assert_eq!(over.len(), MAX_SYNC_STATE + 1);
    assert_eq!(v1_merged(&over), Err(CryptoError::ResourceLimit.to_string()));
    assert!(v1_merged(&state_of_truncated()).is_err());
}

fn state_of_truncated() -> Vec<u8> {
    let mut v = v1_encode(&v1_revision(3)).unwrap();
    v.pop();
    v
}

#[test]
fn resumed_session_applies_the_same_rules() {
    let (mut a, b) = pair();
    for i in 0..3 {
        a.add(&format!("r{i}"));
        a.sync();
    }
    let latest = a.sync().state;
    let root = RootSecret::from_bytes(b.v2().root_bytes_for_test());
    let s = VaultSessionV2::resume_from_root(&b.store, root, b.vault_id(), b.epoch()).unwrap();
    let mut resumed = Dev {
        store: b.store.clone(),
        session: Some(ActiveSession::V2(s)),
    };
    resumed.sync_with(&latest);
    assert_eq!(resumed.ids(), a.ids());
}
