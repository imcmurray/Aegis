//! The stored and published sync state stays within `MAX_SYNC_STATE`.
//! Included from `lib.rs` with `#[path]`.
//!
//! Size comes from one large entry that all revisions share; each revision adds
//! its own small entry.

use crate::crypto::hybrid_sign::HybridSyncSigner;
use crate::crypto::kdf::Argon2ParamsV2;
use crate::crypto::secret::OperationalKeys;
use crate::crypto::suite::{CryptoSuiteId, FORMAT_VERSION_V2};
use crate::crypto::CryptoError;
use crate::messages::{VaultRequest, VaultResponse};
use crate::session_v2::{VaultSessionV2, SECRET_VAULT_V2};
use crate::sync_types::{
    decode_leading_item, decode_leading_item_within, keep_fitting, MAX_SYNC_STATE,
};
use crate::sync_v2::{
    decode_cbor, decode_state_v2, decode_stored_state_v2, encode_cbor, keep_within_limit_v2,
    open_doc_from_sync_v2, seal_doc_for_sync_v2, sign_revision_v2, sync_vault_v2,
    EncryptedRevisionV2, StoreSyncBufferV2, SyncAcceptedTableV2, SyncCounterV2,
    SyncIdentityTransitionV2, VaultSyncStateV2, MAX_STORED_SYNC_STATE, SECRET_SYNC_ACCEPTED_V2,
    SECRET_SYNC_COUNTER_V2, SECRET_SYNC_STATE_V2, SECRET_SYNC_TRANSITION_V2,
};
use crate::types::{Entry, VaultDocument};
use crate::vault::{dispatch, ActiveSession, MemoryStore, SecretStore};

const PW: &str = "correct horse battery staple";
const E1: u32 = crate::crypto::KEY_EPOCH_INITIAL;
const E2: u32 = E1 + 1;
const MIB: usize = 1024 * 1024;
/// Three revisions of this size are above the limit; two are within it.
const BIG: usize = 6 * MIB;

// ---------------------------------------------------------------- helpers

struct Dev {
    store: MemoryStore,
    session: Option<ActiveSession>,
}

struct Synced {
    action: String,
    detail: String,
    state: Vec<u8>,
    revisions: u32,
}

fn entry(id: &str) -> Entry {
    let mut e = Entry::new(id, id);
    e.created_at = 1;
    e.updated_at = 1000;
    e
}

fn big_entry() -> Entry {
    let mut e = entry("shared");
    e.notes = "n".repeat(BIG);
    e
}

/// `base` plus the large shared entry and the small entries `ids`.
fn doc_with(base: &VaultDocument, ids: &[&str]) -> VaultDocument {
    let mut doc = base.clone();
    doc.entries.insert("shared".into(), big_entry());
    for id in ids {
        doc.entries.insert((*id).into(), entry(id));
    }
    doc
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

    /// Put the large shared entry and `ids` straight into the document.
    fn fill(&mut self, ids: &[&str]) {
        let doc = doc_with(self.doc(), ids);
        self.v2_mut().doc = doc;
    }

    fn add(&mut self, id: &str) {
        self.v2_mut().doc.entries.insert(id.into(), entry(id));
    }

    fn ids(&self) -> Vec<String> {
        self.doc().entries.keys().cloned().collect()
    }

    fn device_id(&self) -> String {
        self.doc().meta.device_id.clone()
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

    fn seal(&self, doc: &VaultDocument) -> Vec<u8> {
        seal_doc_for_sync_v2(self.keys(), self.vault_id(), self.epoch(), doc).unwrap()
    }

    fn sign(&self, device: &str, counter: u64, ciphertext: Vec<u8>) -> EncryptedRevisionV2 {
        sign_revision_v2(
            &self.signer(),
            self.vault_id(),
            self.epoch(),
            device,
            counter,
            [0; 32],
            ciphertext,
        )
        .unwrap()
    }

    /// A correctly signed revision holding the large entry and `ids`.
    fn forge(&self, device: &str, counter: u64, ids: &[&str]) -> EncryptedRevisionV2 {
        let mut base = self.doc().clone();
        base.entries.clear();
        self.sign(device, counter, self.seal(&doc_with(&base, ids)))
    }

    fn open(&self, rev: &EncryptedRevisionV2) -> VaultDocument {
        open_doc_from_sync_v2(self.keys(), self.vault_id(), rev.key_epoch, &rev.ciphertext)
            .expect("open revision")
    }

    fn try_sync(&mut self, remote: &[u8]) -> VaultResponse {
        dispatch(
            &mut self.store,
            &mut self.session,
            VaultRequest::SyncWithRemote {
                remote_state: remote.to_vec(),
            },
        )
    }

    fn sync_with(&mut self, remote: &[u8]) -> Synced {
        match self.try_sync(remote) {
            VaultResponse::Synced {
                action,
                detail,
                contract_state,
                remote_revisions,
                ..
            } => Synced {
                action,
                detail,
                state: contract_state,
                revisions: remote_revisions,
            },
            VaultResponse::Error { message, .. } => panic!("sync failed: {message}"),
            _ => panic!("unexpected response to sync"),
        }
    }

    fn sync(&mut self) -> Synced {
        self.sync_with(&[])
    }

    fn rotate(&mut self) {
        let r = dispatch(
            &mut self.store,
            &mut self.session,
            VaultRequest::RotateKeys {
                passphrase: PW.into(),
                recovery_key: None,
            },
        );
        match r {
            VaultResponse::Rotated { .. } => {}
            VaultResponse::Error { message, .. } => panic!("rotation failed: {message}"),
            _ => panic!("unexpected response to rotation"),
        }
    }

    fn stored_bytes(&self) -> Vec<u8> {
        self.store.get(SECRET_SYNC_STATE_V2).expect("stored state")
    }

    fn stored(&self) -> VaultSyncStateV2 {
        decode_stored_state_v2(&self.stored_bytes()).expect("decode stored")
    }

    fn put_stored(&mut self, state: &VaultSyncStateV2) {
        let bytes = encode_cbor(state).unwrap();
        self.store.set(SECRET_SYNC_STATE_V2, &bytes);
    }

    fn put_accepted(&mut self, revs: &[&EncryptedRevisionV2]) {
        let mut table = SyncAcceptedTableV2::default();
        for r in revs {
            table.record(
                r.device_id.clone(),
                r.key_epoch,
                r.counter,
                r.revision_hash().unwrap(),
            );
        }
        let bytes = encode_cbor(&table).unwrap();
        self.store.set(SECRET_SYNC_ACCEPTED_V2, &bytes);
    }

    fn counter(&self) -> u64 {
        let bytes = self.store.get(SECRET_SYNC_COUNTER_V2).expect("counter");
        decode_cbor::<SyncCounterV2>(&bytes).unwrap().counter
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
}

fn state(revisions: Vec<EncryptedRevisionV2>) -> VaultSyncStateV2 {
    VaultSyncStateV2 {
        revisions,
        transitions: Vec::new(),
    }
}

fn state_of(revisions: Vec<EncryptedRevisionV2>) -> Vec<u8> {
    encode_cbor(&state(revisions)).unwrap()
}

fn find<'a>(s: &'a VaultSyncStateV2, device: &str) -> Option<&'a EncryptedRevisionV2> {
    s.revisions.iter().find(|r| r.device_id == device)
}

fn devices(s: &VaultSyncStateV2) -> Vec<String> {
    s.revisions.iter().map(|r| r.device_id.clone()).collect()
}

fn names(ids: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
    v.sort();
    v
}

/// Criterion 1: both records fit, both hold this device's revision, and that
/// revision and the local vault hold exactly `ids`.
fn assert_reduced(dev: &Dev, s: &Synced, ids: &[&str]) {
    let stored_bytes = dev.stored_bytes();
    assert!(stored_bytes.len() <= MAX_SYNC_STATE, "stored record size");
    assert!(s.state.len() <= MAX_SYNC_STATE, "returned state size");
    let stored = dev.stored();
    let returned = decode_state_v2(&s.state).expect("returned state");
    assert_eq!(s.revisions as usize, stored.revisions.len(), "revision count");
    let own = find(&stored, &dev.device_id()).expect("own revision stored");
    assert!(
        find(&returned, &dev.device_id()) == Some(own),
        "own revision returned"
    );
    let held: Vec<String> = dev.open(own).entries.keys().cloned().collect();
    assert_eq!(held, names(ids), "own revision content");
    assert_eq!(dev.ids(), names(ids), "local vault content");
}

/// This device (with `mine`) and remote revisions of B and C.
fn three_devices(counter_b: u64, counter_c: u64) -> (Dev, Vec<u8>) {
    let mut a = Dev::new();
    a.fill(&["mine"]);
    let b = a.forge("device-b", counter_b, &["from-b"]);
    let c = a.forge("device-c", counter_c, &["from-c"]);
    let remote = state_of(vec![b, c]);
    assert!(remote.len() <= MAX_SYNC_STATE);
    (a, remote)
}

const ALL: [&str; 4] = ["shared", "mine", "from-b", "from-c"];

// ---------------------------------------------------------------- AC1, AC2, AC10

#[test]
fn three_large_revisions_sync_within_the_limit_and_settle() {
    let (mut a, remote) = three_devices(1, 1);
    let sent = decode_state_v2(&remote).unwrap();

    let first = a.sync_with(&remote);
    assert_eq!(first.action, "merged", "{}", first.detail);
    assert!(!first.detail.contains("refused"), "{}", first.detail);
    assert_reduced(&a, &first, &ALL);
    assert_eq!(a.stored().revisions.len(), 2);
    let counter = a.counter();

    // AC2: an empty remote, then the returned state as remote.
    let second = a.sync();
    assert_eq!(second.action, "up_to_date", "{}", second.detail);
    assert_eq!(a.counter(), counter);
    let third = a.sync_with(&second.state);
    assert_eq!(third.action, "up_to_date", "{}", third.detail);
    assert_eq!(a.counter(), counter);
    assert_reduced(&a, &third, &ALL);

    // AC10: what was left out arrives again.
    let kept = a.stored();
    let dropped: Vec<_> = sent
        .revisions
        .iter()
        .filter(|r| !kept.revisions.contains(r))
        .cloned()
        .collect();
    assert_eq!(dropped.len(), 1);
    let again = a.sync_with(&state_of(dropped));
    assert_eq!(again.action, "up_to_date", "{}", again.detail);
    assert!(!again.detail.contains("refused"), "{}", again.detail);
    assert_eq!(a.counter(), counter);
    assert_reduced(&a, &again, &ALL);
}

// ---------------------------------------------------------------- AC3

#[test]
fn publishing_above_the_limit_goes_above_every_other_counter() {
    for (cb, cc) in [(100, 3), (1, 1), (2, 57)] {
        let (mut a, remote) = three_devices(cb, cc);
        let s = a.sync_with(&remote);
        let stored = a.stored();
        let own = find(&stored, &a.device_id()).expect("own revision");
        assert!(own.counter > cb.max(cc), "counter {} ({cb}, {cc})", own.counter);
        assert_eq!(a.counter(), own.counter);
        // Only the revision that is kept is recorded.
        let accepted: SyncAcceptedTableV2 =
            decode_cbor(&a.store.get(SECRET_SYNC_ACCEPTED_V2).unwrap()).unwrap();
        let entry = accepted.get(&a.device_id(), E1).expect("own accepted");
        assert_eq!(entry.counter, own.counter);
        assert_eq!(entry.revision_hash, own.revision_hash().unwrap());
        assert_reduced(&a, &s, &ALL);
    }
}

#[test]
fn an_exhausted_counter_elsewhere_does_not_stop_the_sync() {
    let (mut a, remote) = three_devices(u64::MAX, 1);
    let s = a.sync_with(&remote);
    assert_reduced(&a, &s, &ALL);
    assert_eq!(a.counter(), u64::MAX);
    let again = a.sync();
    assert_eq!(again.action, "up_to_date", "{}", again.detail);
}

// ---------------------------------------------------------------- AC4

#[test]
fn large_stored_record_with_unmerged_revisions_is_merged_and_reduced() {
    let mut a = Dev::new();
    a.add("mine");
    let revs = vec![
        a.forge("device-b", 1, &["from-b"]),
        a.forge("device-c", 2, &["from-c"]),
        a.forge("device-d", 3, &["from-d"]),
    ];
    a.put_stored(&state(revs));
    assert!(a.stored_bytes().len() > MAX_SYNC_STATE);

    let s = a.sync();
    assert!(!s.detail.contains("refused"), "{}", s.detail);
    assert_reduced(&a, &s, &["shared", "mine", "from-b", "from-c", "from-d"]);
}

// ---------------------------------------------------------------- AC5

#[test]
fn large_stored_record_where_own_revision_ranks_low_keeps_it() {
    let mut a = Dev::new();
    a.fill(&["mine", "from-b", "from-c"]);
    let own = a.sign(&a.device_id(), 1, a.seal(a.doc()));
    let b = a.forge("device-b", 5, &["from-b"]);
    let c = a.forge("device-c", 9, &["from-c"]);
    a.put_accepted(&[&own, &b, &c]);
    a.put_stored(&state(vec![own, b, c]));
    assert!(a.stored_bytes().len() > MAX_SYNC_STATE);

    let s = a.sync();
    assert_reduced(&a, &s, &ALL);
    assert_eq!(a.stored().revisions[0].device_id, a.device_id(), "ranked first");
    assert!(a.counter() > 9);
    let counter = a.counter();

    let next = a.sync();
    assert_eq!(next.action, "up_to_date", "{}", next.detail);
    assert_eq!(a.counter(), counter);
    assert_reduced(&a, &next, &ALL);
}

// ---------------------------------------------------------------- behaviour 7

#[test]
fn current_own_revision_that_ranks_high_is_kept_without_a_new_one() {
    let mut a = Dev::new();
    a.fill(&["mine", "from-b"]);
    let own = a.sign(&a.device_id(), 9, a.seal(a.doc()));
    let b = a.forge("device-b", 5, &["from-b"]);
    let c = a.forge("device-c", 3, &[]);
    a.put_accepted(&[&own, &b, &c]);
    a.put_stored(&state(vec![c.clone(), own.clone(), b.clone()]));

    let s = a.sync();
    assert_eq!(s.action, "up_to_date", "{}", s.detail);
    assert_eq!(a.counter(), 9);
    assert!(a.stored().revisions == vec![own, b], "plain rule result");
    assert_reduced(&a, &s, &["shared", "mine", "from-b"]);
}

#[test]
fn current_own_revision_that_ranks_low_stays_beside_an_equal_one() {
    let mut a = Dev::new();
    a.fill(&["mine"]);
    let own = a.sign(&a.device_id(), 1, a.seal(a.doc()));
    let b = a.sign("device-b", 5, a.seal(a.doc()));
    let c = a.forge("device-c", 9, &[]);
    a.put_accepted(&[&own, &b, &c]);
    a.put_stored(&state(vec![own.clone(), b, c.clone()]));

    let s = a.sync();
    assert_eq!(s.action, "up_to_date", "{}", s.detail);
    assert_eq!(a.counter(), 1);
    assert!(a.stored().revisions == vec![own, c], "own first, then by rank");
    assert_reduced(&a, &s, &["shared", "mine"]);
}

#[test]
fn a_device_without_a_revision_publishes_one_above_the_limit() {
    let mut a = Dev::new();
    a.fill(&["mine"]);
    let b = a.sign("device-b", 5, a.seal(a.doc()));
    let c = a.forge("device-c", 6, &[]);
    let d = a.forge("device-d", 7, &[]);
    a.put_stored(&state(vec![b, c, d]));

    let s = a.sync();
    assert_eq!(s.action, "pushed", "{}", s.detail);
    assert!(a.counter() > 7);
    assert_reduced(&a, &s, &["shared", "mine"]);
    let again = a.sync();
    assert_eq!(again.action, "up_to_date", "{}", again.detail);
}

// ---------------------------------------------------------------- AC6, behaviour 8

#[test]
fn invalid_revision_in_a_large_stored_record_is_not_kept_or_applied() {
    let mut a = Dev::new();
    a.fill(&["mine"]);
    let b = a.forge("device-b", 1, &["from-b"]);
    let c = a.forge("device-c", 1, &["from-c"]);
    let mut bad = a.forge("device-x", u64::MAX, &["intruder"]);
    bad.ed25519_signature[0] ^= 1;
    a.put_stored(&state(vec![bad, b, c]));

    let s = a.sync();
    assert_reduced(&a, &s, &ALL);
    assert!(find(&a.stored(), "device-x").is_none());
    assert!(a.counter() < 100, "invalid counter must not be followed");
}

/// Call `sync_vault_v2` directly on `s` with `a`'s document.
fn sync_state(a: &Dev, s: &mut VaultSyncStateV2) -> (crate::sync::SyncReport, u64) {
    let mut doc = a.doc().clone();
    let mut accepted = SyncAcceptedTableV2::default();
    let mut counter = 0;
    let report = sync_vault_v2(
        a.keys(),
        a.vault_id(),
        a.epoch(),
        &a.device_id(),
        &mut doc,
        &mut accepted,
        &mut counter,
        s,
    )
    .expect("sync");
    (report, counter)
}

#[test]
fn unverified_and_later_epoch_revisions_do_not_outrank_above_the_limit() {
    let mut a = Dev::new();
    a.fill(&["mine"]);
    let b = a.forge("device-b", 4, &["from-b"]);
    let c = a.forge("device-c", 4, &["from-c"]);
    let mut bad = a.forge("device-x", u64::MAX, &["intruder"]);
    bad.ed25519_signature[0] ^= 1;
    let mut later = a.forge("device-y", u64::MAX, &["intruder"]);
    later.key_epoch = E1 + 1;
    let mut s = state(vec![bad, later, b, c]);

    let (report, counter) = sync_state(&a, &mut s);
    assert!(encode_cbor(&s).unwrap().len() <= MAX_SYNC_STATE);
    assert_eq!(s.revisions[0].device_id, a.device_id());
    assert!(find(&s, "device-x").is_none() && find(&s, "device-y").is_none());
    assert_eq!(counter, 5);
    assert_eq!(report.remote_revisions as usize, s.revisions.len());
}

#[test]
fn a_state_of_exactly_the_limit_is_left_as_it_is() {
    let mut a = Dev::new();
    a.add("mine");
    let own = a.sign(&a.device_id(), 1, a.seal(a.doc()));
    // An unverified revision pads the state to an exact length.
    let pad = |len: usize| {
        let make = |n: usize| {
            let mut bad = own.clone();
            bad.device_id = "device-x".into();
            bad.ciphertext = vec![0; n];
            state(vec![own.clone(), bad])
        };
        let probe = MIB;
        let n = probe + len - encode_cbor(&make(probe)).unwrap().len();
        let out = make(n);
        assert_eq!(encode_cbor(&out).unwrap().len(), len);
        out
    };

    let mut at = pad(MAX_SYNC_STATE);
    let before = at.clone();
    let (report, counter) = sync_state(&a, &mut at);
    assert!(at == before, "state at the limit is unchanged");
    assert_eq!((counter, report.refused), (1, 1));

    let mut over = pad(MAX_SYNC_STATE + 1);
    let (_, counter) = sync_state(&a, &mut over);
    assert!(over == state(vec![own.clone()]), "unverified one is removed");
    assert_eq!(counter, 1);
}

// ---------------------------------------------------------------- AC7

/// An unsigned revision for rule-only and decoder tests.
fn dummy(device: &str, epoch: u32, counter: u64, len: usize) -> EncryptedRevisionV2 {
    EncryptedRevisionV2 {
        format_version: FORMAT_VERSION_V2,
        crypto_suite: CryptoSuiteId::AegisV2SyncHybrid2026,
        vault_id: vec![0; 16],
        key_epoch: epoch,
        device_id: device.into(),
        counter,
        parent_hash: [0; 32],
        ciphertext_hash: [0; 32],
        ciphertext: vec![0; len],
        ed25519_vk: vec![0; 32],
        ml_dsa_vk: vec![0; 8],
        ed25519_signature: vec![0; 64],
        ml_dsa_signature: vec![0; 8],
    }
}

/// An encoded state of exactly `len` bytes.
fn encoded_of_len(len: usize) -> Vec<u8> {
    let probe = MIB;
    let base = state_of(vec![dummy("d", E1, 1, probe)]).len();
    let out = state_of(vec![dummy("d", E1, 1, probe + len - base)]);
    assert_eq!(out.len(), len);
    out
}

#[test]
fn stored_record_decoder_has_its_own_limit() {
    assert_eq!(MAX_STORED_SYNC_STATE, 72 * MIB);
    let over_network = encoded_of_len(MAX_SYNC_STATE + 1);
    assert!(decode_stored_state_v2(&over_network).is_ok());
    assert!(decode_stored_state_v2(&crate::crypto::encode_sync_v2(&over_network)).is_ok());
    assert!(decode_state_v2(&over_network) == Err(CryptoError::ResourceLimit));
    assert!(
        decode_leading_item::<VaultSyncStateV2>(&over_network) == Err(CryptoError::ResourceLimit)
    );
    assert!(
        decode_leading_item_within::<VaultSyncStateV2>(&over_network, over_network.len()).is_ok()
    );

    let fits = encoded_of_len(MAX_STORED_SYNC_STATE);
    assert!(decode_stored_state_v2(&fits).is_ok());
    drop(fits);
    let over = encoded_of_len(MAX_STORED_SYNC_STATE + 1);
    assert!(decode_stored_state_v2(&over) == Err(CryptoError::ResourceLimit));

    let a = Dev::new();
    let mut store = a.store.clone();
    store.set(SECRET_SYNC_STATE_V2, &over);
    let id = a.signer().identity();
    let loaded = StoreSyncBufferV2::load(&store, a.vault_id(), E1, &id);
    assert_eq!(loaded.err(), Some(CryptoError::ResourceLimit.to_string()));
}

#[test]
fn remote_item_above_the_limit_changes_nothing() {
    let mut a = Dev::new();
    a.add("mine");
    a.sync();
    a.add("unsynced");
    let doc = a.doc().clone();
    let records = a.sync_records();
    let r = a.try_sync(&encoded_of_len(MAX_SYNC_STATE + 1));
    assert!(matches!(r, VaultResponse::Error { .. }), "expected an error");
    assert!(a.doc() == &doc, "document changed");
    assert!(a.sync_records() == records, "stored records changed");
}

#[test]
fn load_keeps_every_verified_revision_of_a_large_record() {
    let mut a = Dev::new();
    let revs: Vec<_> = ["b", "c", "d"]
        .iter()
        .map(|d| a.forge(d, 1, &[]))
        .collect();
    a.put_stored(&state(revs));
    let id = a.signer().identity();
    let buf = StoreSyncBufferV2::load(&a.store, a.vault_id(), E1, &id).expect("load");
    assert_eq!(buf.state.revisions.len(), 3);
}

#[test]
fn document_too_large_for_one_revision_fails_and_drops_nothing() {
    let mut a = Dev::new();
    a.add("mine");
    a.sync();
    let mut huge = entry("huge");
    huge.notes = "n".repeat(VaultSyncStateV2::MAX_CIPHERTEXT + 1);
    a.v2_mut().doc.entries.insert("huge".into(), huge);
    let records = a.sync_records();
    let r = a.try_sync(&[]);
    assert!(matches!(r, VaultResponse::Error { .. }), "expected an error");
    assert!(a.sync_records() == records, "stored records changed");
}

// ---------------------------------------------------------------- AC8, AC9

/// What the contract does with a published state.
fn contract_merge(net: &[u8], published: &[u8]) -> Vec<u8> {
    let mut s = if net.is_empty() {
        VaultSyncStateV2::default()
    } else {
        decode_state_v2(net).unwrap()
    };
    s.merge(&decode_state_v2(published).unwrap());
    keep_within_limit_v2(s).expect("contract merge").1
}

#[test]
fn two_devices_with_a_third_large_revision_settle() {
    let mut a = Dev::new();
    let mut b = a.spawn("device-b");
    let c = a.forge("device-c", 1, &["from-c"]);
    a.fill(&["from-a"]);
    b.fill(&["from-b"]);
    let mut latest = state_of(vec![c]);

    for _ in 0..2 {
        for d in [&mut a, &mut b] {
            let s = d.sync_with(&latest);
            assert!(s.state.len() <= MAX_SYNC_STATE);
            latest = s.state;
        }
    }
    let counters = (a.counter(), b.counter());
    for round in 0..3 {
        for d in [&mut a, &mut b] {
            let s = d.sync_with(&latest);
            assert_eq!(s.action, "up_to_date", "round {round}: {}", s.detail);
            assert!(s.state.len() <= MAX_SYNC_STATE);
            latest = s.state;
        }
        assert_eq!((a.counter(), b.counter()), counters, "round {round}");
    }
    let all = names(&["shared", "from-a", "from-b", "from-c"]);
    assert_eq!(a.ids(), all);
    assert_eq!(b.ids(), all);
}

#[test]
fn three_active_devices_with_large_revisions_settle() {
    let mut a = Dev::new();
    let mut b = a.spawn("device-b");
    let mut c = a.spawn("device-c");
    a.fill(&["from-a"]);
    b.fill(&["from-b"]);
    c.fill(&["from-c"]);
    let mut net = Vec::new();
    let mut history = Vec::new();

    for _ in 0..6 {
        for d in [&mut a, &mut b, &mut c] {
            let s = d.sync_with(&net);
            assert!(s.state.len() <= MAX_SYNC_STATE);
            assert!(d.stored_bytes().len() <= MAX_SYNC_STATE);
            let returned = decode_state_v2(&s.state).unwrap();
            assert!(find(&returned, &d.device_id()).is_some(), "own revision");
            net = contract_merge(&net, &s.state);
        }
        history.push((a.counter(), b.counter(), c.counter()));
    }
    assert_eq!(history[3], history[4], "counters still change: {history:?}");
    assert_eq!(history[4], history[5], "counters still change: {history:?}");
    let all = names(&["shared", "from-a", "from-b", "from-c"]);
    for d in [&a, &b, &c] {
        assert_eq!(d.ids(), all);
    }
}

// ---------------------------------------------------------------- AC12

#[test]
fn rule_leaves_a_state_within_the_limit_unchanged() {
    let small = state(vec![
        dummy("b", E1, 1, 16),
        dummy("a", E2, 9, 16),
        dummy("c", E1, 5, 16),
    ]);
    let (out, bytes) = keep_within_limit_v2(small.clone()).unwrap();
    assert!(out == small);
    assert!(bytes == encode_cbor(&small).unwrap());

    let at = decode_cbor::<VaultSyncStateV2>(&encoded_of_len(MAX_SYNC_STATE)).unwrap();
    let (out, bytes) = keep_within_limit_v2(at.clone()).unwrap();
    assert!(out == at);
    assert_eq!(bytes.len(), MAX_SYNC_STATE);

    let over = decode_cbor::<VaultSyncStateV2>(&encoded_of_len(MAX_SYNC_STATE + 1)).unwrap();
    let (out, bytes) = keep_within_limit_v2(over).unwrap();
    assert!(out.revisions.is_empty());
    assert!(bytes == encode_cbor(&out).unwrap());
}

#[test]
fn rule_ranks_keeps_transitions_and_fills_gaps() {
    let transition = SyncIdentityTransitionV2 {
        format_version: FORMAT_VERSION_V2,
        crypto_suite: CryptoSuiteId::AegisV2SyncHybrid2026,
        vault_id: vec![0; 16],
        old_epoch: E1,
        new_epoch: E2,
        old_identity: Dev::new().signer().identity(),
        new_identity: Dev::new().signer().identity(),
        old_signs_new_ed25519: vec![0; 64],
        old_signs_new_ml_dsa: vec![0; 8],
        new_signs_old_ed25519: vec![0; 64],
        new_signs_old_ml_dsa: vec![0; 8],
    };
    let input = VaultSyncStateV2 {
        revisions: vec![
            dummy("low", E1, 10, MIB),
            dummy("mid", E1, 20, 8 * MIB),
            dummy("high", E1, 30, 8 * MIB),
        ],
        transitions: vec![transition.clone()],
    };
    let (out, bytes) = keep_within_limit_v2(input).unwrap();
    assert_eq!(devices(&out), ["high", "low"]);
    assert!(out.transitions == vec![transition]);
    assert!(bytes.len() <= MAX_SYNC_STATE);
    assert!(bytes == encode_cbor(&out).unwrap());

    // Equal ranks: the lower device id wins.
    let tie = state(vec![dummy("bb", E1, 5, 9 * MIB), dummy("aa", E1, 5, 9 * MIB)]);
    assert_eq!(devices(&keep_within_limit_v2(tie).unwrap().0), ["aa"]);

    // The key epoch ranks before the counter.
    let epochs = state(vec![
        dummy("old", E1, 100, 9 * MIB),
        dummy("new", E2, 1, 9 * MIB),
    ]);
    assert_eq!(devices(&keep_within_limit_v2(epochs).unwrap().0), ["new"]);
}

#[test]
fn rule_reports_a_resource_limit_when_nothing_can_be_left_out() {
    let id = Dev::new().signer().identity();
    let huge = VaultSyncStateV2 {
        revisions: Vec::new(),
        transitions: vec![SyncIdentityTransitionV2 {
            format_version: FORMAT_VERSION_V2,
            crypto_suite: CryptoSuiteId::AegisV2SyncHybrid2026,
            vault_id: vec![0; 16],
            old_epoch: E1,
            new_epoch: E2,
            old_identity: id.clone(),
            new_identity: id,
            old_signs_new_ed25519: vec![0; MAX_SYNC_STATE],
            old_signs_new_ml_dsa: Vec::new(),
            new_signs_old_ed25519: Vec::new(),
            new_signs_old_ml_dsa: Vec::new(),
        }],
    };
    assert!(keep_within_limit_v2(huge).err() == Some(CryptoError::ResourceLimit));
}

#[test]
fn keep_fitting_counts_what_is_already_used() {
    let item = |n: usize| serde_bytes::ByteBuf::from(vec![0u8; n]);
    let kept = keep_fitting(vec![item(10 * MIB), item(8 * MIB), item(MIB)], 0).unwrap();
    let lens: Vec<usize> = kept.iter().map(|b| b.len()).collect();
    assert_eq!(lens, [10 * MIB, MIB]);

    let len = encode_cbor(&item(MIB)).unwrap().len();
    let fits = keep_fitting(vec![item(MIB)], MAX_SYNC_STATE - len).unwrap();
    assert_eq!(fits.len(), 1);
    let over = keep_fitting(vec![item(MIB)], MAX_SYNC_STATE - len + 1).unwrap();
    assert!(over.is_empty());
}

// ---------------------------------------------------------------- AC13

#[test]
fn small_states_sync_as_before() {
    let mut a = Dev::new();
    // Cloned while the vault is still empty, so it has something to pull.
    let mut b = a.spawn("device-b");
    let mut previous = [0u8; 32];
    let mut latest = Vec::new();
    for i in 1..=3u64 {
        a.add(&format!("n{i}"));
        latest = a.sync().state;
        let s = decode_state_v2(&latest).unwrap();
        let rev = find(&s, &a.device_id()).unwrap();
        assert_eq!(rev.counter, i);
        assert_eq!(rev.parent_hash, previous);
        previous = rev.revision_hash().unwrap();
    }

    // A device that only pulls does not publish.
    let pulled = b.sync_with(&latest);
    assert_eq!(pulled.action, "pulled", "{}", pulled.detail);
    assert!(pulled.state == latest, "nothing published");

    // Insertion order is kept, although B ranks below A.
    b.add("from-b");
    let pushed = b.sync();
    let order = vec![a.device_id(), "device-b".to_string()];
    assert_eq!(devices(&decode_state_v2(&pushed.state).unwrap()), order);
    a.sync_with(&pushed.state);
    a.add("n4");
    let s = a.sync();
    assert_eq!(devices(&decode_state_v2(&s.state).unwrap()), order);

    let one = a.sync();
    let two = a.sync();
    assert_eq!(one.action, "up_to_date", "{}", one.detail);
    assert!(one.state == s.state && two.state == s.state, "identical bytes");
}

// ---------------------------------------------------------------- AC14

#[test]
fn rotation_reduces_a_large_stored_record() {
    let mut a = Dev::new();
    a.add("mine");
    let revs = vec![
        a.forge("device-b", 1, &["from-b"]),
        a.forge("device-c", 2, &["from-c"]),
        a.forge("device-d", 3, &["from-d"]),
    ];
    a.put_stored(&state(revs));
    assert!(a.stored_bytes().len() > MAX_SYNC_STATE);

    a.rotate();
    assert!(a.stored_bytes().len() <= MAX_SYNC_STATE);
    let stored = a.stored();
    assert_eq!(devices(&stored), ["device-d", "device-c"]);
    assert_eq!(stored.transitions.len(), 1);
    assert_eq!(stored.transitions[0].new_epoch, E2);

    a.add("after");
    let s = a.sync();
    assert!(s.state.len() <= MAX_SYNC_STATE);
    assert!(a.stored_bytes().len() <= MAX_SYNC_STATE);
    assert!(find(&decode_state_v2(&s.state).unwrap(), &a.device_id()).is_some());
}

#[test]
fn rotation_within_the_limit_only_adds_the_transition() {
    let mut a = Dev::new();
    a.add("mine");
    a.sync();
    let mut expected = a.stored();
    a.rotate();
    let bytes = a.store.get(SECRET_SYNC_TRANSITION_V2).expect("transition");
    expected.transitions.push(decode_cbor(&bytes).unwrap());
    assert!(a.stored_bytes() == encode_cbor(&expected).unwrap());
}

// ---------------------------------------------------------------- AC15

/// After a rotation, a stored record with two large earlier-epoch revisions, of
/// which only one fits beside this device's. `covered` is the counter the
/// accepted table holds for the lower-ranked one, if any.
fn sync_dropping_an_earlier_revision(covered: Option<u64>) -> Synced {
    let mut a = Dev::new();
    let kept = a.forge("device-b", 5, &[]);
    let lost = a.forge("device-c", 3, &[]);
    a.add("mine");
    a.sync();
    a.rotate();
    let mut s = a.stored();
    s.revisions = vec![kept.clone(), lost.clone()];
    a.put_stored(&s);
    let mut table = SyncAcceptedTableV2 {
        entries: Vec::new(),
        min_epoch: E2,
    };
    for (rev, counter) in [(&kept, Some(5)), (&lost, covered)] {
        if let Some(counter) = counter {
            table.record(
                rev.device_id.clone(),
                E1,
                counter,
                rev.revision_hash().unwrap(),
            );
        }
    }
    let bytes = encode_cbor(&table).unwrap();
    a.store.set(SECRET_SYNC_ACCEPTED_V2, &bytes);
    a.fill(&[]);

    let out = a.sync();
    let stored = a.stored();
    assert!(a.stored_bytes().len() <= MAX_SYNC_STATE);
    assert!(stored.revisions.contains(&kept));
    assert!(!stored.revisions.contains(&lost));
    assert!(find(&stored, &a.device_id()).is_some());
    out
}

#[test]
fn dropped_earlier_revision_that_was_never_merged_counts_as_refused() {
    for covered in [None, Some(2)] {
        let s = sync_dropping_an_earlier_revision(covered);
        assert!(s.detail.contains("1 revision refused"), "{}", s.detail);
    }
}

#[test]
fn dropped_earlier_revision_that_was_merged_is_silent() {
    for covered in [3, 4] {
        let s = sync_dropping_an_earlier_revision(Some(covered));
        assert!(!s.detail.contains("refused"), "{}", s.detail);
    }
}
