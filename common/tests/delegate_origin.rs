//! The vault belongs to one Aegis web app (D23): request gate, recording the
//! app, replace proof and takeover. Numbers in test names are acceptance
//! criteria. Included from `delegate_session.rs` (`autotests = false`).

use crate::crypto::kdf::Argon2ParamsV2;
use crate::crypto::KdfProfile;
use crate::delegate_session::{
    process_delegate_message, process_message, process_user_response, DelegateOutput, IpcRequest,
    IpcResponse, OwnerProof, SessionOrigin, TakeoverPrompt, SECRET_DELEGATE_SESSION_KEY,
    SECRET_TAKEOVER_PENDING, SECRET_WEB_ORIGIN, TAKEOVER_ALLOW, TAKEOVER_CANCEL,
    TAKEOVER_TTL_SECS,
};
use crate::gen_store::{GenerationStore, ACTIVE_GEN_KEY};
use crate::link::{
    decode_link_code, derive_link_keys, open_link_payload, LinkDropParams, LinkDropState,
    LinkPayloadV1, LINK_RECORD_KEYS,
};
use crate::messages::{ErrorCode, VaultRequest, VaultResponse};
use crate::session_v2::{VaultSessionV2, SECRET_ENVELOPE_V2};
use crate::types::Entry;
use crate::upgrade::UpgradeSnapshot;
use crate::vault::{
    dispatch, ActiveSession, MemoryStore, SecretStore, VaultSession, LOCAL_ONLY_KEYS_V2,
    SECRET_KEYS_V2, SECRET_SESSION, VAULT_INSTANCE_KEYS,
};
use std::cell::Cell;

const PW: &str = "correct horse battery staple";
const NEW_PW: &str = "a different live passphrase";
const WRONG_PW: &str = "wrong passphrase here";
const BACKUP_PW: &str = "P_backup-one-time";
const NOW: u64 = 1_700_000_000;

const ID_A: [u8; 32] = [0xA1; 32];
const ID_B: [u8; 32] = [0xB2; 32];
const A: SessionOrigin = SessionOrigin::WebApp(ID_A);
const B: SessionOrigin = SessionOrigin::WebApp(ID_B);
const C: SessionOrigin = SessionOrigin::WebApp([0xC3; 32]);
const OTHER: SessionOrigin = SessionOrigin::Other;

const MSG_REFUSED: &str = "this vault belongs to a different Aegis web app";
const MSG_NO_APP: &str = "open Aegis from its Freenet address to use this vault";
const MSG_BARE: &str = "this request needs the Aegis session envelope";
const MSG_REPLACE: &str = "replacing this vault needs its current passphrase, its Recovery Kit or an unlocked session";
const MSG_NOT_CONFIRMED: &str = "takeover not confirmed";

thread_local! {
    static RNG_STATE: Cell<u64> = const { Cell::new(0x5151_7272_9393_B4B4) };
}

fn fill(b: &mut [u8]) {
    RNG_STATE.with(|st| {
        for x in b.iter_mut() {
            let mut z = st.get().wrapping_add(0x9E37_79B9_7F4A_7C15);
            st.set(z);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *x = ((z ^ (z >> 31)) & 0xff) as u8;
        }
    });
}

// ---- helpers -----------------------------------------------------------------

fn seed<S: SecretStore>(store: &mut S) {
    let mut s =
        VaultSessionV2::create_with_params(store, PW, Argon2ParamsV2::insecure_for_tests())
            .unwrap();
    for id in ["e1", "e2"] {
        s.doc
            .entries
            .insert(id.to_string(), Entry::new(id, format!("name-{id}")));
    }
    s.persist(store).unwrap();
}

/// A vault with no recorded app.
fn unbound() -> MemoryStore {
    let mut store = MemoryStore::default();
    seed(&mut store);
    store
}

fn record_of(id: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0x01];
    v.extend_from_slice(id);
    v
}

/// A's vault, unlocked by A; returns A's token.
fn owned_by_a() -> (MemoryStore, Vec<u8>) {
    let mut store = unbound();
    let t = unlock_ok(&mut store, &A).expect("token");
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_A)));
    (store, t)
}

fn payload(token: Option<Vec<u8>>, req: VaultRequest, proof: Option<OwnerProof>) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(&IpcRequest { v: 1, token, req, proof }, &mut out).unwrap();
    out
}

fn decode(bytes: &[u8]) -> IpcResponse {
    ciborium::from_reader(bytes).expect("envelope reply")
}

fn send_at(
    store: &mut dyn SecretStore,
    token: Option<Vec<u8>>,
    req: VaultRequest,
    proof: Option<OwnerProof>,
    origin: &SessionOrigin,
    now: u64,
) -> IpcResponse {
    let p = payload(token, req, proof);
    decode(&process_message(store, &p, now, origin, &mut fill).expect("process"))
}

fn send(
    store: &mut dyn SecretStore,
    token: Option<Vec<u8>>,
    req: VaultRequest,
    origin: &SessionOrigin,
) -> IpcResponse {
    send_at(store, token, req, None, origin, NOW)
}

fn send_bare(store: &mut dyn SecretStore, req: VaultRequest, origin: &SessionOrigin) -> VaultResponse {
    let p = req.to_cbor().unwrap();
    let out = process_message(store, &p, NOW, origin, &mut fill).expect("process");
    VaultResponse::from_cbor(&out).expect("bare reply")
}

fn unlock_req() -> VaultRequest {
    VaultRequest::Unlock { passphrase: PW.into() }
}

fn list_req() -> VaultRequest {
    VaultRequest::ListSummaries { query: None }
}

fn take_req(pw: &str) -> VaultRequest {
    VaultRequest::TakeOverVault { passphrase: pw.into() }
}

fn unlock_ok(store: &mut dyn SecretStore, origin: &SessionOrigin) -> Option<Vec<u8>> {
    let r = send(store, None, unlock_req(), origin);
    assert!(matches!(r.resp, VaultResponse::Unlocked { .. }), "{:?}", r.resp);
    r.token
}

fn entry_ids(store: &mut dyn SecretStore, token: Vec<u8>, origin: &SessionOrigin) -> Vec<String> {
    match send(store, Some(token), list_req(), origin).resp {
        VaultResponse::Summaries { entries } => {
            let mut v: Vec<_> = entries.into_iter().map(|e| e.id).collect();
            v.sort();
            v
        }
        other => panic!("expected Summaries, got {other:?}"),
    }
}

fn assert_error(resp: &VaultResponse, code: ErrorCode, message: &str) {
    match resp {
        VaultResponse::Error { code: c, message: m } => {
            assert_eq!((*c, m.as_str()), (code, message))
        }
        other => panic!("expected {code:?} {message:?}, got {other:?}"),
    }
}

fn error_code(resp: &VaultResponse) -> ErrorCode {
    match resp {
        VaultResponse::Error { code, .. } => *code,
        other => panic!("expected an error, got {other:?}"),
    }
}

/// A backup file of a separate vault holding entry "backup-only".
fn backup_blob() -> Vec<u8> {
    let mut store = unbound();
    let mut session: Option<ActiveSession> = None;
    dispatch(&mut store, &mut session, unlock_req());
    let r = dispatch(
        &mut store,
        &mut session,
        VaultRequest::UpsertEntry { entry: Entry::new("backup-only", "from backup") },
    );
    assert!(!matches!(r, VaultResponse::Error { .. }), "{r:?}");
    match dispatch(
        &mut store,
        &mut session,
        VaultRequest::ExportEncrypted { passphrase: BACKUP_PW.into() },
    ) {
        VaultResponse::Export { blob } => blob,
        other => panic!("{other:?}"),
    }
}

fn import_req(blob: Vec<u8>, replace: bool) -> VaultRequest {
    VaultRequest::ImportEncrypted {
        blob,
        passphrase: BACKUP_PW.into(),
        new_passphrase: Some(NEW_PW.into()),
        replace,
    }
}

/// Give the vault in `store` a recovery key: (kit, secret).
fn add_recovery(store: &mut MemoryStore) -> (Vec<u8>, String) {
    let mut session: Option<ActiveSession> = None;
    dispatch(store, &mut session, unlock_req());
    match dispatch(
        store,
        &mut session,
        VaultRequest::GenerateRecoveryKey { kdf_profile: Some(KdfProfile::Test) },
    ) {
        VaultResponse::RecoveryKey { recovery_key, kit } => (kit, recovery_key),
        other => panic!("{other:?}"),
    }
}

fn pass_proof(pw: &str) -> OwnerProof {
    OwnerProof::Passphrase { passphrase: pw.into() }
}

fn kit_proof(kit: &[u8], secret: &str) -> OwnerProof {
    OwnerProof::RecoveryKit { kit: kit.to_vec(), recovery_secret: secret.into() }
}

fn take_over(
    store: &mut dyn SecretStore,
    origin: &SessionOrigin,
    now: u64,
) -> TakeoverPrompt {
    let p = payload(None, take_req(PW), None);
    match process_delegate_message(store, &p, now, origin, &mut fill).expect("process") {
        DelegateOutput::Confirm(prompt) => prompt,
        DelegateOutput::Reply(b) => panic!("expected a prompt, got {:?}", decode(&b).resp),
    }
}

fn answer(
    store: &mut dyn SecretStore,
    id: u32,
    response: &[u8],
    now: u64,
    origin: &SessionOrigin,
) -> Option<IpcResponse> {
    process_user_response(store, id, response, now, origin, &mut fill).map(|b| decode(&b))
}

// ---- 1, 2: another web app is refused ------------------------------------------

#[test]
fn ac01_ac02_other_app_is_refused_without_any_write_and_owner_token_survives() {
    let (mut store, token) = owned_by_a();
    // A stale v1 session record must not be cleaned up by a refused request.
    store.set(SECRET_SESSION, b"stale-v1-session");
    let blob = backup_blob();
    let cases: Vec<(VaultRequest, Option<OwnerProof>)> = vec![
        (unlock_req(), None),
        (list_req(), None),
        (VaultRequest::Lock, None),
        (import_req(blob.clone(), true), None),
        (import_req(blob, true), Some(pass_proof(PW))),
    ];
    for (req, proof) in cases {
        for tok in [None, Some(token.clone())] {
            let before = store.all_pairs();
            let r = send_at(&mut store, tok, req.clone(), proof.clone(), &B, NOW + 1);
            assert_error(&r.resp, ErrorCode::OriginRefused, MSG_REFUSED);
            assert!(r.token.is_none());
            assert!(store.all_pairs() == before, "store changed by {req:?}");
        }
    }
    assert_eq!(entry_ids(&mut store, token, &A), ["e1", "e2"]);
}

#[test]
fn status_for_another_app_is_locked_tokenless_and_read_only() {
    let (mut store, token) = owned_by_a();
    store.set(SECRET_SESSION, b"stale-v1-session");
    for origin in [B, OTHER] {
        let before = store.all_pairs();
        let r = send(&mut store, Some(token.clone()), VaultRequest::Status, &origin);
        assert!(
            matches!(r.resp, VaultResponse::Status { has_vault: true, unlocked: false, .. }),
            "{:?}",
            r.resp
        );
        assert!(r.token.is_none());
        assert!(store.all_pairs() == before);
    }
    let before = store.all_pairs();
    let r = send_bare(&mut store, VaultRequest::Status, &B);
    assert!(matches!(r, VaultResponse::Status { has_vault: true, unlocked: false, .. }));
    assert!(store.all_pairs() == before);
}

// ---- 3, 4: no web-app identity, or no envelope ----------------------------------

fn gated_requests() -> Vec<VaultRequest> {
    vec![
        VaultRequest::CreateVault { passphrase: PW.into(), kdf_profile: KdfProfile::Test },
        unlock_req(),
        list_req(),
        VaultRequest::Lock,
        import_req(vec![1, 2, 3], true),
        VaultRequest::LinkLocate { code: "AEGL-X".into() },
        take_req(PW),
    ]
}

#[test]
fn ac03_origin_other_is_refused_on_empty_and_existing_vaults() {
    let (owned, token) = owned_by_a();
    for mut store in [MemoryStore::default(), unbound(), owned] {
        for req in gated_requests() {
            let before = store.all_pairs();
            let r = send(&mut store, Some(token.clone()), req.clone(), &OTHER);
            assert_error(&r.resp, ErrorCode::InvalidRequest, MSG_NO_APP);
            assert!(r.token.is_none());
            assert!(store.all_pairs() == before, "store changed by {req:?}");
        }
    }
}

#[test]
fn ac04_bare_payloads_are_refused_for_every_origin() {
    let (owned, _) = owned_by_a();
    for mut store in [MemoryStore::default(), unbound(), owned] {
        for origin in [A, B, OTHER] {
            for req in gated_requests() {
                let before = store.all_pairs();
                let r = send_bare(&mut store, req.clone(), &origin);
                assert_error(&r, ErrorCode::InvalidRequest, MSG_BARE);
                assert!(store.all_pairs() == before, "store changed by {req:?}");
            }
        }
    }
}

#[test]
fn ac04_bare_status_reports_a_locked_vault() {
    let (mut store, _) = owned_by_a();
    for origin in [A, B, OTHER] {
        let before = store.all_pairs();
        let r = send_bare(&mut store, VaultRequest::Status, &origin);
        assert!(
            matches!(r, VaultResponse::Status { has_vault: true, unlocked: false, .. }),
            "{r:?}"
        );
        assert!(store.all_pairs() == before);
    }
}

// ---- 5, 6, 7: recording the app --------------------------------------------------

#[test]
fn ac05_unrecorded_vault_binds_only_on_a_successful_unlock() {
    let mut store = unbound();
    let r = send(&mut store, None, VaultRequest::Unlock { passphrase: WRONG_PW.into() }, &A);
    assert!(matches!(r.resp, VaultResponse::Error { .. }));
    assert!(store.get(SECRET_WEB_ORIGIN).is_none());
    // Without a session any app passes the gate, but the vault stays locked.
    let r = send(&mut store, None, list_req(), &B);
    assert_eq!(error_code(&r.resp), ErrorCode::Locked);
    assert!(store.get(SECRET_WEB_ORIGIN).is_none());

    unlock_ok(&mut store, &A);
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_A)));
    let r = send(&mut store, None, unlock_req(), &B);
    assert_error(&r.resp, ErrorCode::OriginRefused, MSG_REFUSED);
}

#[test]
fn unlock_without_a_clock_still_records_the_app() {
    let mut store = unbound();
    let r = send_at(&mut store, None, unlock_req(), None, &A, 0);
    assert!(matches!(r.resp, VaultResponse::Unlocked { .. }), "{:?}", r.resp);
    assert!(r.token.is_none());
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_A)));
}

#[test]
fn ac06_imported_snapshot_is_unrecorded_until_the_next_unlock() {
    let (mut source, token) = owned_by_a();
    let vault_id = VaultSessionV2::unlock(&mut source.clone(), PW).unwrap().vault_id();
    let snapshot = match send(&mut source, Some(token), VaultRequest::ExportForUpgrade {}, &A).resp
    {
        VaultResponse::UpgradeSnapshot { snapshot } => snapshot,
        other => panic!("{other:?}"),
    };

    let mut store = MemoryStore::default();
    let r = send(&mut store, None, VaultRequest::ImportUpgradeSnapshot { snapshot }, &A);
    assert_eq!(r.resp, VaultResponse::Ok);
    assert!(store.get(SECRET_WEB_ORIGIN).is_none());

    let t = unlock_ok(&mut store, &A).unwrap();
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_A)));
    assert_eq!(VaultSessionV2::unlock(&mut store.clone(), PW).unwrap().vault_id(), vault_id);
    assert_eq!(entry_ids(&mut store, t, &A), ["e1", "e2"]);
}

fn assert_bound_to_a_only(store: &mut MemoryStore) {
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_A)));
    let r = send(store, None, list_req(), &B);
    assert_error(&r.resp, ErrorCode::OriginRefused, MSG_REFUSED);
}

#[test]
fn ac07_create_records_the_app_over_a_leftover_record() {
    let mut store = MemoryStore::default();
    store.set(SECRET_WEB_ORIGIN, &record_of(&ID_B));
    let r = send(
        &mut store,
        None,
        VaultRequest::CreateVault { passphrase: PW.into(), kdf_profile: KdfProfile::Test },
        &A,
    );
    assert!(!matches!(r.resp, VaultResponse::Error { .. }), "{:?}", r.resp);
    assert_bound_to_a_only(&mut store);
}

#[test]
fn ac07_recovery_unlock_records_the_app() {
    let mut store = unbound();
    let (_, secret) = add_recovery(&mut store);
    let r = send(&mut store, None, VaultRequest::UnlockWithRecovery { recovery_key: secret }, &A);
    assert!(matches!(r.resp, VaultResponse::Unlocked { .. }), "{:?}", r.resp);
    assert_bound_to_a_only(&mut store);
}

#[test]
fn ac07_recovery_kit_import_records_the_app() {
    let mut store = unbound();
    let (kit, secret) = add_recovery(&mut store);
    let r = send(
        &mut store,
        None,
        VaultRequest::ImportRecoveryKit {
            kit,
            recovery_secret: secret,
            new_passphrase: NEW_PW.into(),
            backup: Vec::new(),
            backup_passphrase: None,
        },
        &A,
    );
    assert!(matches!(r.resp, VaultResponse::Unlocked { .. }), "{:?}", r.resp);
    assert_bound_to_a_only(&mut store);
}

#[test]
fn ac07_import_into_an_empty_store_needs_no_proof_and_records_the_app() {
    for replace in [false, true] {
        let mut store = MemoryStore::default();
        let r = send(&mut store, None, import_req(backup_blob(), replace), &A);
        assert!(matches!(r.resp, VaultResponse::Unlocked { .. }), "{:?}", r.resp);
        assert_bound_to_a_only(&mut store);
    }
}

#[test]
fn ac07_accept_link_records_the_app_and_offers_never_carry_records() {
    let (mut source, token) = owned_by_a();
    // A pending takeover must not travel either.
    take_over(&mut source, &B, NOW);
    let (code, state) =
        match send(&mut source, Some(token), VaultRequest::CreateLinkOffer {}, &A).resp {
            VaultResponse::LinkOffer { code, state, .. } => (code, state),
            other => panic!("{other:?}"),
        };

    let keys = derive_link_keys(&decode_link_code(&code).unwrap());
    let params = LinkDropParams::from_keys(&keys).to_cbor();
    let st = LinkDropState::from_cbor(&state).unwrap();
    let pt = open_link_payload(&keys, &params, &st.body).unwrap();
    let offer: LinkPayloadV1 = ciborium::from_reader(pt.as_slice()).unwrap();
    for (k, _) in &offer.records {
        assert_ne!(k.as_slice(), SECRET_WEB_ORIGIN);
        assert_ne!(k.as_slice(), SECRET_TAKEOVER_PENDING);
    }

    let mut store = MemoryStore::default();
    let r = send(
        &mut store,
        None,
        VaultRequest::AcceptLink { code, state, passphrase: PW.into() },
        &B,
    );
    assert!(matches!(r.resp, VaultResponse::Linked { .. }), "{:?}", r.resp);
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_B)));
}

#[test]
fn ac07_v1_unlock_records_the_app() {
    let mut store = MemoryStore::default();
    drop(VaultSession::create(&mut store, PW, KdfProfile::Test).unwrap());
    let r = send(&mut store, None, unlock_req(), &A);
    assert!(matches!(r.resp, VaultResponse::Unlocked { .. }), "{:?}", r.resp);
    assert_bound_to_a_only(&mut store);
}

#[test]
fn migrating_a_v1_vault_records_the_app() {
    let mut store = MemoryStore::default();
    drop(VaultSession::create(&mut store, PW, KdfProfile::Test).unwrap());
    let r = send(&mut store, None, VaultRequest::MigrateVault { passphrase: PW.into() }, &A);
    assert!(matches!(r.resp, VaultResponse::Migrated { .. }), "{:?}", r.resp);
    assert_bound_to_a_only(&mut store);
}

#[test]
fn malformed_envelope_counts_as_an_existing_vault() {
    let mut store = MemoryStore::default();
    store.set(SECRET_ENVELOPE_V2, b"garbage");
    store.set(SECRET_WEB_ORIGIN, &record_of(&ID_A));
    let before = store.all_pairs();
    let r = send(&mut store, None, unlock_req(), &B);
    assert_error(&r.resp, ErrorCode::OriginRefused, MSG_REFUSED);
    assert!(store.all_pairs() == before);
}

#[test]
fn malformed_record_matches_no_app_and_prompts_as_unknown() {
    let mut long = record_of(&ID_A);
    long.push(0);
    let mut wrong_version = record_of(&ID_A);
    wrong_version[0] = 0x02;
    for bad in [Vec::new(), vec![0x01; 10], long, wrong_version] {
        let mut store = unbound();
        store.set(SECRET_WEB_ORIGIN, &bad);
        for origin in [A, B] {
            let before = store.all_pairs();
            let r = send(&mut store, None, unlock_req(), &origin);
            assert_error(&r.resp, ErrorCode::OriginRefused, MSG_REFUSED);
            assert!(store.all_pairs() == before);
        }
        let prompt = take_over(&mut store, &A, NOW);
        assert!(prompt.message.contains("unknown"), "{}", prompt.message);
        let r = answer(&mut store, prompt.request_id, b"Allow", NOW, &A).unwrap();
        assert_eq!(r.resp, VaultResponse::Ok);
        assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_A)));
    }
}

// ---- 8, 9: replacing a vault -------------------------------------------------------

#[test]
fn ac08_replace_without_ownership_proof_fails_and_changes_nothing() {
    let (mut store, _) = owned_by_a();
    let (kit, secret) = add_recovery(&mut store);
    let mut foreign = unbound();
    let (foreign_kit, foreign_secret) = add_recovery(&mut foreign);
    let blob = backup_blob();
    let proofs = [
        None,
        Some(pass_proof(WRONG_PW)),
        Some(pass_proof("")),
        Some(kit_proof(&kit, &foreign_secret)),
        Some(kit_proof(&foreign_kit, &foreign_secret)),
        Some(kit_proof(&foreign_kit, &secret)),
        Some(kit_proof(b"not a kit", &secret)),
    ];
    for (i, proof) in proofs.into_iter().enumerate() {
        for tok in [None, Some(vec![7u8; 64])] {
            let before = store.all_pairs();
            let r = send_at(
                &mut store,
                tok,
                import_req(blob.clone(), true),
                proof.clone(),
                &A,
                NOW,
            );
            assert_error(&r.resp, ErrorCode::AuthFailed, MSG_REPLACE);
            assert!(r.token.is_none());
            assert!(store.all_pairs() == before, "proof case {i}");
        }
    }
}

#[test]
fn replace_proof_is_checked_before_the_backup_is_opened() {
    let (mut store, _) = owned_by_a();
    let before = store.all_pairs();
    let r = send(&mut store, None, import_req(b"not a backup".to_vec(), true), &A);
    assert_error(&r.resp, ErrorCode::AuthFailed, MSG_REPLACE);
    assert!(store.all_pairs() == before);
}

#[test]
fn unrecorded_vault_also_needs_proof_to_be_replaced() {
    let mut store = unbound();
    let before = store.all_pairs();
    let r = send(&mut store, None, import_req(backup_blob(), true), &B);
    assert_error(&r.resp, ErrorCode::AuthFailed, MSG_REPLACE);
    assert!(store.all_pairs() == before);
}

fn assert_replaced(store: &mut MemoryStore, r: IpcResponse) {
    assert!(matches!(r.resp, VaultResponse::Unlocked { .. }), "{:?}", r.resp);
    let ids = entry_ids(store, r.token.expect("token"), &A);
    assert_eq!(ids, ["backup-only", "e1", "e2"]);
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_A)));
}

#[test]
fn ac08_replace_succeeds_with_a_valid_token_and_ignores_the_proof() {
    for proof in [None, Some(pass_proof(WRONG_PW))] {
        let (mut store, token) = owned_by_a();
        let r = send_at(&mut store, Some(token), import_req(backup_blob(), true), proof, &A, NOW);
        assert_replaced(&mut store, r);
    }
}

#[test]
fn ac08_replace_succeeds_with_the_current_passphrase() {
    let (mut store, _) = owned_by_a();
    let r = send_at(
        &mut store,
        None,
        import_req(backup_blob(), true),
        Some(pass_proof(PW)),
        &A,
        NOW,
    );
    assert_replaced(&mut store, r);
}

#[test]
fn ac08_replace_succeeds_with_the_recovery_kit_and_secret() {
    let (mut store, _) = owned_by_a();
    let (kit, secret) = add_recovery(&mut store);
    let r = send_at(
        &mut store,
        None,
        import_req(backup_blob(), true),
        Some(kit_proof(&kit, &secret)),
        &A,
        NOW,
    );
    assert_replaced(&mut store, r);
}

#[test]
fn replace_proof_accepts_only_the_current_kit() {
    let (mut store, _) = owned_by_a();
    let superseded = add_recovery(&mut store);
    let current = add_recovery(&mut store);
    let blob = backup_blob();

    let refused = |store: &mut MemoryStore, kit: &(Vec<u8>, String)| {
        let before = store.all_pairs();
        let r = send_at(
            store,
            None,
            import_req(blob.clone(), true),
            Some(kit_proof(&kit.0, &kit.1)),
            &A,
            NOW,
        );
        assert_error(&r.resp, ErrorCode::AuthFailed, MSG_REPLACE);
        assert!(r.token.is_none());
        assert!(store.all_pairs() == before);
    };
    refused(&mut store, &superseded);

    let mut revoked_store = store.clone();
    let mut session: Option<ActiveSession> = None;
    dispatch(&mut revoked_store, &mut session, unlock_req());
    let r = dispatch(&mut revoked_store, &mut session, VaultRequest::RevokeRecoveryKey);
    assert!(!matches!(r, VaultResponse::Error { .. }), "{r:?}");
    refused(&mut revoked_store, &current);

    let r = send_at(
        &mut store,
        None,
        import_req(blob.clone(), true),
        Some(kit_proof(&current.0, &current.1)),
        &A,
        NOW,
    );
    assert_replaced(&mut store, r);
}

#[test]
fn replace_of_a_v1_vault_accepts_its_passphrase_only() {
    let mut store = MemoryStore::default();
    drop(VaultSession::create(&mut store, PW, KdfProfile::Test).unwrap());
    let before = store.all_pairs();
    let blob = backup_blob();
    let r = send_at(
        &mut store,
        None,
        import_req(blob.clone(), true),
        Some(pass_proof(WRONG_PW)),
        &A,
        NOW,
    );
    assert_error(&r.resp, ErrorCode::AuthFailed, MSG_REPLACE);
    assert!(store.all_pairs() == before);
    let r = send_at(&mut store, None, import_req(blob, true), Some(pass_proof(PW)), &A, NOW);
    assert!(matches!(r.resp, VaultResponse::Unlocked { .. }), "{:?}", r.resp);
}

#[test]
fn ac09_plain_dispatch_replaces_without_proof() {
    let (mut store, _) = owned_by_a();
    let mut session: Option<ActiveSession> = None;
    let r = dispatch(&mut store, &mut session, import_req(backup_blob(), true));
    assert!(matches!(r, VaultResponse::Unlocked { .. }), "{r:?}");
}

// ---- 10: the records live outside the vault ------------------------------------------

#[test]
fn ac10_records_survive_commits_rotation_and_replace() {
    let mut store = GenerationStore::new(MemoryStore::default());
    seed(&mut store);
    let token = unlock_ok(&mut store, &A).unwrap();
    take_over(&mut store, &B, NOW);
    let pending = store.get(SECRET_TAKEOVER_PENDING).unwrap();
    let record = record_of(&ID_A);

    let r = send(
        &mut store,
        Some(token),
        VaultRequest::UpsertEntry { entry: Entry::new("e3", "name-e3") },
        &A,
    );
    assert!(!matches!(r.resp, VaultResponse::Error { .. }), "{:?}", r.resp);
    let r = send(
        &mut store,
        r.token,
        VaultRequest::RotateKeys { passphrase: PW.into(), recovery_key: None },
        &A,
    );
    assert!(matches!(r.resp, VaultResponse::Rotated { .. }), "{:?}", r.resp);
    assert!(store.get(ACTIVE_GEN_KEY).is_some());
    assert_eq!(store.get(SECRET_WEB_ORIGIN).as_ref(), Some(&record));

    let r = send(&mut store, r.token, import_req(backup_blob(), true), &A);
    assert!(matches!(r.resp, VaultResponse::Unlocked { .. }), "{:?}", r.resp);
    assert_eq!(store.get(SECRET_WEB_ORIGIN).as_ref(), Some(&record));
    assert_eq!(store.get(SECRET_TAKEOVER_PENDING).as_ref(), Some(&pending));

    // Stored under their own names, not under a generation prefix.
    let inner = store.into_inner();
    assert_eq!(inner.get(SECRET_WEB_ORIGIN), Some(record));
    assert_eq!(inner.get(SECRET_TAKEOVER_PENDING), Some(pending));
}

#[test]
fn ac10_records_are_in_no_vault_key_list() {
    for list in [SECRET_KEYS_V2, LOCAL_ONLY_KEYS_V2, VAULT_INSTANCE_KEYS, LINK_RECORD_KEYS] {
        assert!(!list.contains(&SECRET_WEB_ORIGIN));
        assert!(!list.contains(&SECRET_TAKEOVER_PENDING));
    }
}

#[test]
fn ac10_snapshots_never_carry_the_records_and_reject_them() {
    let (mut store, token) = owned_by_a();
    take_over(&mut store, &B, NOW);
    let snapshot = match send(&mut store, Some(token), VaultRequest::ExportForUpgrade {}, &A).resp {
        VaultResponse::UpgradeSnapshot { snapshot } => snapshot,
        other => panic!("{other:?}"),
    };
    let decoded: UpgradeSnapshot = ciborium::from_reader(snapshot.as_slice()).unwrap();
    for key in [SECRET_WEB_ORIGIN, SECRET_TAKEOVER_PENDING] {
        assert!(decoded.records.iter().all(|(k, _)| k.as_slice() != key));

        let mut bad: UpgradeSnapshot = ciborium::from_reader(snapshot.as_slice()).unwrap();
        bad.records.push((
            serde_bytes::ByteBuf::from(key.to_vec()),
            serde_bytes::ByteBuf::from(record_of(&ID_B)),
        ));
        let mut bytes = Vec::new();
        ciborium::into_writer(&bad, &mut bytes).unwrap();
        let mut empty = MemoryStore::default();
        let r = send(&mut empty, None, VaultRequest::ImportUpgradeSnapshot { snapshot: bytes }, &A);
        assert_eq!(error_code(&r.resp), ErrorCode::InvalidRequest);
        assert!(empty.all_pairs().is_empty());
    }
}

// ---- 11: asking for a takeover -----------------------------------------------------

#[test]
fn ac11_takeover_refusals_are_ordered_and_write_nothing() {
    fn check(store: &mut MemoryStore, pw: &str, origin: &SessionOrigin, now: u64, code: ErrorCode) {
        let before = store.all_pairs();
        let p = payload(None, take_req(pw), None);
        match process_delegate_message(store, &p, now, origin, &mut fill).unwrap() {
            DelegateOutput::Reply(b) => {
                let r = decode(&b);
                assert_eq!(error_code(&r.resp), code, "{:?}", r.resp);
                assert!(r.token.is_none());
            }
            DelegateOutput::Confirm(p) => panic!("unexpected prompt {p:?}"),
        }
        assert!(store.all_pairs() == before);
    }
    // No clock comes first, even with no vault.
    check(&mut MemoryStore::default(), PW, &B, 0, ErrorCode::InvalidRequest);
    check(&mut MemoryStore::default(), PW, &B, NOW, ErrorCode::NotFound);
    // Not needed comes before the passphrase check.
    check(&mut unbound(), WRONG_PW, &B, NOW, ErrorCode::InvalidRequest);
    let (mut store, _) = owned_by_a();
    check(&mut store, WRONG_PW, &A, NOW, ErrorCode::InvalidRequest);
    check(&mut store, WRONG_PW, &B, NOW, ErrorCode::AuthFailed);
    check(&mut store, PW, &B, 0, ErrorCode::InvalidRequest);

    for (s, origin) in [(unbound(), B), (store, A)] {
        let mut s = s;
        let r = send(&mut s, None, take_req(PW), &origin);
        assert_error(&r.resp, ErrorCode::InvalidRequest, "takeover not needed");
    }
}

#[test]
fn ac11_takeover_prompt_names_both_apps_and_leaves_the_owner_working() {
    let (mut store, token) = owned_by_a();
    let ks = store.get(SECRET_DELEGATE_SESSION_KEY);
    let prompt = take_over(&mut store, &B, NOW);
    let a58 = bs58::encode(ID_A).into_string();
    let b58 = bs58::encode(ID_B).into_string();
    assert!(prompt.message.contains(&a58), "{}", prompt.message);
    assert!(prompt.message.contains(&b58), "{}", prompt.message);
    assert!(prompt.message.to_lowercase().contains("just asked"), "{}", prompt.message);
    assert!(!prompt.message.contains(PW));
    assert_eq!(prompt.responses, [TAKEOVER_ALLOW, TAKEOVER_CANCEL]);
    assert_eq!(prompt.responses, ["Allow", "Cancel"]);

    let mut want = vec![0x01];
    want.extend_from_slice(&prompt.request_id.to_le_bytes());
    want.extend_from_slice(&ID_B);
    want.extend_from_slice(&(NOW + TAKEOVER_TTL_SECS).to_le_bytes());
    assert_eq!(store.get(SECRET_TAKEOVER_PENDING), Some(want));
    assert_eq!(TAKEOVER_TTL_SECS, 300);

    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_A)));
    assert_eq!(store.get(SECRET_DELEGATE_SESSION_KEY), ks);
    assert_eq!(entry_ids(&mut store, token, &A), ["e1", "e2"]);

    // The text depends on the two ids only.
    let mut other = unbound();
    other.set(SECRET_WEB_ORIGIN, &record_of(&[0x11; 32]));
    let p2 = take_over(&mut other, &C, NOW + 77);
    let normalise = |m: &str, new: [u8; 32], cur: [u8; 32]| {
        m.replace(&bs58::encode(new).into_string(), "<new>")
            .replace(&bs58::encode(cur).into_string(), "<current>")
    };
    assert_eq!(
        normalise(&prompt.message, ID_B, ID_A),
        normalise(&p2.message, [0xC3; 32], [0x11; 32])
    );
}

#[test]
fn process_message_turns_a_prompt_into_an_error_without_the_request_id() {
    let (mut store, _) = owned_by_a();
    let r = send(&mut store, None, take_req(PW), &B);
    assert_eq!(error_code(&r.resp), ErrorCode::InvalidRequest);
    assert!(r.token.is_none());
}

// ---- 12, 13: answering the prompt ----------------------------------------------------

#[test]
fn ac12_allow_moves_the_vault_and_ends_the_previous_session() {
    let (mut store, token) = owned_by_a();
    let ks = store.get(SECRET_DELEGATE_SESSION_KEY);
    let prompt = take_over(&mut store, &B, NOW);
    let r = answer(&mut store, prompt.request_id, b"Allow", NOW + 1, &B).expect("reply");
    assert_eq!(r.resp, VaultResponse::Ok);
    assert!(r.token.is_none());
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_B)));
    assert_ne!(store.get(SECRET_DELEGATE_SESSION_KEY), ks);
    assert!(store.get(SECRET_TAKEOVER_PENDING).is_none());

    let r = send(&mut store, Some(token.clone()), list_req(), &A);
    assert_error(&r.resp, ErrorCode::OriginRefused, MSG_REFUSED);
    let r = send(&mut store, Some(token), list_req(), &B);
    assert_eq!(error_code(&r.resp), ErrorCode::Locked);
    let t = unlock_ok(&mut store, &B).unwrap();
    assert_eq!(entry_ids(&mut store, t, &B), ["e1", "e2"]);
}

#[test]
fn ac12_allow_at_the_expiry_second_still_counts() {
    let (mut store, _) = owned_by_a();
    let prompt = take_over(&mut store, &B, NOW);
    let r = answer(&mut store, prompt.request_id, b"Allow", NOW + TAKEOVER_TTL_SECS, &B).unwrap();
    assert_eq!(r.resp, VaultResponse::Ok);
}

#[test]
fn allow_without_a_web_app_origin_is_accepted_for_the_pending_app() {
    let (mut store, _) = owned_by_a();
    let prompt = take_over(&mut store, &B, NOW);
    let r = answer(&mut store, prompt.request_id, b"Allow", NOW, &OTHER).unwrap();
    assert_eq!(r.resp, VaultResponse::Ok);
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&ID_B)));
}

#[test]
fn ac12_every_other_answer_keeps_the_owner_and_uses_up_the_prompt() {
    // (id offset, response, time of answer)
    let cases: [(u32, &[u8], u64); 8] = [
        (0, b"Cancel", NOW + 1),
        (0, b"allow", NOW + 1),
        (0, b"Allow\n", NOW + 1),
        (0, b"", NOW + 1),
        (0, b"\"Allow\"", NOW + 1),
        (1, b"Allow", NOW + 1),
        (0, b"Allow", NOW + TAKEOVER_TTL_SECS + 1),
        (0, b"Allow", 0),
    ];
    let (base, token) = owned_by_a();
    for (offset, response, now) in cases {
        let mut store = base.clone();
        let prompt = take_over(&mut store, &B, NOW);
        let mut want = store.all_pairs();
        want.retain(|(k, _)| k.as_slice() != SECRET_TAKEOVER_PENDING);
        let id = prompt.request_id.wrapping_add(offset);
        let r = answer(&mut store, id, response, now, &B).expect("reply");
        assert_error(&r.resp, ErrorCode::InvalidRequest, MSG_NOT_CONFIRMED);
        assert!(r.token.is_none());
        assert!(store.all_pairs() == want, "{response:?} at {now}");
        assert!(answer(&mut store, prompt.request_id, b"Allow", NOW + 1, &B).is_none());
        assert!(store.all_pairs() == want);
        assert_eq!(entry_ids(&mut store, token.clone(), &A), ["e1", "e2"]);
    }
}

#[test]
fn ac13_an_answer_from_a_third_app_is_ignored() {
    let (mut store, _) = owned_by_a();
    let prompt = take_over(&mut store, &B, NOW);
    for origin in [C, A] {
        for response in [&b"Allow"[..], b"Cancel"] {
            let before = store.all_pairs();
            assert!(answer(&mut store, prompt.request_id, response, NOW, &origin).is_none());
            assert!(store.all_pairs() == before);
        }
    }
    let r = answer(&mut store, prompt.request_id, b"Allow", NOW, &B).unwrap();
    assert_eq!(r.resp, VaultResponse::Ok);
}

#[test]
fn a_newer_takeover_request_replaces_the_earlier_one() {
    let (mut store, _) = owned_by_a();
    let first = take_over(&mut store, &B, NOW);
    let second = take_over(&mut store, &C, NOW);
    assert_ne!(first.request_id, second.request_id);
    assert!(answer(&mut store, first.request_id, b"Allow", NOW, &B).is_none());
    let r = answer(&mut store, second.request_id, b"Allow", NOW, &C).unwrap();
    assert_eq!(r.resp, VaultResponse::Ok);
    assert_eq!(store.get(SECRET_WEB_ORIGIN), Some(record_of(&[0xC3; 32])));
}

#[test]
fn an_answer_with_nothing_pending_sends_nothing() {
    let (mut store, _) = owned_by_a();
    let before = store.all_pairs();
    assert!(answer(&mut store, 0, b"Allow", NOW, &B).is_none());
    assert!(store.all_pairs() == before);
}

#[test]
fn plain_dispatch_refuses_takeover() {
    let (mut store, _) = owned_by_a();
    let before = store.all_pairs();
    let mut session: Option<ActiveSession> = None;
    let r = dispatch(&mut store, &mut session, take_req(PW));
    assert_error(&r, ErrorCode::InvalidRequest, "takeover not permitted");
    assert!(store.all_pairs() == before);
}

// ---- 14: wire shapes -------------------------------------------------------------------

#[test]
fn ac14_takeover_refusal_code_and_proofs_round_trip() {
    let req = take_req("pw");
    assert_eq!(VaultRequest::from_cbor(&req.to_cbor().unwrap()).unwrap(), req);
    assert_eq!(
        hex::encode(req.to_cbor().unwrap()),
        "a2626f706f74616b655f6f7665725f7661756c746a70617373706872617365627077"
    );

    let mut code = Vec::new();
    ciborium::into_writer(&ErrorCode::OriginRefused, &mut code).unwrap();
    assert_eq!(code, b"\x6eorigin_refused");

    for proof in [pass_proof("pw"), kit_proof(&[0, 1, 255], "AEGIS2-X")] {
        let env = IpcRequest { v: 1, token: None, req: VaultRequest::Status, proof: Some(proof) };
        let mut out = Vec::new();
        ciborium::into_writer(&env, &mut out).unwrap();
        let back: IpcRequest = ciborium::from_reader(out.as_slice()).unwrap();
        assert_eq!(back, env);
    }
}

#[test]
fn ac14_proof_as_the_ui_encodes_it_decodes() {
    use ciborium::Value;
    let text = |s: &str| Value::Text(s.into());
    let envelope = Value::Map(vec![
        (text("v"), Value::Integer(1.into())),
        (text("token"), Value::Null),
        (text("req"), Value::Map(vec![(text("op"), text("status"))])),
        (
            text("proof"),
            Value::Map(vec![
                (text("kind"), text("recovery_kit")),
                (text("kit"), Value::Bytes(vec![1, 2, 3])),
                (text("recovery_secret"), text("s")),
            ]),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&envelope, &mut out).unwrap();
    let back: IpcRequest = ciborium::from_reader(out.as_slice()).unwrap();
    assert_eq!(back.proof, Some(kit_proof(&[1, 2, 3], "s")));
}
