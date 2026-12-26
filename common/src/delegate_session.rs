//! Freenet delegate session token (D19).
//!
//! The vault-delegate runs fresh for every request, so an unlocked session
//! would be forgotten at once. While a v2 vault is unlocked the delegate hands
//! the UI an opaque token sealed under a rotating session-wrap key K_s (kept in
//! the delegate secret store). The UI sends it back with each request and the
//! delegate rebuilds the session from it without Argon2.
//!
//! Everything here is a pure function over `(store, now, origin, rng)`.
//!
//! The vault also records the Aegis web app it belongs to (D23). `Status` is
//! served to every caller; every other request needs the envelope and a web-app
//! origin, and on a vault with a recorded app, that app. Another app can take
//! over with the current passphrase and a confirmation in the Freenet prompt.

use crate::crypto::secret::RootSecret;
use crate::messages::{ErrorCode, VaultRequest, VaultResponse};
use crate::session_v2::{verify_recovery_kit, VaultSessionV2};
use crate::upgrade::{
    export_upgrade_snapshot, import_upgrade_snapshot, ERR_COMMIT_PREFIX, ERR_INVALID,
    ERR_TOO_LARGE,
};
use crate::vault::{
    detect_persisted_format, dispatch, peek_local_document, ActiveSession, PersistedFormat,
    SecretStore, VaultError, SECRET_SESSION,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret-store key for K_s. CBOR value: SessionKeyRecord.
pub const SECRET_DELEGATE_SESSION_KEY: &[u8] = b"aegis.v2.delegate_session_key";
pub const TOKEN_VERSION: u8 = 0x01;
pub const TOKEN_AAD_LABEL: &[u8] = b"aegis/v2/delegate-session-token/v1";
pub const IPC_VERSION: u32 = 1;
pub const SESSION_IDLE_SECS: u64 = 15 * 60;
pub const SESSION_ABSOLUTE_SECS: u64 = 12 * 60 * 60;
/// Upper bound on accepted token length (checked before any parsing).
pub const MAX_TOKEN_LEN: usize = 512;

const KID_LEN: usize = 16;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MIN_TOKEN_LEN: usize = 1 + KID_LEN + NONCE_LEN + TAG_LEN;

/// Who sent the request, as seen by the delegate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOrigin {
    /// MessageOrigin::WebApp(ContractInstanceId) — the 32 id bytes.
    WebApp([u8; 32]),
    /// origin None, or any other / unknown origin.
    Other,
}

impl SessionOrigin {
    /// WebApp(id) -> id (32 bytes); Other -> [0x00] (1 byte).
    pub fn aad_bytes(&self) -> Vec<u8> {
        match self {
            SessionOrigin::WebApp(id) => id.to_vec(),
            SessionOrigin::Other => vec![0x00],
        }
    }
}

/// Random source: fills the slice with CSPRNG bytes.
pub type RngFn<'a> = &'a mut dyn FnMut(&mut [u8]);

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SessionKeyRecord {
    #[serde(with = "serde_bytes")]
    kid: Vec<u8>,
    #[serde(with = "serde_bytes")]
    key: Vec<u8>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct TokenClaims {
    #[serde(with = "serde_bytes")]
    root: Vec<u8>,
    #[serde(with = "serde_bytes")]
    vault_id: Vec<u8>,
    key_epoch: u32,
    issued_at: u64,
    expires_at: u64,
}

/// Non-secret view of a token, for tests/diagnostics. Never contains root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    pub kid: [u8; 16],
    pub vault_id: [u8; 16],
    pub key_epoch: u32,
    pub issued_at: u64,
    pub expires_at: u64,
}

fn load_session_key(store: &dyn SecretStore) -> Option<SessionKeyRecord> {
    let mut bytes = store.get(SECRET_DELEGATE_SESSION_KEY)?;
    let rec: Result<SessionKeyRecord, _> = ciborium::from_reader(bytes.as_slice());
    bytes.zeroize();
    let rec = rec.ok()?;
    if rec.kid.len() != KID_LEN || rec.key.len() != KEY_LEN {
        return None;
    }
    Some(rec)
}

fn token_aad(kid: &[u8], origin: &SessionOrigin) -> Vec<u8> {
    let mut aad = Vec::with_capacity(TOKEN_AAD_LABEL.len() + kid.len() + 32);
    aad.extend_from_slice(TOKEN_AAD_LABEL);
    aad.extend_from_slice(kid);
    aad.extend_from_slice(&origin.aad_bytes());
    aad
}

/// Overwrite K_s with fresh random kid (16) + key (32) via store.set.
pub fn rotate_session_key(store: &mut dyn SecretStore, rng: RngFn<'_>) {
    let mut rec = SessionKeyRecord {
        kid: vec![0u8; KID_LEN],
        key: vec![0u8; KEY_LEN],
    };
    rng(&mut rec.kid);
    rng(&mut rec.key);
    let mut buf = Vec::new();
    if ciborium::into_writer(&rec, &mut buf).is_ok() {
        store.set(SECRET_DELEGATE_SESSION_KEY, &buf);
    }
    buf.zeroize();
}

/// Seal a token for `session` under the current K_s. None if K_s is
/// missing or malformed, or now == 0. expires_at = now + SESSION_IDLE_SECS.
/// Reads the store only; never writes.
pub fn issue_token(
    store: &dyn SecretStore,
    session: &VaultSessionV2,
    issued_at: u64,
    now: u64,
    origin: &SessionOrigin,
    rng: RngFn<'_>,
) -> Option<Vec<u8>> {
    if now == 0 {
        return None;
    }
    let ks = load_session_key(store)?;
    let claims = TokenClaims {
        root: session.root_secret().as_bytes().to_vec(),
        vault_id: session.vault_id().to_vec(),
        key_epoch: session.key_epoch(),
        issued_at,
        expires_at: now.saturating_add(SESSION_IDLE_SECS),
    };
    let mut pt = Vec::new();
    ciborium::into_writer(&claims, &mut pt).ok()?;
    let mut nonce = [0u8; NONCE_LEN];
    rng(&mut nonce);
    let aad = token_aad(&ks.kid, origin);
    let cipher = XChaCha20Poly1305::new_from_slice(&ks.key).ok();
    let ct = cipher.and_then(|c| {
        c.encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .ok()
    });
    pt.zeroize();
    let ct = ct?;
    let mut out = Vec::with_capacity(1 + KID_LEN + NONCE_LEN + ct.len());
    out.push(TOKEN_VERSION);
    out.extend_from_slice(&ks.kid);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Some(out)
}

/// Version, kid, AEAD (with origin AAD) and strict claims decode. No time checks.
fn open_token(
    store: &dyn SecretStore,
    token: &[u8],
    origin: &SessionOrigin,
) -> Option<([u8; 16], TokenClaims)> {
    if token.len() < MIN_TOKEN_LEN || token.len() > MAX_TOKEN_LEN {
        return None;
    }
    if token[0] != TOKEN_VERSION {
        return None;
    }
    let ks = load_session_key(store)?;
    let kid = &token[1..1 + KID_LEN];
    if !bool::from(kid.ct_eq(ks.kid.as_slice())) {
        return None;
    }
    let nonce = &token[1 + KID_LEN..1 + KID_LEN + NONCE_LEN];
    let ct = &token[1 + KID_LEN + NONCE_LEN..];
    let aad = token_aad(kid, origin);
    let cipher = XChaCha20Poly1305::new_from_slice(&ks.key).ok()?;
    let mut pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &aad,
            },
        )
        .ok()?;
    let claims: Result<TokenClaims, _> = ciborium::from_reader(pt.as_slice());
    pt.zeroize();
    let claims = claims.ok()?;
    if claims.root.len() != 32 || claims.vault_id.len() != 16 {
        return None;
    }
    let mut kid_arr = [0u8; 16];
    kid_arr.copy_from_slice(kid);
    Some((kid_arr, claims))
}

/// Validate a token and rebuild the session (no Argon2, no audit push, no
/// store writes). Returns (session, issued_at). Any failure -> None.
pub fn resume_from_token(
    store: &dyn SecretStore,
    token: &[u8],
    now: u64,
    origin: &SessionOrigin,
) -> Option<(VaultSessionV2, u64)> {
    if now == 0 {
        return None;
    }
    let (_, claims) = open_token(store, token, origin)?;
    if now > claims.expires_at || now > claims.issued_at.saturating_add(SESSION_ABSOLUTE_SECS) {
        return None;
    }
    if !matches!(detect_persisted_format(store), Ok(PersistedFormat::V2)) {
        return None;
    }
    let mut root_arr = [0u8; 32];
    root_arr.copy_from_slice(&claims.root);
    let root = RootSecret::from_bytes(root_arr);
    root_arr.zeroize();
    let mut vault_id = [0u8; 16];
    vault_id.copy_from_slice(&claims.vault_id);
    let session = VaultSessionV2::resume_from_root(store, root, vault_id, claims.key_epoch).ok()?;
    Some((session, claims.issued_at))
}

/// Decrypt + decode only (version, kid, AEAD, origin), with no time or
/// envelope checks. Test/diagnostic helper; returns no secret.
pub fn inspect_token(
    store: &dyn SecretStore,
    token: &[u8],
    origin: &SessionOrigin,
) -> Option<TokenInfo> {
    let (kid, claims) = open_token(store, token, origin)?;
    let mut vault_id = [0u8; 16];
    vault_id.copy_from_slice(&claims.vault_id);
    Some(TokenInfo {
        kid,
        vault_id,
        key_epoch: claims.key_epoch,
        issued_at: claims.issued_at,
        expires_at: claims.expires_at,
    })
}

/// Evidence that the caller may replace the current vault without a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OwnerProof {
    Passphrase {
        passphrase: String,
    },
    RecoveryKit {
        #[serde(with = "serde_bytes")]
        kit: Vec<u8>,
        recovery_secret: String,
    },
}

/// IPC envelope (local UI<->delegate only). Field order v, token, req, proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRequest {
    pub v: u32,
    #[serde(default, with = "serde_bytes")]
    pub token: Option<Vec<u8>>,
    pub req: VaultRequest,
    /// Read only for `ImportEncrypted { replace: true }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<OwnerProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResponse {
    pub v: u32,
    #[serde(default, with = "serde_bytes")]
    pub token: Option<Vec<u8>>,
    pub resp: VaultResponse,
}

fn encode_err<T: Serialize>(v: &T) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).map_err(|_| "response encoding failed".to_string())?;
    Ok(out)
}

fn cleanup_v1_session_key(store: &mut dyn SecretStore, session: &Option<ActiveSession>) {
    if store.has(SECRET_SESSION) && !matches!(session, Some(ActiveSession::V1(_))) {
        store.remove(SECRET_SESSION);
    }
}

/// D20 export: only with a session resumed from a token, for a WebApp origin.
/// Every refusal looks the same.
fn handle_export_for_upgrade(
    store: &dyn SecretStore,
    session: &Option<ActiveSession>,
    resumed: bool,
    origin: &SessionOrigin,
) -> VaultResponse {
    let refuse = || VaultResponse::err(ErrorCode::Locked, "vault is locked");
    if !resumed || !matches!(origin, SessionOrigin::WebApp(_)) {
        return refuse();
    }
    let Some(ActiveSession::V2(s)) = session else {
        return refuse();
    };
    match export_upgrade_snapshot(store, s) {
        Ok(snapshot) => VaultResponse::UpgradeSnapshot { snapshot },
        Err(VaultError::Msg(m)) if m == ERR_TOO_LARGE => {
            VaultResponse::err(ErrorCode::InvalidRequest, ERR_TOO_LARGE)
        }
        Err(_) => refuse(),
    }
}

/// D20 import: only for a WebApp origin into a store with no vault at all.
fn handle_import_upgrade_snapshot(
    store: &mut dyn SecretStore,
    origin: &SessionOrigin,
    snapshot: &[u8],
) -> VaultResponse {
    let refuse = || VaultResponse::err(ErrorCode::InvalidRequest, "upgrade import not permitted");
    if !matches!(origin, SessionOrigin::WebApp(_)) {
        return refuse();
    }
    if !matches!(detect_persisted_format(&*store), Ok(PersistedFormat::None)) {
        return refuse();
    }
    match import_upgrade_snapshot(store, snapshot) {
        Ok(()) => VaultResponse::Ok,
        Err(VaultError::Msg(m)) if m.starts_with(ERR_COMMIT_PREFIX) => {
            VaultResponse::err(ErrorCode::Storage, m)
        }
        Err(_) => VaultResponse::err(ErrorCode::InvalidRequest, ERR_INVALID),
    }
}

/// D21 accept: only for a WebApp origin into a store with no vault at all.
/// On success the unlocked session is established (the caller rotates K_s and
/// issues a token).
fn handle_accept_link(
    store: &mut dyn SecretStore,
    session: &mut Option<ActiveSession>,
    origin: &SessionOrigin,
    now: u64,
    code: &str,
    state: &[u8],
    passphrase: &str,
) -> VaultResponse {
    if !matches!(origin, SessionOrigin::WebApp(_)) {
        return VaultResponse::err(ErrorCode::InvalidRequest, crate::link::ERR_LINK_NOT_PERMITTED);
    }
    match crate::link::accept_link(store, code, state, passphrase, now) {
        Ok(acc) => {
            let vault_id = acc.session.doc.meta.vault_id.clone();
            *session = Some(ActiveSession::V2(acc.session));
            VaultResponse::Linked {
                vault_id,
                device_id_hash: acc.device_id_hash.to_vec(),
                ack_state: acc.ack_state,
            }
        }
        Err(resp) => resp,
    }
}

/// Store value: 0x01 || 32-byte contract instance id.
pub const SECRET_WEB_ORIGIN: &[u8] = b"aegis.v2.web_origin";
/// Store value: 0x01 || request_id u32 LE || origin 32 || expires_at u64 LE.
pub const SECRET_TAKEOVER_PENDING: &[u8] = b"aegis.v2.takeover_pending";
pub const TAKEOVER_TTL_SECS: u64 = 5 * 60;
pub const TAKEOVER_ALLOW: &str = "Allow";
pub const TAKEOVER_CANCEL: &str = "Cancel";

const RECORD_VERSION: u8 = 0x01;
const PENDING_LEN: usize = 1 + 4 + 32 + 8;

/// A question for the Freenet shell to put to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakeoverPrompt {
    pub request_id: u32,
    pub message: String,
    /// `[TAKEOVER_ALLOW, TAKEOVER_CANCEL]`
    pub responses: [&'static str; 2],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegateOutput {
    Reply(Vec<u8>),
    Confirm(TakeoverPrompt),
}

fn encode_reply(token: Option<Vec<u8>>, resp: VaultResponse) -> Result<Vec<u8>, String> {
    encode_err(&IpcResponse {
        v: IPC_VERSION,
        token,
        resp,
    })
}

/// A reply without a token.
fn reply(resp: VaultResponse) -> Result<DelegateOutput, String> {
    encode_reply(None, resp).map(DelegateOutput::Reply)
}

/// A malformed envelope counts as an existing vault.
fn vault_exists(store: &dyn SecretStore) -> bool {
    !matches!(detect_persisted_format(store), Ok(PersistedFormat::None))
}

fn origin_record(id: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.push(RECORD_VERSION);
    out.extend_from_slice(id);
    out
}

/// The app id in a well-formed record.
fn record_id(record: &[u8]) -> Option<[u8; 32]> {
    match record.split_first() {
        Some((&RECORD_VERSION, id)) => id.try_into().ok(),
        _ => None,
    }
}

/// True when the vault has a recorded app and it is not `id`.
fn bound_elsewhere(store: &dyn SecretStore, id: &[u8; 32]) -> bool {
    vault_exists(store)
        && store
            .get(SECRET_WEB_ORIGIN)
            .is_some_and(|rec| record_id(&rec) != Some(*id))
}

fn bind_origin(store: &mut dyn SecretStore, id: &[u8; 32]) {
    let record = origin_record(id);
    if store.get(SECRET_WEB_ORIGIN).as_deref() != Some(record.as_slice()) {
        store.set(SECRET_WEB_ORIGIN, &record);
    }
}

fn proof_opens_vault(store: &dyn SecretStore, proof: Option<&OwnerProof>) -> bool {
    match proof {
        Some(OwnerProof::Passphrase { passphrase }) => {
            peek_local_document(store, passphrase).is_ok()
        }
        Some(OwnerProof::RecoveryKit {
            kit,
            recovery_secret,
        }) => verify_recovery_kit(store, kit, recovery_secret).is_ok(),
        None => false,
    }
}

/// Record a pending takeover and build its prompt. Writes nothing on refusal.
fn handle_take_over(
    store: &mut dyn SecretStore,
    passphrase: &str,
    now: u64,
    id: &[u8; 32],
    rng: RngFn<'_>,
) -> Result<DelegateOutput, String> {
    let refuse = |code, message: &str| reply(VaultResponse::err(code, message));
    if now == 0 {
        return refuse(ErrorCode::InvalidRequest, "takeover needs a clock");
    }
    if !vault_exists(store) {
        return refuse(ErrorCode::NotFound, "vault not found");
    }
    let bound = match store.get(SECRET_WEB_ORIGIN) {
        Some(rec) if record_id(&rec) != Some(*id) => record_id(&rec),
        _ => return refuse(ErrorCode::InvalidRequest, "takeover not needed"),
    };
    if peek_local_document(store, passphrase).is_err() {
        return refuse(ErrorCode::AuthFailed, "incorrect passphrase");
    }

    let mut id_bytes = [0u8; 4];
    rng(&mut id_bytes);
    let request_id = u32::from_le_bytes(id_bytes);
    let mut pending = Vec::with_capacity(PENDING_LEN);
    pending.push(RECORD_VERSION);
    pending.extend_from_slice(&id_bytes);
    pending.extend_from_slice(id);
    pending.extend_from_slice(&now.saturating_add(TAKEOVER_TTL_SECS).to_le_bytes());
    store.set(SECRET_TAKEOVER_PENDING, &pending);

    let requesting = bs58::encode(id).into_string();
    let current = bound.map_or_else(|| "unknown".to_string(), |b| bs58::encode(b).into_string());
    Ok(DelegateOutput::Confirm(TakeoverPrompt {
        request_id,
        message: format!(
            "Let another Aegis web app take over your vault?\n\n\
             New app: {requesting}\n\
             Current app: {current}\n\n\
             Allow only if you just asked for this in Aegis."
        ),
        responses: [TAKEOVER_ALLOW, TAKEOVER_CANCEL],
    }))
}

/// The shell's answer to a [`TakeoverPrompt`]. `None` = nothing to send.
pub fn process_user_response(
    store: &mut dyn SecretStore,
    request_id: u32,
    response: &[u8],
    now: u64,
    origin: &SessionOrigin,
    rng: RngFn<'_>,
) -> Option<Vec<u8>> {
    let record = store.get(SECRET_TAKEOVER_PENDING)?;
    let pending = (record.len() == PENDING_LEN && record[0] == RECORD_VERSION).then(|| {
        let mut id = [0u8; 4];
        id.copy_from_slice(&record[1..5]);
        let mut app = [0u8; 32];
        app.copy_from_slice(&record[5..37]);
        let mut expires = [0u8; 8];
        expires.copy_from_slice(&record[37..]);
        (u32::from_le_bytes(id), app, u64::from_le_bytes(expires))
    });
    if let (Some((_, app, _)), SessionOrigin::WebApp(caller)) = (&pending, origin) {
        if caller != app {
            return None;
        }
    }
    // One answer per prompt, whatever it is.
    store.remove(SECRET_TAKEOVER_PENDING);

    let resp = match pending {
        Some((id, app, expires_at))
            if id == request_id
                && now > 0
                && now <= expires_at
                && response == TAKEOVER_ALLOW.as_bytes() =>
        {
            store.set(SECRET_WEB_ORIGIN, &origin_record(&app));
            rotate_session_key(store, rng);
            VaultResponse::Ok
        }
        _ => VaultResponse::err(ErrorCode::InvalidRequest, "takeover not confirmed"),
    };
    encode_reply(None, resp).ok()
}

/// [`process_delegate_message`] for callers that cannot show a prompt.
pub fn process_message(
    store: &mut dyn SecretStore,
    payload: &[u8],
    now: u64,
    origin: &SessionOrigin,
    rng: RngFn<'_>,
) -> Result<Vec<u8>, String> {
    match process_delegate_message(store, payload, now, origin, rng)? {
        DelegateOutput::Reply(bytes) => Ok(bytes),
        DelegateOutput::Confirm(_) => encode_reply(
            None,
            VaultResponse::err(ErrorCode::InvalidRequest, "takeover needs a confirmation prompt"),
        ),
    }
}

/// Entry point used by the delegate. Takes an IpcRequest envelope; a bare
/// VaultRequest is served only for `Status`.
/// Err only when the payload is not decodable CBOR of either shape.
pub fn process_delegate_message(
    store: &mut dyn SecretStore,
    payload: &[u8],
    now: u64,
    origin: &SessionOrigin,
    rng: RngFn<'_>,
) -> Result<DelegateOutput, String> {
    let value: ciborium::Value =
        ciborium::from_reader(payload).map_err(|_| "invalid request encoding".to_string())?;

    let version = match &value {
        ciborium::Value::Map(entries) => entries.iter().find_map(|(k, v)| match k {
            ciborium::Value::Text(t) if t == "v" => Some(v.clone()),
            _ => None,
        }),
        _ => None,
    };
    drop(value);

    let Some(version) = version else {
        // Bare VaultRequest: only Status, and without writing anything.
        let req =
            VaultRequest::from_cbor(payload).map_err(|_| "invalid request encoding".to_string())?;
        let resp = match req {
            VaultRequest::Status => dispatch(store, &mut None, VaultRequest::Status),
            _ => VaultResponse::err(
                ErrorCode::InvalidRequest,
                "this request needs the Aegis session envelope",
            ),
        };
        return resp.to_cbor().map(DelegateOutput::Reply);
    };

    let is_v1 = matches!(&version, ciborium::Value::Integer(i) if i128::from(*i) == IPC_VERSION as i128);
    if !is_v1 {
        return reply(VaultResponse::err(
            ErrorCode::InvalidRequest,
            "unsupported request envelope",
        ));
    }

    let env: IpcRequest =
        ciborium::from_reader(payload).map_err(|_| "invalid request envelope".to_string())?;
    let IpcRequest {
        token, req, proof, ..
    } = env;

    // Request gate. A refusal here makes no store write and carries no token.
    let is_status = matches!(req, VaultRequest::Status);
    let app = match origin {
        SessionOrigin::WebApp(id) if !(is_status && bound_elsewhere(&*store, id)) => *id,
        _ if is_status => return reply(dispatch(store, &mut None, VaultRequest::Status)),
        _ => {
            return reply(VaultResponse::err(
                ErrorCode::InvalidRequest,
                "open Aegis from its Freenet address to use this vault",
            ))
        }
    };
    if let VaultRequest::TakeOverVault { passphrase } = &req {
        return handle_take_over(store, passphrase, now, &app, rng);
    }
    if bound_elsewhere(&*store, &app) {
        return reply(VaultResponse::err(
            ErrorCode::OriginRefused,
            "this vault belongs to a different Aegis web app",
        ));
    }

    let (mut session, mut issued_at) = match token
        .as_deref()
        .and_then(|t| resume_from_token(&*store, t, now, origin))
    {
        Some((s, issued)) => (Some(ActiveSession::V2(s)), issued),
        None => (None, 0),
    };
    let started_some = session.is_some();

    // Replacing a vault needs proof of ownership, checked before the backup is opened.
    if matches!(req, VaultRequest::ImportEncrypted { replace: true, .. })
        && !started_some
        && vault_exists(&*store)
        && !proof_opens_vault(&*store, proof.as_ref())
    {
        return reply(VaultResponse::err(
            ErrorCode::AuthFailed,
            "replacing this vault needs its current passphrase, its Recovery Kit or an unlocked session",
        ));
    }

    let is_lock = matches!(req, VaultRequest::Lock);
    let establishing = matches!(
        req,
        VaultRequest::CreateVault { .. }
            | VaultRequest::Unlock { .. }
            | VaultRequest::UnlockWithRecovery { .. }
            | VaultRequest::ImportEncrypted { .. }
            | VaultRequest::ImportRecoveryKit { .. }
            | VaultRequest::MigrateVault { .. }
            | VaultRequest::MigrateVaultWithRecovery { .. }
            | VaultRequest::AcceptLink { .. }
    );

    let is_accept = matches!(req, VaultRequest::AcceptLink { .. });
    let is_link_auth_op = matches!(
        req,
        VaultRequest::CreateLinkOffer {} | VaultRequest::SignLinkState { .. }
    );

    let resp = match req {
        VaultRequest::CreateLinkOffer {} => crate::link::handle_create_link_offer(
            &*store,
            &session,
            started_some,
            origin,
            now,
            &mut *rng,
        ),
        VaultRequest::SignLinkState { code, seq, kind } => crate::link::handle_sign_link_state(
            &session,
            started_some,
            origin,
            now,
            &code,
            seq,
            &kind,
        ),
        VaultRequest::AcceptLink {
            code,
            state,
            passphrase,
        } => handle_accept_link(store, &mut session, origin, now, &code, &state, &passphrase),
        VaultRequest::ExportForUpgrade {} => {
            handle_export_for_upgrade(&*store, &session, started_some, origin)
        }
        VaultRequest::ImportUpgradeSnapshot { snapshot } => {
            handle_import_upgrade_snapshot(store, origin, &snapshot)
        }
        req => dispatch(store, &mut session, req),
    };
    // A refused AcceptLink makes no writes at all (D21 behaviour 25).
    if !(is_accept && matches!(resp, VaultResponse::Error { .. })) {
        cleanup_v1_session_key(store, &session);
    }

    // The app that opens (or installs) the vault, v1 or v2, is recorded.
    if establishing && !matches!(resp, VaultResponse::Error { .. }) && session.is_some() {
        bind_origin(store, &app);
    }

    let established = establishing
        && !matches!(resp, VaultResponse::Error { .. })
        && matches!(session, Some(ActiveSession::V2(_)));
    let ended = started_some && session.is_none();

    if established || ended || is_lock {
        rotate_session_key(store, &mut *rng);
    }
    if established {
        issued_at = now;
    }

    // An auth refusal of a link op (Locked) never carries a token.
    let link_refused = is_link_auth_op
        && matches!(
            resp,
            VaultResponse::Error {
                code: ErrorCode::Locked,
                ..
            }
        );
    let new_token = match &session {
        Some(ActiveSession::V2(s)) if !link_refused => {
            issue_token(&*store, s, issued_at, now, origin, &mut *rng)
        }
        _ => None,
    };

    encode_reply(new_token, resp).map(DelegateOutput::Reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_envelope_encodings() {
        let req = IpcRequest {
            v: 1,
            token: None,
            req: VaultRequest::Status,
            proof: None,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&req, &mut out).unwrap();
        assert_eq!(
            hex::encode(&out),
            "a361760165746f6b656ef663726571a1626f7066737461747573"
        );
        let back: IpcRequest = ciborium::from_reader(out.as_slice()).unwrap();
        assert_eq!(back, req);

        let resp = IpcResponse {
            v: 1,
            token: None,
            resp: VaultResponse::Locked,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&resp, &mut out).unwrap();
        assert_eq!(
            hex::encode(&out),
            "a361760165746f6b656ef66472657370a16474797065666c6f636b6564"
        );
    }
}
