//! VaultSync contract: stores only encrypted vault revisions.
//!
//! v1: Ed25519 over `EncryptedRevision` (`AEGIS_VAULT_SYNC_V1`).
//! v2: Ed25519 AND ML-DSA-65 over `EncryptedRevisionV2` (`AEGIS_VAULT_SYNC_V2`).
//! Hybrid objects never fall back to the v1 decoder.

#![allow(dead_code)]

use aegis_common::crypto::CryptoError;
use aegis_common::sync::revision_sign_bytes;
use aegis_common::sync_types::{
    decode_cbor, encode_cbor, keep_fitting, EncryptedRevision, VaultSyncParams, VaultSyncState,
    MAX_SYNC_STATE,
};
use aegis_common::sync_v2::{
    keep_within_limit_v2, verify_revision_against_params, verify_transition_v2,
    EncryptedRevisionV2, VaultSyncParamsV2, VaultSyncStateV2, APP_VAULT_SYNC_V2,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use freenet_stdlib::prelude::*;
use serde::{Deserialize, Serialize};

struct Contract;

const APP_V1: &str = "AEGIS_VAULT_SYNC_V1";

/// Largest accepted parameters encoding.
const MAX_PARAMS: usize = 4 * 1024;

#[derive(Deserialize)]
struct AppPeek {
    #[serde(default)]
    app: String,
}

/// Decode `bytes` as exactly one CBOR item of at most `max` bytes.
fn decode_exact<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    max: usize,
) -> Result<T, ContractError> {
    if bytes.len() > max {
        return Err(ContractError::Deser("input above size limit".into()));
    }
    let mut rest = bytes;
    let value = ciborium::from_reader(&mut rest)
        .map_err(|e| ContractError::Deser(e.to_string()))?;
    if !rest.is_empty() {
        return Err(ContractError::Deser("bytes after CBOR item".into()));
    }
    Ok(value)
}

/// Read `app` from the leading item of parameters of at most `MAX_PARAMS` bytes.
fn peek_app(bytes: &[u8]) -> Result<String, ContractError> {
    if bytes.len() > MAX_PARAMS {
        return Err(ContractError::Deser("parameters above size limit".into()));
    }
    if bytes.is_empty() {
        return Ok(String::new());
    }
    Ok(decode_cbor::<AppPeek>(bytes)
        .map(|p| p.app)
        .unwrap_or_default())
}

fn is_v2_app(app: &str) -> bool {
    app == APP_VAULT_SYNC_V2
}

fn load_params_v1(parameters: &Parameters<'_>) -> Result<VaultSyncParams, ContractError> {
    if parameters.as_ref().is_empty() {
        return Ok(VaultSyncParams::default());
    }
    decode_exact(parameters.as_ref(), MAX_PARAMS)
}

fn load_params_v2(parameters: &Parameters<'_>) -> Result<VaultSyncParamsV2, ContractError> {
    if parameters.as_ref().is_empty() {
        return Err(ContractError::InvalidState);
    }
    let params: VaultSyncParamsV2 = decode_exact(parameters.as_ref(), MAX_PARAMS)?;
    params
        .validate()
        .map_err(|_| ContractError::InvalidState)?;
    Ok(params)
}

fn load_state_v1(state: &State<'_>) -> Result<VaultSyncState, ContractError> {
    if state.as_ref().is_empty() {
        return Ok(VaultSyncState::default());
    }
    decode_exact(state.as_ref(), MAX_SYNC_STATE)
}

fn load_state_v2(state: &State<'_>) -> Result<VaultSyncStateV2, ContractError> {
    if state.as_ref().is_empty() {
        return Ok(VaultSyncStateV2::default());
    }
    decode_exact(state.as_ref(), MAX_SYNC_STATE)
}

fn dump_state_v1(state: &VaultSyncState) -> Result<Vec<u8>, ContractError> {
    encode_cbor(state).map_err(ContractError::Deser)
}

fn dump_state_v2(state: &VaultSyncStateV2) -> Result<Vec<u8>, ContractError> {
    aegis_common::sync_v2::encode_cbor(state).map_err(ContractError::Deser)
}

/// Refuse an incoming state whose encoding is above `MAX_SYNC_STATE`.
fn check_state_size<T: Serialize>(state: &T) -> Result<(), ContractError> {
    let len = encode_cbor(state).map_err(ContractError::Deser)?.len();
    if len > MAX_SYNC_STATE {
        return Err(ContractError::InvalidUpdate);
    }
    Ok(())
}

/// Encode the state, keeping the highest-ranked revisions that fit in MAX_SYNC_STATE.
fn dump_within_limit_v1(state: VaultSyncState) -> Result<Vec<u8>, ContractError> {
    let out = dump_state_v1(&state)?;
    if out.len() <= MAX_SYNC_STATE {
        return Ok(out);
    }

    let total = |r: &EncryptedRevision| {
        r.version_vector
            .0
            .values()
            .fold(0u64, |sum, &n| sum.saturating_add(n))
    };
    let mut ranked = state.revisions;
    ranked.sort_by(|a, b| {
        total(b)
            .cmp(&total(a))
            .then_with(|| a.device_id.cmp(&b.device_id))
            .then_with(|| a.content_hash.cmp(&b.content_hash))
    });

    let mut kept = VaultSyncState::default();
    let used = dump_state_v1(&kept)?.len();
    kept.revisions = keep_fitting(ranked, used).map_err(ContractError::Deser)?;
    let out = dump_state_v1(&kept)?;
    if out.len() > MAX_SYNC_STATE {
        return Err(ContractError::InvalidUpdate);
    }
    Ok(out)
}

/// Encode the state, keeping the highest-ranked revisions that fit in MAX_SYNC_STATE.
fn dump_within_limit_v2(state: VaultSyncStateV2) -> Result<Vec<u8>, ContractError> {
    keep_within_limit_v2(state)
        .map(|(_, out)| out)
        .map_err(|e| match e {
            CryptoError::Serde(m) => ContractError::Deser(m),
            _ => ContractError::InvalidUpdate,
        })
}

fn verify_revision_v1(
    params: &VaultSyncParams,
    rev: &EncryptedRevision,
) -> Result<(), ContractError> {
    if params.owner_verifying_key.len() != 32 {
        return Err(ContractError::InvalidState);
    }
    if rev.ciphertext.len() > VaultSyncState::MAX_CIPHERTEXT {
        return Err(ContractError::InvalidUpdate);
    }
    if rev.signature.len() != 64 {
        return Err(ContractError::InvalidUpdate);
    }

    let mut vk_bytes = [0u8; 32];
    vk_bytes.copy_from_slice(&params.owner_verifying_key);
    let vk = VerifyingKey::from_bytes(&vk_bytes).map_err(|_| ContractError::InvalidState)?;

    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&rev.signature);
    let sig = Signature::from_bytes(&sig_bytes);

    let msg = revision_sign_bytes(rev);
    vk.verify(&msg, &sig)
        .map_err(|_| ContractError::InvalidUpdate)?;
    Ok(())
}

fn validate_state_v1(
    params: &VaultSyncParams,
    state: &VaultSyncState,
) -> Result<(), ContractError> {
    if is_v2_app(&params.app) {
        return Err(ContractError::InvalidState);
    }
    if params.app != APP_V1 && !params.app.is_empty() {
        if !params.owner_verifying_key.is_empty() && params.app != APP_V1 {
            return Err(ContractError::InvalidState);
        }
    }
    if state.revisions.len() > VaultSyncState::MAX_REVISIONS {
        return Err(ContractError::InvalidState);
    }
    for rev in &state.revisions {
        if !params.owner_verifying_key.is_empty() {
            verify_revision_v1(params, rev)?;
        }
    }
    Ok(())
}

fn validate_state_v2(
    params: &VaultSyncParamsV2,
    state: &VaultSyncStateV2,
) -> Result<(), ContractError> {
    params
        .validate()
        .map_err(|_| ContractError::InvalidState)?;
    if state.revisions.len() > VaultSyncStateV2::MAX_REVISIONS {
        return Err(ContractError::InvalidState);
    }
    if state.transitions.len() > VaultSyncStateV2::MAX_TRANSITIONS {
        return Err(ContractError::InvalidState);
    }
    for t in &state.transitions {
        verify_transition_v2(t).map_err(|_| ContractError::InvalidUpdate)?;
        if t.new_identity.ed25519_vk != params.ed25519_verifying_key
            || t.new_identity.ml_dsa_vk != params.ml_dsa_verifying_key
        {
            // Transition must land on the params identity (current epoch).
            if t.old_identity.ed25519_vk != params.ed25519_verifying_key
                || t.old_identity.ml_dsa_vk != params.ml_dsa_verifying_key
            {
                return Err(ContractError::InvalidUpdate);
            }
        }
    }
    for rev in &state.revisions {
        verify_revision_against_params(params, rev).map_err(|_| ContractError::InvalidUpdate)?;
    }
    Ok(())
}

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let app = peek_app(parameters.as_ref())?;
        if is_v2_app(&app) {
            let params = load_params_v2(&parameters)?;
            let st = load_state_v2(&state)?;
            validate_state_v2(&params, &st)?;
            return Ok(ValidateResult::Valid);
        }
        let params = load_params_v1(&parameters)?;
        let st = load_state_v1(&state)?;
        validate_state_v1(&params, &st)?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let app = peek_app(parameters.as_ref())?;
        if is_v2_app(&app) {
            return update_state_v2(parameters, state, data);
        }
        update_state_v1(parameters, state, data)
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let app = peek_app(parameters.as_ref())?;
        if is_v2_app(&app) {
            let st = load_state_v2(&state)?;
            let summary: Vec<(String, u32, u64, [u8; 32])> = st
                .revisions
                .iter()
                .map(|r| (r.device_id.clone(), r.key_epoch, r.counter, r.ciphertext_hash))
                .collect();
            let bytes = encode_cbor(&summary).map_err(ContractError::Deser)?;
            return Ok(StateSummary::from(bytes));
        }
        let st = load_state_v1(&state)?;
        let summary: Vec<(String, Vec<(String, u64)>, [u8; 32])> = st
            .revisions
            .iter()
            .map(|r| {
                (
                    r.device_id.clone(),
                    r.version_vector.0.iter().map(|(k, v)| (k.clone(), *v)).collect(),
                    r.content_hash,
                )
            })
            .collect();
        let bytes = encode_cbor(&summary).map_err(ContractError::Deser)?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let app = peek_app(parameters.as_ref())?;
        if is_v2_app(&app) {
            let st = load_state_v2(&state)?;
            if summary.as_ref().is_empty() {
                let bytes = dump_state_v2(&st)?;
                return Ok(StateDelta::from(bytes));
            }
            let known: Vec<(String, u32, u64, [u8; 32])> =
                decode_cbor(summary.as_ref()).map_err(ContractError::Deser)?;
            let known_hashes: std::collections::BTreeSet<[u8; 32]> =
                known.into_iter().map(|(_, _, _, h)| h).collect();
            let mut delta = VaultSyncStateV2::default();
            for rev in st.revisions {
                if !known_hashes.contains(&rev.ciphertext_hash) {
                    delta.revisions.push(rev);
                }
            }
            let bytes = dump_state_v2(&delta)?;
            return Ok(StateDelta::from(bytes));
        }
        let st = load_state_v1(&state)?;
        if summary.as_ref().is_empty() {
            let bytes = dump_state_v1(&st)?;
            return Ok(StateDelta::from(bytes));
        }
        let known: Vec<(String, Vec<(String, u64)>, [u8; 32])> =
            decode_cbor(summary.as_ref()).map_err(ContractError::Deser)?;
        let known_hashes: std::collections::BTreeSet<[u8; 32]> =
            known.into_iter().map(|(_, _, h)| h).collect();

        let mut delta = VaultSyncState::default();
        for rev in st.revisions {
            if !known_hashes.contains(&rev.content_hash) {
                delta.revisions.push(rev);
            }
        }
        let bytes = dump_state_v1(&delta)?;
        Ok(StateDelta::from(bytes))
    }
}

fn update_state_v1(
    parameters: Parameters<'static>,
    state: State<'static>,
    data: Vec<UpdateData<'static>>,
) -> Result<UpdateModification<'static>, ContractError> {
    let params = load_params_v1(&parameters)?;
    let mut st = load_state_v1(&state)?;

    for update in data {
        match update {
            UpdateData::State(new_state) => {
                let incoming = load_state_v1(&new_state)?;
                validate_state_v1(&params, &incoming)?;
                check_state_size(&incoming)?;
                st.merge(&incoming);
            }
            UpdateData::Delta(delta) => {
                if let Ok(rev) =
                    decode_exact::<EncryptedRevision>(delta.as_ref(), MAX_SYNC_STATE)
                {
                    if !params.owner_verifying_key.is_empty() {
                        verify_revision_v1(&params, &rev)?;
                    }
                    let incoming = VaultSyncState {
                        revisions: vec![rev],
                    };
                    check_state_size(&incoming)?;
                    for rev in incoming.revisions {
                        st.upsert(rev);
                    }
                } else if let Ok(incoming) =
                    decode_exact::<VaultSyncState>(delta.as_ref(), MAX_SYNC_STATE)
                {
                    validate_state_v1(&params, &incoming)?;
                    check_state_size(&incoming)?;
                    st.merge(&incoming);
                } else {
                    return Err(ContractError::Deser("invalid delta".into()));
                }
            }
            _ => {}
        }
    }

    validate_state_v1(&params, &st)?;
    let out = dump_within_limit_v1(st)?;
    Ok(UpdateModification::valid(out.into()))
}

fn update_state_v2(
    parameters: Parameters<'static>,
    state: State<'static>,
    data: Vec<UpdateData<'static>>,
) -> Result<UpdateModification<'static>, ContractError> {
    let params = load_params_v2(&parameters)?;
    let mut st = load_state_v2(&state)?;

    for update in data {
        match update {
            UpdateData::State(new_state) => {
                let incoming = load_state_v2(&new_state)?;
                validate_state_v2(&params, &incoming)?;
                check_state_size(&incoming)?;
                st.merge(&incoming);
            }
            UpdateData::Delta(delta) => {
                if decode_exact::<EncryptedRevision>(delta.as_ref(), MAX_SYNC_STATE).is_ok() {
                    // v1 revision must never enter a v2 instance.
                    return Err(ContractError::InvalidUpdate);
                }
                if let Ok(rev) =
                    decode_exact::<EncryptedRevisionV2>(delta.as_ref(), MAX_SYNC_STATE)
                {
                    verify_revision_against_params(&params, &rev)
                        .map_err(|_| ContractError::InvalidUpdate)?;
                    let incoming = VaultSyncStateV2 {
                        revisions: vec![rev],
                        transitions: Vec::new(),
                    };
                    check_state_size(&incoming)?;
                    for rev in incoming.revisions {
                        st.upsert(rev);
                    }
                } else if let Ok(incoming) =
                    decode_exact::<VaultSyncStateV2>(delta.as_ref(), MAX_SYNC_STATE)
                {
                    validate_state_v2(&params, &incoming)?;
                    check_state_size(&incoming)?;
                    st.merge(&incoming);
                } else {
                    return Err(ContractError::Deser("invalid delta".into()));
                }
            }
            _ => {}
        }
    }

    validate_state_v2(&params, &st)?;
    let out = dump_within_limit_v2(st)?;
    Ok(UpdateModification::valid(out.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::crdt::VersionVector;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed_rev(sk: &SigningKey, device: &str, n: u64, ct: &[u8]) -> EncryptedRevision {
        let mut vv = VersionVector::new();
        for _ in 0..n {
            vv.increment(device);
        }
        let content_hash = {
            let mut h = [0u8; 32];
            h.copy_from_slice(blake3::hash(ct).as_bytes());
            h
        };
        let mut rev = EncryptedRevision {
            version_vector: vv,
            device_id: device.into(),
            signature: vec![],
            ciphertext: ct.to_vec(),
            content_hash,
        };
        let msg = revision_sign_bytes(&rev);
        let sig = sk.sign(&msg);
        rev.signature = sig.to_bytes().to_vec();
        rev
    }

    #[test]
    fn merge_concurrent_revisions() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let params = VaultSyncParams {
            owner_verifying_key: vk.as_bytes().to_vec(),
            app: APP_V1.into(),
        };

        let r1 = signed_rev(&sk, "d1", 1, b"cipher-a");
        let r2 = signed_rev(&sk, "d2", 1, b"cipher-b");

        let mut a = VaultSyncState {
            revisions: vec![r1.clone()],
        };
        let b = VaultSyncState {
            revisions: vec![r2.clone()],
        };
        a.merge(&b);
        assert_eq!(a.revisions.len(), 2);

        let params_bytes = encode_cbor(&params).unwrap();
        let state_bytes = encode_cbor(&a).unwrap();
        let result = <Contract as ContractInterface>::validate_state(
            Parameters::from(params_bytes),
            State::from(state_bytes),
            RelatedContracts::default(),
        )
        .unwrap();
        assert!(matches!(result, ValidateResult::Valid));
    }

    #[test]
    fn v2_params_do_not_validate_v1_state() {
        let params = VaultSyncParamsV2 {
            ed25519_verifying_key: vec![1u8; 32],
            ml_dsa_verifying_key: vec![2u8; 1952],
            app: APP_VAULT_SYNC_V2.into(),
        };
        // A non-empty v1 revision must fail closed on a v2 instance.
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut filled = VaultSyncState::default();
        filled.revisions.push(signed_rev(&sk, "d1", 1, b"ct"));
        let result = <Contract as ContractInterface>::validate_state(
            Parameters::from(encode_cbor(&params).unwrap()),
            State::from(encode_cbor(&filled).unwrap()),
            RelatedContracts::default(),
        );
        assert!(result.is_err(), "{result:?}");
        let _ = result;
    }

    // Exact, size-limited CBOR input and a size-limited merged state.

    use aegis_common::crypto::hkdf_v2::derive_operational_keys;
    use aegis_common::crypto::hybrid_sign::HybridSyncSigner;
    use aegis_common::crypto::secret::RootSecret;
    use aegis_common::sync_v2::{sign_revision_v2, sign_transition_v2, SyncIdentityTransitionV2};
    use serde::de::DeserializeOwned;

    const MIB: usize = 1024 * 1024;
    const VAULT_ID: [u8; 16] = [9; 16];

    fn validate(p: &[u8], s: &[u8]) -> Result<ValidateResult, ContractError> {
        <Contract as ContractInterface>::validate_state(
            Parameters::from(p.to_vec()),
            State::from(s.to_vec()),
            RelatedContracts::default(),
        )
    }

    fn update(
        p: &[u8],
        s: &[u8],
        data: Vec<UpdateData<'static>>,
    ) -> Result<Vec<u8>, ContractError> {
        let m = <Contract as ContractInterface>::update_state(
            Parameters::from(p.to_vec()),
            State::from(s.to_vec()),
            data,
        )?;
        Ok(m.new_state.expect("new state").as_ref().to_vec())
    }

    fn summarize(p: &[u8], s: &[u8]) -> Result<Vec<u8>, ContractError> {
        let out = <Contract as ContractInterface>::summarize_state(
            Parameters::from(p.to_vec()),
            State::from(s.to_vec()),
        )?;
        Ok(out.as_ref().to_vec())
    }

    fn get_delta(p: &[u8], s: &[u8], summary: &[u8]) -> Result<Vec<u8>, ContractError> {
        let out = <Contract as ContractInterface>::get_state_delta(
            Parameters::from(p.to_vec()),
            State::from(s.to_vec()),
            StateSummary::from(summary.to_vec()),
        )?;
        Ok(out.as_ref().to_vec())
    }

    fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
        encode_cbor(v).unwrap()
    }

    fn with_tail(bytes: &[u8], tail: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out.extend_from_slice(tail);
        out
    }

    fn state_data(b: &[u8]) -> UpdateData<'static> {
        UpdateData::State(State::from(b.to_vec()))
    }

    fn delta_data(b: &[u8]) -> UpdateData<'static> {
        UpdateData::Delta(StateDelta::from(b.to_vec()))
    }

    fn assert_valid(p: &[u8], s: &[u8]) {
        let r = validate(p, s);
        assert!(matches!(r, Ok(ValidateResult::Valid)), "{r:?}");
    }

    /// Refusal without printing the (possibly huge) accepted value.
    fn assert_err<T>(r: Result<T, ContractError>, what: &str) {
        assert!(r.is_err(), "accepted: {what}");
    }

    /// What the tests need from either contract version.
    trait Version {
        type Rev: Clone + Serialize + DeserializeOwned;

        fn params(&self) -> Vec<u8>;
        /// `rank` is the counter; `len` the ciphertext length.
        fn rev(&self, device: &str, rank: u64, len: usize, fill: u8) -> Self::Rev;
        fn state(&self, revs: Vec<Self::Rev>) -> Vec<u8>;
        fn revs(&self, state: &[u8]) -> Vec<Self::Rev>;
        fn id(rev: &Self::Rev) -> (String, u64, usize, u8);

        fn sized(&self, device: &str, rank: u64, len: usize) -> Self::Rev {
            self.rev(device, rank, len, 1)
        }

        /// Sorted identities of the revisions in `state`.
        fn set(&self, state: &[u8]) -> Vec<(String, u64, usize, u8)> {
            let mut v: Vec<_> = self.revs(state).iter().map(Self::id).collect();
            v.sort();
            v
        }

        fn devices(&self, state: &[u8]) -> Vec<String> {
            self.set(state).into_iter().map(|x| x.0).collect()
        }

        /// Three signed revisions whose state encodes to exactly `len` bytes.
        fn state_of_len(&self, len: usize) -> Vec<u8> {
            let a = self.sized("d1", 1, 5 * MIB);
            let b = self.sized("d2", 1, 5 * MIB);
            // The hash fields encode with a length that depends on their
            // bytes, so vary the fill byte until the length comes out.
            for fill in 0..=40u8 {
                let mut n = 5 * MIB;
                for _ in 0..3 {
                    let out = self.state(vec![a.clone(), b.clone(), self.rev("d3", 1, n, fill)]);
                    if out.len() == len {
                        return out;
                    }
                    n = n + len - out.len();
                }
            }
            panic!("no state of length {len}");
        }

        /// `update_state` of `current` with another state.
        fn join(&self, current: &[u8], other: &[u8]) -> Vec<u8> {
            update(&self.params(), current, vec![state_data(other)]).expect("merge")
        }
    }

    struct V1 {
        sk: SigningKey,
    }

    impl V1 {
        fn new() -> Self {
            Self {
                sk: SigningKey::from_bytes(&[7; 32]),
            }
        }
    }

    fn unsigned_v1(device: &str, n: u64, ct: Vec<u8>) -> EncryptedRevision {
        let mut vv = VersionVector::new();
        vv.0.insert(device.into(), n);
        EncryptedRevision {
            version_vector: vv,
            device_id: device.into(),
            signature: vec![],
            content_hash: *blake3::hash(&ct).as_bytes(),
            ciphertext: ct,
        }
    }

    impl Version for V1 {
        type Rev = EncryptedRevision;

        fn params(&self) -> Vec<u8> {
            cbor(&VaultSyncParams {
                owner_verifying_key: self.sk.verifying_key().as_bytes().to_vec(),
                app: APP_V1.into(),
            })
        }
        fn rev(&self, device: &str, rank: u64, len: usize, fill: u8) -> EncryptedRevision {
            signed_rev(&self.sk, device, rank, &vec![fill; len])
        }
        fn state(&self, revisions: Vec<EncryptedRevision>) -> Vec<u8> {
            cbor(&VaultSyncState { revisions })
        }
        fn revs(&self, state: &[u8]) -> Vec<EncryptedRevision> {
            decode_cbor::<VaultSyncState>(state).unwrap().revisions
        }
        fn id(r: &EncryptedRevision) -> (String, u64, usize, u8) {
            (
                r.device_id.clone(),
                r.version_vector.0.values().sum(),
                r.ciphertext.len(),
                r.ciphertext.first().copied().unwrap_or(0),
            )
        }
    }

    struct V2 {
        signer: HybridSyncSigner,
    }

    fn signer(seed: u8) -> HybridSyncSigner {
        let keys = derive_operational_keys(&RootSecret::from_bytes([seed; 32]), &VAULT_ID).unwrap();
        HybridSyncSigner::from_operational_keys(&keys)
    }

    impl V2 {
        fn new() -> Self {
            Self { signer: signer(3) }
        }
        fn rev_at(&self, device: &str, epoch: u32, counter: u64, len: usize) -> EncryptedRevisionV2 {
            sign_revision_v2(
                &self.signer,
                VAULT_ID,
                epoch,
                device,
                counter,
                [0; 32],
                vec![1; len],
            )
            .unwrap()
        }
    }

    impl Version for V2 {
        type Rev = EncryptedRevisionV2;

        fn params(&self) -> Vec<u8> {
            cbor(&VaultSyncParamsV2::from_identity(&self.signer.identity()))
        }
        fn rev(&self, device: &str, rank: u64, len: usize, fill: u8) -> EncryptedRevisionV2 {
            sign_revision_v2(
                &self.signer,
                VAULT_ID,
                1,
                device,
                rank,
                [0; 32],
                vec![fill; len],
            )
            .unwrap()
        }
        fn state(&self, revisions: Vec<EncryptedRevisionV2>) -> Vec<u8> {
            cbor(&VaultSyncStateV2 {
                revisions,
                transitions: vec![],
            })
        }
        fn revs(&self, state: &[u8]) -> Vec<EncryptedRevisionV2> {
            decode_cbor::<VaultSyncStateV2>(state).unwrap().revisions
        }
        fn id(r: &EncryptedRevisionV2) -> (String, u64, usize, u8) {
            (
                r.device_id.clone(),
                r.counter,
                r.ciphertext.len(),
                r.ciphertext.first().copied().unwrap_or(0),
            )
        }
    }

    // Criteria 1, 2, 3 and behaviour 11.
    fn check_trailing_bytes<V: Version>(v: V) {
        let p = v.params();
        let rev = v.sized("d1", 1, 32);
        let honest = v.state(vec![rev.clone()]);
        let single = cbor(&rev);
        assert_valid(&p, &honest);

        for (name, tail) in [
            ("zero byte", vec![0u8]),
            ("break byte", vec![0xff]),
            ("second item", honest.clone()),
        ] {
            let bad = with_tail(&honest, &tail);
            assert_err(validate(&p, &bad), name);
            assert_err(update(&p, &[], vec![state_data(&bad)]), name);
            assert_err(update(&p, &[], vec![delta_data(&bad)]), name);
            assert_err(
                update(&p, &[], vec![delta_data(&with_tail(&single, &tail))]),
                name,
            );
            // The stored state is read the same way.
            assert_err(update(&p, &bad, vec![]), name);
            assert_err(summarize(&p, &bad), name);
            assert_err(get_delta(&p, &bad, &[]), name);
        }

        for data in [state_data(&honest), delta_data(&honest), delta_data(&single)] {
            let out = update(&p, &[], vec![data]).unwrap();
            assert_eq!(v.set(&out), v.set(&honest));
        }
        summarize(&p, &honest).unwrap();
        assert_eq!(get_delta(&p, &honest, &[]).unwrap(), honest);
    }

    #[test]
    fn v1_trailing_bytes_are_refused() {
        check_trailing_bytes(V1::new());
    }
    #[test]
    fn v2_trailing_bytes_are_refused() {
        check_trailing_bytes(V2::new());
    }

    // Criterion 4.
    fn check_over_limit<V: Version>(v: V) {
        let p = v.params();
        let revs: Vec<_> = ["d1", "d2", "d3"]
            .iter()
            .map(|d| v.sized(d, 1, 11 * MIB / 2))
            .collect();
        let big = v.state(revs);
        assert!(big.len() > MAX_SYNC_STATE);
        assert_err(validate(&p, &big), "validate");
        assert_err(update(&p, &[], vec![state_data(&big)]), "state");
        assert_err(update(&p, &[], vec![delta_data(&big)]), "delta");
        assert_err(update(&p, &big, vec![]), "stored");
        assert_err(summarize(&p, &big), "summarize");
        assert_err(get_delta(&p, &big, &[]), "get_state_delta");
    }

    #[test]
    fn v1_state_above_limit_is_refused() {
        check_over_limit(V1::new());
    }
    #[test]
    fn v2_state_above_limit_is_refused() {
        check_over_limit(V2::new());
    }

    // Criteria 5 and 11 (self-merge at the limit).
    fn check_exact_limit<V: Version>(v: V) {
        let p = v.params();
        let fits = v.state_of_len(MAX_SYNC_STATE);
        assert_valid(&p, &fits);
        for data in [state_data(&fits), delta_data(&fits)] {
            let out = update(&p, &[], vec![data]).unwrap();
            assert!(out == fits, "a state at the limit is stored as is");
        }
        let again = v.join(&fits, &fits);
        assert!(again == fits, "self-merge at the limit");

        let over = v.state_of_len(MAX_SYNC_STATE + 1);
        assert_err(validate(&p, &over), "validate");
        assert_err(update(&p, &[], vec![state_data(&over)]), "state");
        assert_err(update(&p, &[], vec![delta_data(&over)]), "delta");
    }

    #[test]
    fn v1_state_limit_is_exact() {
        check_exact_limit(V1::new());
    }
    #[test]
    fn v2_state_limit_is_exact() {
        check_exact_limit(V2::new());
    }

    // Criteria 6 and 7 (v2 parameters above the limit).
    fn check_params<V: Version>(v: V) {
        let p = v.params();
        assert!(p.len() <= MAX_PARAMS, "{}", p.len());
        let state = v.state(vec![v.sized("d1", 1, 32)]);
        assert_valid(&p, &state);
        update(&p, &[], vec![state_data(&state)]).unwrap();

        let mut long = p.clone();
        long.resize(MAX_PARAMS + 1, 0);
        for (name, bad) in [
            ("zero byte", with_tail(&p, &[0])),
            ("second item", with_tail(&p, &p)),
            ("above limit", long.clone()),
        ] {
            assert_err(validate(&bad, &state), name);
            assert_err(update(&bad, &[], vec![state_data(&state)]), name);
        }
        assert_err(summarize(&long, &state), "summarize");
        assert_err(get_delta(&long, &state, &[]), "get_state_delta");
    }

    #[test]
    fn v1_parameters_are_exact_and_limited() {
        check_params(V1::new());
    }
    #[test]
    fn v2_parameters_are_exact_and_limited() {
        check_params(V2::new());
    }

    // Criterion 7: an otherwise valid v1 parameter set around the limit.
    #[test]
    fn v1_parameter_limit_is_exact() {
        let make = |n: usize| {
            cbor(&VaultSyncParams {
                owner_verifying_key: vec![],
                app: "x".repeat(n),
            })
        };
        let n = 1000 + MAX_PARAMS - make(1000).len();
        let fits = make(n);
        let over = make(n + 1);
        assert_eq!(fits.len(), MAX_PARAMS);
        assert_eq!(over.len(), MAX_PARAMS + 1);
        let v = V1::new();
        let state = v.state(vec![v.sized("d1", 1, 8)]);
        assert_valid(&fits, &state);
        update(&fits, &[], vec![state_data(&state)]).unwrap();
        assert_err(validate(&over, &state), "validate");
        assert_err(update(&over, &[], vec![state_data(&state)]), "update");
        assert_err(summarize(&over, &state), "summarize");
        assert_err(get_delta(&over, &state, &[]), "get_state_delta");
    }

    // Criterion 8.
    #[test]
    fn empty_state_and_empty_v1_parameters() {
        let v1 = V1::new();
        let v2 = V2::new();
        assert_valid(&v1.params(), &[]);
        assert_valid(&v2.params(), &[]);
        assert_valid(&[], &[]);
        let state = v1.state(vec![v1.sized("d1", 1, 8)]);
        assert_valid(&[], &state);
        let out = update(&[], &[], vec![state_data(&state)]).unwrap();
        assert_eq!(v1.set(&out), v1.set(&state));
        assert_err(validate(&[], &with_tail(&state, &[0])), "tail");
    }

    // Criterion 9.
    fn check_good_then_refused<V: Version>(v: V) {
        let p = v.params();
        let good = v.sized("d1", 1, 32);
        let good_state = v.state(vec![good.clone()]);
        let next = v.state(vec![v.sized("d2", 1, 32)]);
        for bad in [
            state_data(&with_tail(&next, &[0])),
            delta_data(&with_tail(&next, &[0])),
            delta_data(&with_tail(&cbor(&v.sized("d2", 1, 32)), &[0])),
        ] {
            let data = vec![delta_data(&cbor(&good)), bad];
            assert_err(update(&p, &[], data), "delta then bad");
        }
        let data = vec![
            state_data(&good_state),
            state_data(&with_tail(&next, &[0])),
        ];
        assert_err(update(&p, &[], data), "state then bad");
    }

    #[test]
    fn v1_refused_item_refuses_the_call() {
        check_good_then_refused(V1::new());
    }
    #[test]
    fn v2_refused_item_refuses_the_call() {
        check_good_then_refused(V2::new());
    }

    // Criteria 10 and 11.
    fn check_over_limit_merge<V: Version>(v: V) {
        let p = v.params();
        // Highest fits, middle does not fit beside it, lowest does.
        let high = v.sized("d3", 30, 8 * MIB);
        let mid = v.sized("d2", 20, 8 * MIB);
        let low = v.sized("d1", 10, MIB);
        let a = v.state(vec![low.clone(), high.clone()]);
        let b = v.state(vec![mid.clone()]);
        assert_valid(&p, &a);
        assert_valid(&p, &b);

        let ab = v.join(&a, &b);
        let ba = v.join(&b, &a);
        assert!(ab.len() <= MAX_SYNC_STATE);
        assert_valid(&p, &ab);
        assert_eq!(v.devices(&ab), ["d1", "d3"]);
        assert_eq!(v.set(&ab), v.set(&ba));
        assert!(ab == v.state(vec![high.clone(), low.clone()]), "rank order");
        assert!(v.join(&ab, &ab) == ab, "idempotent");

        // The limit is applied once per call, whatever the item order.
        for data in [
            vec![
                delta_data(&cbor(&low)),
                delta_data(&cbor(&mid)),
                delta_data(&cbor(&high)),
            ],
            vec![
                delta_data(&cbor(&high)),
                delta_data(&cbor(&low)),
                delta_data(&cbor(&mid)),
            ],
            vec![state_data(&b), delta_data(&a)],
        ] {
            let out = update(&p, &[], data).unwrap();
            assert_eq!(v.set(&out), v.set(&ab));
        }

        // Equal ranks: the lower device id is kept.
        let x = v.state(vec![v.sized("aa", 5, 8 * MIB)]);
        let y = v.state(vec![v.sized("bb", 5, 8 * MIB)]);
        let xy = v.join(&x, &y);
        let yx = v.join(&y, &x);
        assert_eq!(v.devices(&xy), ["aa"]);
        assert_eq!(v.set(&xy), v.set(&yx));
    }

    #[test]
    fn v1_merge_above_limit_keeps_highest_that_fit() {
        check_over_limit_merge(V1::new());
    }
    #[test]
    fn v2_merge_above_limit_keeps_highest_that_fit() {
        check_over_limit_merge(V2::new());
    }

    // Behaviour 9: v2 rank is (key_epoch, counter).
    #[test]
    fn v2_key_epoch_outranks_counter() {
        let v = V2::new();
        let a = v.state(vec![v.rev_at("d1", 1, 100, 8 * MIB)]);
        let b = v.state(vec![v.rev_at("d2", 2, 1, 8 * MIB)]);
        assert_eq!(v.devices(&v.join(&a, &b)), ["d2"]);
        assert_eq!(v.devices(&v.join(&b, &a)), ["d2"]);
    }

    // Behaviour 9: transitions stay, revisions share what remains.
    #[test]
    fn v2_transitions_are_kept_above_limit() {
        let v = V2::new();
        let t: SyncIdentityTransitionV2 =
            sign_transition_v2(&signer(4), &v.signer, VAULT_ID, 0, 1).unwrap();
        let a = cbor(&VaultSyncStateV2 {
            revisions: vec![v.sized("d1", 1, 8 * MIB)],
            transitions: vec![t.clone()],
        });
        let b = v.state(vec![v.sized("d2", 2, 8 * MIB)]);
        for (cur, other) in [(&a, &b), (&b, &a)] {
            let out = v.join(cur, other);
            assert!(out.len() <= MAX_SYNC_STATE);
            let st: VaultSyncStateV2 = decode_cbor(&out).unwrap();
            assert_eq!(st.transitions, vec![t.clone()]);
            assert_eq!(v.devices(&out), ["d2"]);
            assert_valid(&v.params(), &out);
        }
    }

    // Criterion 12.
    fn check_below_limit<V: Version>(v: V) {
        let states = [
            v.state(vec![v.sized("d1", 1, 16), v.sized("d2", 2, 16)]),
            v.state(vec![v.sized("d3", 3, 16), v.sized("d4", 1, 16)]),
            v.state(vec![v.sized("d5", 2, 16)]),
        ];
        let mut expected: Vec<_> = states.iter().flat_map(|s| v.set(s)).collect();
        expected.sort();
        for [i, j, k] in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let (a, b, c) = (&states[i], &states[j], &states[k]);
            let left = v.join(&v.join(a, b), c);
            let right = v.join(a, &v.join(b, c));
            assert_eq!(v.set(&left), expected);
            assert_eq!(v.set(&right), expected);
            assert!(v.join(&left, c) == left, "repeat");
            assert!(v.join(&left, &left) == left, "idempotent");
        }
    }

    #[test]
    fn v1_merge_below_limit_is_order_independent() {
        check_below_limit(V1::new());
    }
    #[test]
    fn v2_merge_below_limit_is_order_independent() {
        check_below_limit(V2::new());
    }

    // Behaviour 9: below the limit the bytes are those of the shared merge.
    #[test]
    fn output_below_limit_matches_shared_merge() {
        let v1 = V1::new();
        let mut m1 = VaultSyncState {
            revisions: vec![v1.sized("d2", 1, 8)],
        };
        let n1 = VaultSyncState {
            revisions: vec![v1.sized("d1", 5, 8)],
        };
        let out = v1.join(&cbor(&m1), &cbor(&n1));
        m1.merge(&n1);
        assert_eq!(out, cbor(&m1));

        let v2 = V2::new();
        let mut m2 = VaultSyncStateV2 {
            revisions: vec![v2.sized("d2", 1, 8)],
            transitions: vec![],
        };
        let n2 = VaultSyncStateV2 {
            revisions: vec![v2.sized("d1", 5, 8)],
            transitions: vec![],
        };
        let out = v2.join(&cbor(&m2), &cbor(&n2));
        m2.merge(&n2);
        assert_eq!(out, cbor(&m2));
    }

    // Criterion 13.
    #[test]
    fn v1_revision_too_large_to_store_alone_is_refused() {
        // Bytes a one-revision state adds around its revision.
        let wrap = {
            let r = unsigned_v1("d1", 1, vec![1; MIB]);
            let one = cbor(&VaultSyncState {
                revisions: vec![r.clone()],
            });
            one.len() - cbor(&r).len()
        };
        let sized = |target: usize| {
            let probe = MIB;
            let base = cbor(&unsigned_v1("d1", 2, vec![0; probe])).len();
            // Zero fill, so the hash is fixed per length; adjust until exact.
            let mut n = probe + target - base;
            for _ in 0..8 {
                let r = unsigned_v1("d1", 2, vec![0; n]);
                let len = cbor(&r).len();
                if len == target {
                    return r;
                }
                n = n + target - len;
            }
            // The integer-array hash can miss by a byte; any nearby length
            // on the right side of the limit serves.
            unsigned_v1("d1", 2, vec![0; n])
        };
        let params = cbor(&VaultSyncParams {
            owner_verifying_key: vec![],
            app: APP_V1.into(),
        });
        let current = cbor(&VaultSyncState {
            revisions: vec![unsigned_v1("d1", 1, vec![1; 8])],
        });

        let big = sized(MAX_SYNC_STATE - 4);
        let bytes = cbor(&big);
        assert!(bytes.len() <= MAX_SYNC_STATE);
        assert!(bytes.len() + wrap > MAX_SYNC_STATE);
        let r = update(&params, &current, vec![delta_data(&bytes)]);
        assert!(
            matches!(r, Err(ContractError::InvalidUpdate)),
            "got ok={}",
            r.is_ok()
        );

        // Just inside the limit as a state, it replaces the stored one.
        let ok = sized(MAX_SYNC_STATE - wrap - 40);
        let out = update(&params, &current, vec![delta_data(&cbor(&ok))]).unwrap();
        assert!(out.len() <= MAX_SYNC_STATE);
        let st: VaultSyncState = decode_cbor(&out).unwrap();
        assert_eq!(st.revisions.len(), 1);
        assert_eq!(st.revisions[0].ciphertext.len(), ok.ciphertext.len());
    }

    // What the client publishes, for revisions that together exceed the limit.
    #[test]
    fn v2_client_sync_above_limit_is_accepted() {
        use aegis_common::sync_v2::{seal_doc_for_sync_v2, sync_vault_v2, StoreSyncBufferV2};
        use aegis_common::types::{Entry, VaultDocument};
        use aegis_common::vault::MemoryStore;

        let v = V2::new();
        let p = v.params();
        let keys = derive_operational_keys(&RootSecret::from_bytes([3; 32]), &VAULT_ID).unwrap();
        // A large shared entry and one small entry of the device's own.
        let doc = |id: &str| {
            let mut doc = VaultDocument::default();
            for (name, notes) in [("shared", 6 * MIB), (id, 0)] {
                let mut entry = Entry::new(name, name);
                entry.created_at = 1;
                entry.updated_at = 1000;
                entry.notes = "n".repeat(notes);
                doc.entries.insert(name.into(), entry);
            }
            doc
        };
        let others: Vec<_> = ["d2", "d3"]
            .iter()
            .map(|d| {
                let ct = seal_doc_for_sync_v2(&keys, VAULT_ID, 1, &doc(d)).unwrap();
                sign_revision_v2(&v.signer, VAULT_ID, 1, d, 1, [0; 32], ct).unwrap()
            })
            .collect();
        let remote = v.state(others);
        assert!(remote.len() <= MAX_SYNC_STATE);

        let store = MemoryStore::default();
        let mut buf =
            StoreSyncBufferV2::load(&store, VAULT_ID, 1, &v.signer.identity()).unwrap();
        assert_eq!(buf.merge_remote_cbor(&remote).unwrap(), 0);
        let mut local = doc("d1");
        let mut counter = buf.counter.counter;
        let report = sync_vault_v2(
            &keys,
            VAULT_ID,
            1,
            "d1",
            &mut local,
            &mut buf.accepted,
            &mut counter,
            &mut buf.state,
        )
        .unwrap();
        assert_eq!(report.refused, 0);
        let own = buf
            .state
            .revisions
            .iter()
            .find(|r| r.device_id == "d1")
            .expect("own revision")
            .clone();

        let out = buf.encode_for_contract().unwrap();
        assert!(out.len() <= MAX_SYNC_STATE);
        assert_valid(&p, &out);
        for current in [Vec::new(), remote] {
            let merged = update(&p, &current, vec![state_data(&out)]).unwrap();
            assert!(merged.len() <= MAX_SYNC_STATE);
            assert!(v.revs(&merged).contains(&own), "own revision");
        }
    }

    // Behaviour 6: a v1 revision never enters a v2 instance.
    #[test]
    fn v2_refuses_v1_revision_delta() {
        let v1 = V1::new();
        let v2 = V2::new();
        let bytes = cbor(&v1.sized("d1", 1, 8));
        let r = update(&v2.params(), &[], vec![delta_data(&bytes)]);
        assert!(matches!(r, Err(ContractError::InvalidUpdate)), "{r:?}");
        assert_err(
            update(&v2.params(), &[], vec![delta_data(&with_tail(&bytes, &[0]))]),
            "tail",
        );
    }
}
