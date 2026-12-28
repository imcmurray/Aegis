# Pinned vault-sync contract

`aegis_vault_sync.wasm` here is the **released** VaultSync contract. A Freenet
contract's address is `blake3(code_hash ‖ params)`, so every user's sync
contract is tied to this exact binary (code hash
`7cFetG8bR6BLUcXxKDnuAVLkrTMvAWwLV7duz7vzRth`, first shipped in ce99f94).

The contract links shared `aegis-common` code, so unrelated common changes
(new modules, enum variants, dependency bumps) can change the compiled WASM and
silently move every vault to a new, empty sync contract. To prevent that,
`scripts/build-wasm.sh` stages THIS file, not the fresh build, and warns when
the fresh build differs.

Changing the sync contract is a deliberate release step, made in one commit:

1. Prepend the outgoing contract's code hash and the last app version that
   shipped it to `contracts/vault-sync/history.json`
   (`{"version": "…", "code_hash_b58": "…"}`, newest first, append-only).
2. Replace the pinned WASM file here.
3. Update the code hash above.

The UI then uses both addresses, so devices on the earlier and the new app
version see each other's edits (`docs/CRYPTO-V2-DECISIONS.md` D24).
`scripts/build-wasm.sh` refreshes the copy of the history in `ui/public/`.
