# Changelog

## [Unreleased]

## [2.2.0] - 2026-12-28

Crypto suites, wire formats and the CLI protocol (`1`) are unchanged.

**Upgrading a Freenet vault:** the vault delegate moves to `HzDPCXZpeSsEJwz7nCrrMZcu5URzjsB5JSobfSLbfjCj`. Open Aegis on your node, choose **Upgrade your vault** and enter your passphrase. The previous delegate `7M6B…` is in the upgrade history and exports the vault with its identity, so the vault ID and entries stay the same.

**The VaultSync contract changes** from `7cFe…` to `qHZq…`, so every vault gets a new sync address. There is nothing to do: Sync creates it, and also reads and updates the old address, so devices on 2.1.1 and 2.2.0 keep seeing each other's edits. Update your other devices when you can. The link-drop contract (`7NMw…`) does not move.

**Going back to 2.1.1:** vaults still open and nothing is lost, but edits made on a device after going back reach your other devices only from its third edit on.

### Changed

- The new VaultSync contract reads state and parameters as exactly one CBOR item, with state up to 16 MiB, and keeps merged state within that limit (#16).
- Sync also reads and updates the earlier vault-sync contract addresses listed in `contracts/vault-sync/history.json`, so devices on earlier and newer app versions see each other's edits after a contract change. It holds the 2.1.1 contract.
- Sync keeps the stored and published state within 16 MiB: this device's revision is kept, then the newest others that fit. A larger stored state is reduced at the next sync.

## [2.1.1] - 2026-12-27

**Replace memorable passphrases generated before 2.1.1.** Earlier versions picked from a list of 36 words, so those passphrases are much easier to guess than they look. This includes a vault passphrase that came from the generator. Updating the app does not change them: generate a new one and set it yourself.

Crypto suites, wire formats and the CLI protocol (`1`) are unchanged.

**Upgrading a Freenet vault:** the vault delegate moves to `7M6BWVAHgJf7tZcdfwEk3tBAFaSxSivuRsPkUGswxMiK`. Open Aegis on your node, choose **Upgrade your vault** and enter your passphrase. The previous delegate `AGTC…` is in the upgrade history and exports the vault with its identity, so the vault ID, entries and sync contract stay the same. The VaultSync (`7cFe…`) and link-drop (`7NMw…`) contracts are pinned and do not move.

### Security

- Memorable passphrases use the 2048-word BIP39 English list, picked without modulo bias, and have at least 5 words (at least 70 bits). The largest count stays 12.

### Changed

- `scripts/build-wasm.sh` maps the cargo home, the repository and the Rust source folder to fixed paths, and stops before staging if a built WASM file still contains a local folder. The WASM bytes no longer depend on the builder's folders, and the `.hash.json` files record paths relative to the repository.
- The vault-sync contract source reads state and parameters as exactly one CBOR item, with state up to 16 MiB (the client's limit), and keeps merged state within that limit. This release still ships the earlier, pinned contract; the switch needs a vault migration (#16).

## [2.1.0] - 2026-12-26

Crypto suites, wire formats and the CLI protocol (`1`) are unchanged.

**Upgrading a Freenet vault:** the vault delegate moves to `AGTC5ZPscSGndGvPT2A9W9KoxCbDn1BAdxsFTYeTwTEK`. Open Aegis on your node, choose **Upgrade your vault** and enter your passphrase. The previous delegate `e5Uy…` is in the upgrade history and exports the vault with its identity, so the vault ID, entries and sync contract stay the same. The VaultSync (`7cFe…`) and link-drop (`7NMw…`) contracts are pinned and do not move.

### Fixed

- A device that was offline while another device synced several times catches up on its next sync, including devices that are behind today. No reset or migration is needed.
- Sync merges the two vaults in every case, so entries added on either device are kept and deletions on either device stay deleted. Folder deletions are now recorded and carried to other devices.
- Only revisions that verify for this vault are stored, and the published state holds only revisions for the current sync identity.
- A refused revision shows in the sync result: the action is `"refused"` when nothing else happened, and the detail gives the count.
- The web UI clears a copied secret from the clipboard after 30 seconds also when the browser does not allow reading the clipboard. If the browser does not allow the write either, a notice is shown and the clipboard is cleared on the next click or key press.
- Sync reads only the leading CBOR item of the remote state, up to 16 MiB, ignores any bytes after it, and publishes the state without them.
- The CLI agent's auto-lock counts idle time from the last request other than `status`, and each client connection is served independently, so an idle connection does not delay other clients or auto-lock.

### Changed

- On Freenet, a vault belongs to the Aegis web app it was created or last unlocked in; other apps get only `status`. A vault moved from 2.0.2 is adopted at its next successful unlock. 2.0.2 shipped the same delegate as 2.0.1 (`e5Uy…`).
- If Aegis moves to a new web-container id, unlocking offers to move the vault: enter the current passphrase and confirm in the Freenet prompt.
- On Freenet, replacing a vault from a backup asks for its current passphrase.
- The delegate takes requests only in the IPC envelope from a web app (bare `status` excepted). Vite with `?mode=freenet` can no longer open a delegate vault; publish the web container to a local node to test.
- Production builds use only the delegate named in the hash file they ship. `?delegateKey=`, `?codeHash=`, `?ws=` and stored delegate keys work in dev builds only.
- The footer's "freenet" link and the Settings button open Aegis's Freenet web container (through freenet.org's open-on-your-node link), not `?mode=freenet`, which cannot work from GitHub Pages because the node refuses WebSockets from that origin. Labels say "Aegis on Freenet" rather than "Freenet mode".
- GitHub Pages deploys only after the CI workflow (tests and audits) passes for the same commit, and only the deploy job holds deploy permissions.
- The attested CLI is built without a restored cargo cache.
- Every workflow action is pinned to a commit SHA.
- An existing vault accepts only its current Recovery Kit, compared with the record it stores, and none after a revoke. This applies to setting a new passphrase with a kit and to the kit proof for replacing a vault. A refusal reads "this kit is no longer valid for this vault".
- Restoring on an empty install (kit, secret and backup) is unchanged.
- Revoking or regenerating a Recovery Kit keeps the same vault keys until they are rotated. The UI says so and offers key rotation right after either action.
- After a key rotation that keeps or mints a recovery secret, the UI downloads the new kit file.
- `aegis-dev-vault-server` serves the local Vite UI only: it checks `Host` and `Origin`, requires a per-start token for vault requests (open the UI URL it prints), listens on loopback unless `--allow-non-loopback` is given, and creates its data directory with mode 0700.
- The native CLI always creates vaults and backups with normal-strength Argon2id (64 MiB, t=3). An existing vault with a smaller KDF still opens, with a warning, and the new `aegis change-passphrase` re-wraps it at normal strength.
- The web UI connects to the dev server (`?devUrl=`) and, in dev builds, to a `?ws=` node at loopback addresses only (`localhost`, `127.0.0.0/8`, `[::1]`).

### Security

- Updated crates: `serde_json` 1.0.157, `serde` 1.0.230, `pin-project-lite` 0.2.19, and `ctutils` 0.4.9 in the fuzz workspace. Updated npm packages: `ws` 8.23.4 (an optional dependency of the Freenet library), and for development only `vite` 6.4.6, `nanoid` 3.3.20 and `source-map-js` 1.3.0. The crypto pins and both contract addresses are unchanged: the shipped contracts are the pinned binaries.
- `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620, AVX-512 backend arithmetic bug) is ignored in `deny.toml` and `.cargo/audit.toml`, with the reason recorded. Not reachable: on 4.x that backend is compiled only by a nightly rustc, Aegis pins stable 1.98.1 and sets no backend cfg, and the WASM builds have no AVX-512 code. The fix (5.1.0) is not yet accepted by `ed25519-dalek` 2.2.0 or `x25519-dalek` 2.0.1; remove the ignore when they move to 5.x.

## [2.0.2] - 2026-11-27

Application crate version stays `2.0.1`. A workspace version bump would move the Freenet vault delegate, and nothing in this tag needs that. Crypto suites, wire formats, the delegate, and CLI protocol `1` are unchanged.

### Changed

- The attested CLI workflow (`.github/workflows/cli-release.yml`) pins every action to a full commit SHA. This tag rebuilds the linux-x86_64 binary from that workflow. omarchy-aegis verifies that artifact.
- Freenet publish reads the node's CSP script hashes from the live container and publishes once. A first-ever publish still republishes, after a 2 second wait, so the version is higher. `fdev` versions an update by Unix time in seconds, and a same-second republish could leave other nodes on the hashless copy (`Bridge blocked`).
- A peer that has never seen the vault delegate registers it on startup. The staged `aegis_vault_delegate.hash.json` wins over keys cached in `localStorage`. The page shows a spinner while it looks for a vault saved by an earlier delegate.

## [2.0.1] - 2026-11-23

Crypto suites, wire formats and the CLI protocol (`1`) are unchanged.

**Upgrading a Freenet vault:** the vault delegate moves to `e5UywvwwzwWHdPo2GpEDdZ1VQgRAxaXpb75rMXCSwBo` (the version bump alone changes the WASM). Open Aegis with `?register=1`, choose **Upgrade your vault** and enter your passphrase; the previous delegate `8dVM…` is in the upgrade history and exports the vault with its identity, so the vault ID, entries and sync contract stay the same. The VaultSync (`7cFe…`) and link-drop (`7NMw…`) contracts are pinned and do not move.

### Added

- The Unlock button shows a spinner and "Unlocking…" while the vault opens, with a running clock after a few seconds (unlocking can take up to a minute on a Freenet node). It stays disabled while it works, so Enter can't send the unlock twice, and it resets with the error on a wrong passphrase.
- Show which vault entries changed on another device (D22). After a Sync that pulls changes, the entry list marks those entries with a **New** or **Updated** pill until you open them; opening one shows a "Changed on another device" panel listing what changed (field names and non-secret values only, never passwords, notes, TOTP seeds or hidden fields), and a dismissible notice names entries another device removed. The delegate keeps a device-local, encrypted, never-synced change log (`aegis/v2/remote-changes`, own HKDF key and object kind `0x000D`) kept in the same commit as the vault, so it works inside the Freenet sandbox. Adds the `AckRemoteChange` / `ListRemovedRemote` / `AckRemovedRemote` ops and additive `remote_change` / `remote_changed` response fields; older UIs and delegates keep working. Existing crypto suites, persisted formats, the session token and the CLI protocol are unchanged; the delegate WASM hash changes.
- Link a second device over Freenet with a one-time link code (D21). Settings → **Link a device** creates a 10-minute `AEGL-…` code (with a QR); on the new computer, **Link this device** takes the code and the master passphrase and joins the same vault (same vault ID, entries and sync identity, its own device ID), with no Recovery Kit or files. Adds the `aegis-link-drop` contract (`aegis_link_drop.wasm`, built and staged by `scripts/build-wasm.sh`), the `CreateLinkOffer` / `SignLinkState` / `LinkLocate` / `AcceptLink` ops, and the `qrcode-generator` UI dependency. Freenet cannot delete, so a used or cancelled code is replaced by a tombstone. Crypto suites, persisted formats, the session token and the CLI protocol are unchanged; the delegate WASM hash changes. The Recovery Kit stays the disaster-recovery path.
- Freenet delegate upgrade path (D20). A committed history manifest (`delegates/vault-delegate/history.json`) lists earlier vault delegates. When the current delegate has no vault, the UI finds one under an earlier delegate and offers "Upgrade your vault"; after the passphrase it moves the vault over. Delegates with the new `ExportForUpgrade` op keep the vault identity; older ones (such as the live `Br4Y…` build) move through an encrypted backup and the vault gets a new sync identity. Adds `ExportForUpgrade` / `ImportUpgradeSnapshot` (envelope-only). Crypto, persisted formats and the CLI protocol are unchanged; the delegate WASM hash changes.

### Changed

- Freenet web container: a "Connecting to your Freenet node…" screen with a spinner and elapsed time shows while the peer connection opens, and Sync shows a spinner with a running clock.

- The released VaultSync contract is now pinned (`contracts/vault-sync/pinned/`, code hash `7cFe…`). The contract links shared `aegis-common` code, so unrelated changes (this release's link-a-device code among them) changed the compiled WASM and would have moved every vault to a new, empty sync contract. `build-wasm.sh` stages the pinned binary and warns when a fresh build differs; CI fails if the staged contract is not the pinned one, and now also builds and import-checks the link-drop contract.
- The link-drop contract is pinned too (`contracts/link-drop/pinned/`, `7NMw…`): both devices derive the link address from the code and its code hash, so computers on different builds must still agree on it.
- Delegate history: the outgoing `4LJn…` delegate (session tokens + `export_for_upgrade`) is prepended, so existing Freenet vaults move to this release's delegate with their identity preserved.

### Fixed

- Firefox inside the Freenet web container could show "freenet (unreachable)" after a reload. Firefox holds back new WebSocket connections to a host for a while after failed or interrupted ones (RFC 6455 §7.2.3), so the relayed socket can take 30 s or more to start. Aegis now waits up to 90 s there (20 s elsewhere) instead of giving up at 20 s, and the connecting screen explains the wait.
- Freenet web container on Firefox showed "freenet (unreachable)": Firefox's first relayed WebSocket attempt fails and the node's shell retries it, which took longer than the UI's 5 s open timeout. The open timeout is now 20 s, and the peer probe allows 20 s inside a container. A real connection failure now shows the underlying error.
- Freenet Sync reported "Request timeout" although the publish succeeded: the node answers a Put/Update only after network routing (46 s to 2 min observed), and freenet-stdlib gives up after 30 s. On that timeout Sync now reads the contract back and reports success when the node already holds exactly the published state ("stored on this node; network still confirming").
- Downloads (Recovery Kit, `.aegis` backup, share files) did nothing in a Freenet web container on Firefox: a `blob:` download from the sandboxed opaque-origin frame becomes `blob:null/…`, which the node shell's CSP blocks. Inside a container Aegis now hands the file to the shell's download relay (`postMessage` to the serving node's origin only).
- Inside a Freenet web container Aegis always uses the Freenet delegate. The node's shell mirrors in-frame navigation into the address bar, so a `?mode=browser` picked once stuck across refreshes; the advanced backend links are hidden there.
- The Freenet vault no longer re-locks after every request. The delegate now returns a session token sealed under a rotating key in its secret store; the UI holds it in tab memory and sends it back, so an unlocked v2 vault stays unlocked until Lock, 15 min idle, a 12 h cap or another tab unlocking (D19). This adds a new local-only UI↔delegate IPC envelope `{v, token, req|resp}`; crypto suites, persisted formats and the CLI protocol are unchanged. The delegate WASM hash changes.
- A real Freenet node (freenet 0.2.16x) rejected `aegis_vault_sync.wasm` and `aegis_vault_delegate.wasm` because they imported `__wbindgen_placeholder__` / `__wbindgen_externref_xform__`. Root cause: `aegis-common` unconditionally enabled getrandom 0.2 `js`, `js-sys` and getrandom 0.4 `wasm_js` on `wasm32-unknown-unknown`, which compiled wasm-bindgen glue into the Freenet WASM. Those are now behind a new `browser` feature (used only by `aegis-browser-wasm`). The contract and delegate import only `freenet_*` host modules.
- All Freenet randomness now comes from the host RNG (`freenet_stdlib::rand`): getrandom 0.2 through the registered custom hook, and getrandom 0.4 (reached via ml-dsa/ml-kem) through its `custom` backend. A host length mismatch panics instead of truncating or zero-padding. `.cargo/config.toml` defaults wasm32 to `getrandom_backend="custom"`; the browser build overrides it with `RUSTFLAGS='--cfg getrandom_backend="wasm_js"'`. Mixed or missing backends fail the build.
- Freenet-hosted Aegis showed "Peer offline". Freenet 0.2.16x serves web containers in a sandboxed iframe and injects inline scripts, including the WebSocket bridge, and Aegis's CSP (`script-src 'self' 'wasm-unsafe-eval'`) blocked them. `scripts/publish-freenet.sh` now publishes a separate `ui-freenet` copy whose CSP allows exactly the node's injected scripts by sha256 (`scripts/freenet-csp-hashes.py`, read from the live node at publish time), not `'unsafe-inline'`. The GitHub Pages CSP is unchanged. If a node upgrade changes the bridge, Aegis now reports "Bridge blocked: republish" instead of "Peer offline".

### Changed

- Bumped `freenet-stdlib` to 0.12.1 and `@freenetorg/freenet-stdlib` to 0.4.0.
- CI now builds both Freenet WASMs and fails if either imports a module not starting with `freenet_` or contains `__wbindgen` (`scripts/check-wasm-imports.py`, also run by `scripts/build-wasm.sh` and `cargo make build`).

### Freenet contract identity changed again

The contract and delegate WASM bytes change again, so their Freenet code hashes and instance addresses change too.


## [2.0.0-rc.2] — 2026-11-22

Security dependency refresh. Crypto suites, wire formats and the CLI protocol (`1`) are unchanged. Application version is `2.0.0-rc.2`.

### Security

- `ctutils` 0.4.2 → 0.4.8 (RUSTSEC-2026-0385: non-constant-time mask generation and `u128` comparisons). It is reached via `blake3` → `digest` in every crate, including the contract and delegate.
- `tokio` 1.53.1 → 1.54.1 (RUSTSEC-2026-0386: `AsyncFd` I/O-safety unsoundness). Only `tools/dev-vault-server` uses it.
- `chrono` (RUSTSEC-2026-0543, unmaintained) is ignored in `deny.toml` and `.cargo/audit.toml`, with the reason recorded. It is a mandatory dependency of `freenet-stdlib` (0.8.4 through 0.12.1), and its in-memory layout is the Freenet host-time ABI, so Aegis cannot swap it unilaterally.

### Freenet contract identity changed

The VaultSync contract and vault delegate WASM differ from rc.1, so their Freenet instance addresses differ too (address = code hash + params). No real vaults existed on the rc.1 contract. Release build (`--release`, wasm32-unknown-unknown, rustc 1.98.1) sha256:

- `aegis_vault_sync.wasm` `b216eba06170ec9d163557858550abc174208b4d28be171af677139f17ac3086`
- `aegis_vault_delegate.wasm` `27387dddcaabee8b386713848af791d6b1064a7b2311b1b5183e0899f0fe73f8`

## [2.0.0-rc.1.1] — 2026-09-11

Follow-on to `v2.0.0-rc.1` (semver spelling of an rc1-1). Crypto/protocol unchanged. Application version is `2.0.0-rc.1.1`.

### Native CLI

- Production `aegis` binary (`tools/cli`): file-backed vault under `~/.local/share/aegis/`, unix-socket session agent, JSON/CBOR RPC (`--protocol-version` = 1)
- Attested linux-x86_64 artifact: GitHub Actions `--locked` build (rustc 1.98.1), `SHA256SUMS`, and provenance attestation. That is the binary omarchy-aegis verifies.
- `aegis import --replace` wipes an existing vault and restores `.aegis` **data** as a **new** live identity (D18: new live passphrase ≠ backup password). Default import still refuses if a vault exists. Not Recovery Kit identity-preserving restore. `--preview` conflicts with `--replace`.
- See [docs/CLI.md](docs/CLI.md)

## [2.0.0-rc.1] — 2026-09-06

Aegis v2 has completed its planned architecture, implementation, adversarial review, browser validation, fuzzing, and security-CI gates; this does not constitute a claim of formal verification or absolute security.

Application version is `2.0.0-rc.1` (workspace crates + UI). Provenance:

- `b33e6eb` — RC-validated implementation
- `275be3e` — changelog notes
- this commit — same implementation plus release metadata/versioning (the `v2.0.0-rc.1` tag should point here)

### Release-candidate gates

- Architecture contract, Phases 0–10 / PRs B–L, and §72 implementation review: accepted
- Production UI/WASM: 42/42 Chromium 153.0.8010.12, 42/42 Firefox 155.0 (IndexedDB, backup/restore, Recovery Kit, rotation, hybrid share, old-epoch share rejection, local v2 VaultSync)
- Dedicated libFuzzer campaigns: 79,818,627 inputs across seven parser surfaces; no crashes, hangs, or OOMs
- Hosted GitHub Actions: Rust tests, WASM, UI, CSP, frozen v1 fixtures, ML-DSA/ML-KEM ACVP, RustSec, cargo-deny, production `npm audit --omit=dev`

### v2 behavior (relative to 0.1.x)

- Independent `.aegis` backups mint a **new** live identity; Recovery Kit + secret preserve identity
- Atomic persistence / candidate-then-commit; passphrase change does not rotate `RootSecret`
- Explicit cryptographic rotation increments `key_epoch` and invalidates unopened hybrid shares to the old identity
- Hybrid PQ sync/share suites (`0x0003` / `0x0004`); expected-sender required to open a share

### Not claimed / not reopened

- Not formally verified; not a claim of absolute security
- Documented limits remain: coherent local rollback without retained newer state; empty-install stale-kit detection; unlocked-process memory; GitHub Pages meta-CSP cannot enforce `frame-ancestors`
- Freenet mesh Sync is still peer-gated; production browser UI disables it without a peer
- Independent professional cryptographic audit would be additional assurance, not an unresolved defect from this review

## [0.1.1] — 2026-07-26

### Multi-device / unlock UX

- **Replace vault from backup** on the locked unlock screen (`import_encrypted` with `replace: true`) for re-syncing a stale browser
- **`preview_import` dry-run**: compare local vs backup (only-local, only-backup, changed fields — no secret values)
- Preview results in a **modal** (“Changes if you replace”) with Close / Replace; short confirm after review
- Compact full-width unlock card: passphrase + Unlock on one row; recovery and replace side-by-side collapsibles

## [0.1.0] — 2026-07-26

First public release.

### Features

- **Browser vault** (default): real Argon2id + XChaCha20 crypto in WASM, sealed secrets in IndexedDB — no Freenet required
- **Freenet mode** (optional): vault-delegate + VaultSync mesh Put/Get/Update under owner verifying key identity
- **Dev mode**: local Rust HTTP vault server
- Entries, folders, labels, TOTP, password health, generator, recovery key
- Encrypted export/import (`.aegis`)
- GitHub Pages deploy workflow

### Identity (VaultSync)

- Owner identity = Ed25519 key derived from MasterSecret (not third-party login)
- Only an unlocked session can sign sync revisions

### Known limits

- Browser vault is per browser profile; multi-device without Freenet uses Export/Import
- Freenet mesh requires a local peer and may vary by peer/fdev version
- Optional Freenet IAM layer deferred
