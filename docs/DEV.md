# Aegis development guide

## Vault backends

| Mode | URL | Crypto | When to use |
|------|-----|--------|-------------|
| **browser** | `/` | Real WASM | Default product |
| **native CLI** | `aegis` | Real native (`FileStore`) | Desktop / scripts / future overlays |
| **mock** | `http://localhost:5173/` or `?mode=mock` | Browser Web Crypto (weak) | UI-only iteration |
| **dev** | `?mode=dev` | **Real** Argon2id + XChaCha20 via Rust HTTP | Contributor UI testing |
| **freenet** | `?mode=freenet` | Real crypto in vault-delegate WASM | On a Freenet peer |

### Native CLI

```bash
cargo run -p aegis-cli -- --help
cargo run -p aegis-cli -- status
# smoke (throwaway data dir)
cargo run -p aegis-cli -- --data-dir /tmp/aegis-smoke create
```

Data: `$AEGIS_DATA` or `~/.local/share/aegis/` (not `aegis-dev`). Agent socket: `$XDG_RUNTIME_DIR/aegis/agent.sock`. See [CLI.md](./CLI.md).

## Quick paths

### UI + mock (no Rust server)

```bash
cd ui && npm ci && npm run dev
# open http://localhost:5173/
```

Runtime JavaScript is **self-hosted only** (Vite bundles `node_modules`; no CDN scripts). Production builds inject a strict **meta** CSP (`default-src 'self'`; `script-src 'self' 'wasm-unsafe-eval'`; no `'unsafe-inline'` / `'unsafe-eval'`). The Vite dev server omits CSP so HMR works.

`frame-ancestors` is **not** in that meta policy: browsers ignore it on `<meta http-equiv>` (CSP Level 3). GitHub Pages cannot send CSP headers, so framing is not a claimed control there. A future reverse proxy/CDN should add `Content-Security-Policy: …; frame-ancestors 'none'` as an HTTP header.

`connect-src` allows `'self'` plus `http://127.0.0.1:8787` (`?mode=dev`) and `ws://127.0.0.1:7509` (`?mode=freenet`). A custom `AEGIS_DEV_PORT` is not in the production policy.

### UI + real crypto (recommended next)

Terminal 1:

```bash
cargo run -p aegis-dev-vault-server
# listens on http://127.0.0.1:8787
# prints: UI: http://localhost:5173/?mode=dev#devToken=<token>
```

If you see **Address already in use**, a prior instance is still running:

```bash
ss -ltnp | grep 8787
kill <pid>
# or use another port:
AEGIS_DEV_PORT=8788 cargo run -p aegis-dev-vault-server
# then open the printed URL; it already contains devUrl
# (production CSP allows only :8787; custom ports are a local-dev concern)
```

Terminal 2:

```bash
cd ui && npm run dev
# open the URL printed by the server in terminal 1
```

The printed URL carries the token for this run. After a server restart, open the
newly printed URL.

Badge should read **`dev vault (rust)`**.  
Check: create vault → add entry → lock → unlock again.

The server accepts the UI from ports 5173 (`npm run dev`) and 4173
(`npm run preview`) on `localhost` and `127.0.0.1` only. If Vite picks another
port because 5173 is busy, free 5173.

The server listens on loopback. Another address in `AEGIS_DEV_ADDR` needs
`cargo run -p aegis-dev-vault-server -- --allow-non-loopback`; the flag does not
widen the accepted UI origins. The web UI connects to loopback addresses only
(`localhost`, `127.0.0.0/8`, `[::1]`), so it does not connect to a UI URL whose
`devUrl` is another address.

A new data directory is created with mode 0700. An existing one keeps its mode,
and the server warns if group or others have access (`chmod 700 <dir>`).

### Persistence & multi-device sync (dev)

Encrypted vault material is stored under:

```
~/.local/share/aegis-dev/secrets/   # envelope + sealed vault
~/.local/share/aegis-dev/sync/      # multi-device sync ciphertext
```

Override with `AEGIS_DEV_DATA=/path/to/dir`.

**Sync:** with the vault unlocked, click **Sync** in the UI (`SyncNow`).  
On the **dev server**, that pushes/pulls an encrypted revision into the shared
sync file. Two machines that share that path (or copy the `sync/` file) can
converge if they use the same master passphrase / MasterSecret.

On **Freenet** (`mode=freenet`), the same button uses a secret-store-backed MVR
(`aegis/v1/sync-state`) on the local node — no more “sync transport not
configured”. Network multi-device via the VaultSync contract is still TODO.

Restart the dev server — your vault should still unlock (session key is not persisted; you re-enter the passphrase).

### Folders, TOTP, auto-lock, health, settings

- **Folders** — left panel: create/filter/delete; assign on each entry.
- **TOTP** — paste a Base32 authenticator seed on an entry; live 6-digit code + countdown; Copy code.
- **Auto-lock** — configurable idle timeout (Settings; default 5 min; stored in `localStorage`).
- **Health** — toolbar button; local analysis for empty / short / weak charset / reused / common passwords. Click an issue to open that entry.
- **Settings** — change master passphrase (re-wraps MasterSecret only; entries stay encrypted under the same DEK).
- **Recovery key** — Settings → Generate recovery key (shown once). Unlock screen can use recovery key if passphrase is lost. Revoke anytime: the vault then accepts no Recovery Kit until a new one is generated. Regenerating replaces the previous one. Neither changes the vault keys; a separate copy of the vault files with an old kit and its secret holds the same keys until they are rotated, and rotation does not alter copies made earlier. An existing vault accepts only its current kit, compared with the stored record; an empty install has no record, so it cannot tell whether a kit has been replaced. The record is local to each device and is not changed on linked devices. Recovery wraps the same MasterSecret under a separate high-entropy key (`AEGIS-XXXX-…`).

### Reset local dev vault

```bash
rm -rf ~/.local/share/aegis-dev
# then restart aegis-dev-vault-server
```

### CBOR golden vectors

```bash
# Rust
cargo test -p aegis-common golden_vectors -- --nocapture
cargo test -p aegis-common print_golden_hex -- --nocapture

# TypeScript (must match Rust hex)
cd ui && npm run test:cbor
```

### Build WASM

```bash
cargo build --release --target wasm32-unknown-unknown \
  -p aegis-vault-sync --features freenet-main-contract
cargo build --release --target wasm32-unknown-unknown \
  -p aegis-vault-delegate --features freenet-main-delegate
```

Artifacts:

- `target/wasm32-unknown-unknown/release/aegis_vault_sync.wasm`
- `target/wasm32-unknown-unknown/release/aegis_vault_delegate.wasm`

## Freenet peer path (when `freenet` / `fdev` are installed)

```bash
# Install from freenet-core (see https://freenet.org/build/manual/tutorial/)
freenet local

# Publish / register the vault-delegate (exact fdev flags evolve — check fdev --help)
fdev -p 7509 publish \
  --code target/wasm32-unknown-unknown/release/aegis_vault_delegate.wasm \
  delegate
```

The delegate serves a vault only to a Freenet web app. A page outside a web
container (Vite `?mode=freenet`) has no web-app identity, so the delegate
answers only `Status` there. To test the delegate locally, publish the web
container to your local node:

```bash
./scripts/package-release.sh
./scripts/publish-freenet.sh   # with `freenet local` running
```

Use `?mode=dev` for UI work.

The `?delegateKey=&codeHash=`, `?ws=` and `localStorage`
(`aegis.delegateKey` / `aegis.codeHash`) overrides work in dev builds only.
`?ws=` takes a loopback host only.
Production builds use only the delegate named in the hash file they ship.

Delegate messages use **CBOR** `VaultRequest` / `VaultResponse` (same as the dev server).

## Protocol

- **Wire format:** CBOR (ciborium on Rust, cbor-x on TS)
- **Request tag field:** `op` (snake_case)
- **Response tag field:** `type` (snake_case)
- **Binary fields** (`blob`): CBOR major type 2 (byte string), not array of ints

See `common/src/messages.rs` and `ui/src/cbor.ts`.

## Crypto modules

Production create/unlock/backup/sync/share/recovery is **v2** (`VaultSessionV2`). v1 (`v1.rs`) is decode/migration only. Frozen v1 fixtures: `common/tests/fixtures/v1/` — do not regenerate.

See [CRYPTO.md](./CRYPTO.md) for suites, magics, backup vs Recovery Kit, and hybrid rules.

## Parser fuzzing (Phase 10)

CI runs a deterministic parser smoke (`common/tests/phase10.rs`) over random/mutated inputs for every §56 external decoder. That is not a substitute for a long libFuzzer campaign.

Longer runs (nightly + clang):

```bash
cargo install cargo-fuzz
cd fuzz
# optional: seed corpora with valid fixtures
mkdir -p corpus/master_envelope_v2
cp ../common/tests/fixtures/v1/*.cbor corpus/v1_master_envelope/ 2>/dev/null || true
cargo +nightly fuzz run master_envelope_v2
cargo +nightly fuzz run vault_blob_v2
cargo +nightly fuzz run backup_envelope_v2
cargo +nightly fuzz run recovery_kit_v2
cargo +nightly fuzz run sync_state_v2
cargo +nightly fuzz run share_envelope_v2
cargo +nightly fuzz run v1_master_envelope
```

The `fuzz/` package is **not** a workspace member (libfuzzer-sys / nightly). Do not add it to the root `Cargo.toml`.
