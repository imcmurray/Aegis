# Running Aegis on Freenet

This guide gets the vault-delegate onto a local Freenet peer and the UI talking to it.

> Until Freenet is installed, keep using `?mode=dev` (real crypto via `aegis-dev-vault-server`).

## Prerequisites

1. **Rust** + `wasm32-unknown-unknown`
2. **Freenet + fdev** (from [freenet-core](https://github.com/freenet/freenet-core)):

```bash
git clone https://github.com/freenet/freenet-core.git
cd freenet-core
cargo install --path crates/core    # installs `freenet`
cargo install --path crates/fdev    # installs `fdev`
```

3. **Node** 20+ for the UI

## 1. Build WASM + stage for the UI

```bash
cd /path/to/Aegis
chmod +x scripts/build-wasm.sh
./scripts/build-wasm.sh
```

This produces:

- `ui/public/aegis_vault_delegate.wasm`
- `ui/public/aegis_vault_sync.wasm`
- `ui/public/aegis_link_drop.wasm` (the link-a-device contract, see "Linking a second device")
- `ui/public/aegis_vault_delegate.hash.json` (blake3 / base58 code hash)
- `ui/public/aegis_vault_sync.hash.json` and `ui/public/aegis_link_drop.hash.json`

## 2. Start a local Freenet peer

```bash
freenet local
# WebSocket API default: ws://127.0.0.1:7509/v1/contract/command
```

## 3. Register the vault-delegate

**Automatic (default):** on startup Aegis sends a `status` request to its
delegate. If the peer does not answer within 6 s (it has never seen this
delegate build: a new node, or a new release), Aegis registers the staged WASM
itself, reconnects, and probes again (up to 30 s while the node compiles it).
The first visit on a new node takes about 20 s longer; later visits skip this.
Re-registering the same code does not touch an existing vault. Production builds
use only the delegate named in the `aegis_vault_delegate.hash.json` they ship;
URL and `localStorage` key overrides work in dev builds only.

The delegate serves a vault only to a Freenet web app (see "Which web app owns a
vault" below). A page outside a Freenet web container, such as Vite with
`?mode=freenet`, has no web-app identity, so the delegate answers only `Status`
there. To test the delegate locally, publish the web container to your local
node. Use `?mode=dev` for UI work.

`freenet local` does not show delegate prompts (seen with 1.0.0), so moving a
vault to another web app can only be tested on a node in network mode.

```bash
./scripts/package-release.sh
freenet local   # other terminal
./scripts/publish-freenet.sh
# open the printed http://127.0.0.1:7509/v1/contract/web/<CONTRACT_KEY>/
```

The manual options below remain for debugging.

### Option A — from the UI (forces a register)

```
http://127.0.0.1:7509/v1/contract/web/<CONTRACT_KEY>/?register=1
# IMPORTANT: only add register=1 once; large WASM can drop the WebSocket (code 1006)
# then reload WITHOUT register=1
```

The client sends `RegisterDelegate` using the staged WASM + hash file and
reconnects.

**Note:** freenet-stdlib requires `cipher` (32 bytes) + `nonce` (24 bytes) on
register; empty arrays crash the peer (`TryFromSliceError`). Aegis sends zeros
for local unencrypted secret storage.

Prefer **fdev** if browser register still drops the peer (very large WASM).

### Option B — fdev (preferred when CLI is available)

```bash
# Check exact subcommands for your fdev version:
fdev --help

# Typical pattern (names evolve — adjust to your fdev):
fdev -p 7509 publish \
  --code target/wasm32-unknown-unknown/release/aegis_vault_delegate.wasm \
  delegate
```

In a **dev build** only, you can point the UI at the printed **delegate key** /
**code hash** (the delegate still answers only `Status` outside a web
container):

```
http://localhost:5173/?mode=freenet&delegateKey=BASE58&codeHash=BASE58
```

Or once in the browser console (dev build):

```js
localStorage.setItem("aegis.delegateKey", "<base58>");
localStorage.setItem("aegis.codeHash", "<base58>");
location.href = "/?mode=freenet";
```

## 4. Open the app

| URL | Meaning |
|-----|---------|
| `/?mode=dev` | Local HTTP vault (recommended day-to-day); open the URL the server prints |
| `/v1/contract/web/<CONTRACT_KEY>/` | Freenet peer + delegate (web container) |
| `/v1/contract/web/<CONTRACT_KEY>/?register=1` | Force-register the shipped WASM |
| `/?mode=freenet&ws=127.0.0.1:7509` | Explicit peer host, loopback only (dev build; `Status` only) |

Badge should read **`freenet delegate`** when keys work and the peer answers.

## Protocol

- UI → Freenet Core → **vault-delegate** (`ApplicationMessage` payload = CBOR envelope `{v: 1, token, req}`, where `req` is a `VaultRequest` and `token` is a byte string or null)
- Response: CBOR envelope `{v: 1, token, resp}`, where `resp` is a `VaultResponse`
- The envelope is local-only (UI ↔ delegate). It is not a persisted or network format. A bare `VaultRequest` (no `v`) is served only for `status`, with a bare `VaultResponse`; any other bare request is refused.
- For a replace without a session, the envelope also carries `proof` (current passphrase, or Recovery Kit and secret).
- Secrets stay in the delegate secret store (same as dev server FileStore, but Freenet-managed)

### Which web app owns a vault

The delegate records the web app (contract instance id) that a vault belongs to, when that app creates, unlocks, imports, migrates or links it. From then on every request except `status` is served only to that app; others get `origin_refused`. A vault moved from 2.0.2 has no record and is adopted at its next successful unlock.

If Aegis is published under a new web-container id, unlocking there offers to move the vault. Enter your current passphrase, then answer the prompt the Freenet shell shows (**Allow** or **Cancel**). Freenet 1.0.0 closes the prompt after 60 seconds and treats that as **Cancel**; you can start again. Afterwards the old address can no longer open the vault. If you lost the passphrase, reset it with your Recovery Kit from the old address first. Design: `docs/CRYPTO-V2-DECISIONS.md` D23.

### How a Freenet session stays unlocked

The delegate runs fresh for every request, so it cannot remember an unlock. Instead:

1. After a successful unlock of a v2 vault the delegate returns an opaque **session token** in the reply envelope. It is sealed under a rotating key (K_s) that lives in the delegate secret store, and it is bound to the Aegis web-app origin.
2. The UI keeps the token in tab memory only (never in storage, the URL or logs) and sends it with every request. The delegate uses it to rebuild the session without Argon2 and returns a fresh token.
3. The vault stays unlocked until **15 min idle**, **12 h absolute** (from the unlock), **Lock**, or another tab unlocks.
4. **Reload means locked**: the token is not persisted, so a page reload starts at the unlock screen.
5. **Two tabs kick each other out**: each unlock rotates K_s, so the older tab's token stops working and that tab sees "locked" on its next request.
6. **Lock kills every token**: Lock rotates K_s, so any copy of an earlier token is dead.

Design and threat analysis: `docs/CRYPTO-V2-DECISIONS.md` D19.

## Upgrading Aegis on Freenet

Freenet stores a delegate's secrets under `blake3(code_hash || params)`, so a new delegate WASM starts with an empty store. Aegis keeps a manifest of earlier delegates in `delegates/vault-delegate/history.json` (staged as `aegis_vault_delegate.history.json`).

1. Open the new Aegis. If the new delegate has no vault but an earlier one does, you see **Upgrade your vault**.
2. Enter your master passphrase and press **Upgrade**.
3. If the old delegate supports `ExportForUpgrade`, the vault moves with the same identity. Otherwise it moves through an encrypted backup with a random one-time password and gets a **new sync identity**; re-link your other devices afterwards.

The old delegate's copy is left in place. If the upgrade fails, nothing in the old delegate changed and you can retry. Design: `docs/CRYPTO-V2-DECISIONS.md` D20.

## Linking a second device

A second computer joins an existing vault with a one-time **link code** and the master passphrase. It needs no Recovery Kit and no files.

1. Device A (unlocked, Freenet mode): Settings → **Link a device** → **Create link code**. The delegate seals a copy of the vault's already-encrypted records (envelope, vault, recovery wrap, sync transition) under keys derived from the code, signs it, and the UI publishes it to an `aegis-link-drop` contract (`aegis_link_drop.wasm`). The contract's instance id is derived from the code alone, so device B can find it with nothing else.
2. Device B (empty delegate, Freenet mode): on the create screen use **Link this device**, enter the code and the master passphrase. The delegate validates the offer and installs the vault with the same vault ID, key epoch, entries and sync identity, but its own device ID. B then publishes an acknowledgement.
3. Device A sees the acknowledgement and publishes a tombstone.

The code is valid for 10 minutes. The offer carries no root key, DEK or session key, only records that are still passphrase-wrapped or DEK-sealed. Freenet cannot delete data, so the tombstone **replaces** the ciphertext on hosting nodes instead of removing the contract. A cached copy of the offer is useless without the code, and opening the vault from it still needs the passphrase. Cancelling, expiry and closing Settings all publish a tombstone (best effort; if the vault auto-locked, the code simply expires). Design: `docs/CRYPTO-V2-DECISIONS.md` D21. After linking, press **Sync** on both devices.

## WASM import rule

Contract and delegate WASM may import **only `freenet_*` host modules**. A real
node rejects anything else, so wasm-bindgen / js-sys must never reach them
(`__wbindgen_placeholder__` and `env` imports are both fatal).

- `aegis-common` feature `freenet-host`: host RNG and time via `freenet-stdlib`
  (getrandom 0.2 custom hook + getrandom 0.4 `custom` backend). Used by the
  contract and delegate.
- `aegis-common` feature `browser`: WebCrypto RNG (getrandom `js` / `wasm_js`)
  and js-sys time. Used only by `aegis-browser-wasm`. The two features are
  mutually exclusive on wasm32-unknown-unknown (`compile_error!`).
- `.cargo/config.toml` defaults wasm32 to `getrandom_backend="custom"`. The
  browser build overrides it; for a manual build use
  `RUSTFLAGS='--cfg getrandom_backend="wasm_js"'`. `scripts/build-wasm.sh` sets
  the backend per command with `CARGO_ENCODED_RUSTFLAGS`, together with the
  path mapping.
- Check built artifacts (exit 0 = ok, 1 = violation, 2 = bad input):

  ```bash
  python3 scripts/check-wasm-imports.py \
    target/wasm32-unknown-unknown/release/aegis_vault_sync.wasm \
    target/wasm32-unknown-unknown/release/aegis_link_drop.wasm \
    target/wasm32-unknown-unknown/release/aegis_vault_delegate.wasm
  ```

  `scripts/build-wasm.sh`, `cargo make build` and CI run it automatically.
- Build each WASM crate with its own `cargo build -p …` command. Never do a
  combined `--workspace` wasm build: it unifies features and trips the guard.

## Troubleshooting

| Symptom | Check |
|---------|--------|
| Badge stays mock / freenet fails | Is `freenet local` running? Console for WebSocket errors |
| “delegate keys missing” | Run `build-wasm.sh` and rebuild, then register |
| Status probe timeout | Delegate not registered or wrong key |
| “open Aegis from its Freenet address” | Use the web container URL, not Vite or a static host |
| CORS / WS from Vite | Client targets `127.0.0.1:7509` automatically on port 5173 |

## Dev vs Freenet

| | `mode=dev` | `mode=freenet` |
|--|------------|----------------|
| Crypto | Same (`aegis-common`) | Same (in WASM delegate) |
| Store | `~/.local/share/aegis-dev` | Freenet secret store |
| Sync | File CRDT (`FileSyncTransport`) | Secret-store MVR (`aegis/v1/sync-state`); VaultSync contract next |

**Sync on Freenet today:** the UI calls `SyncWithRemote`, which merges any cached
VaultSync MVR, updates the local secret-store MVR, and returns `contract_state` +
`owner_verifying_key` for network Put. The blob is cached in `localStorage` as a
bridge; full contract Put/Get is next (see [PUBLISH.md](./PUBLISH.md)).

## River-style packaging

```bash
./scripts/package-release.sh
freenet local   # other terminal
./scripts/publish-freenet.sh
```

Details: [PUBLISH.md](./PUBLISH.md).
