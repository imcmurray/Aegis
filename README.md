# Aegis

**Password manager** with real client-side crypto — works in a normal browser, and optionally on [Freenet](https://freenet.org).

| Who | How |
|-----|-----|
| **Everyone** | Open the site → **browser vault** (WASM + IndexedDB). No install. |
| **Desktop (native CLI)** | `aegis` — file-backed vault under `~/.local/share/aegis/` |
| **Freenet users** | Optional: open Aegis's Freenet web container on your local peer |
| **Developers** | Optional `?mode=dev` Rust server |

> **Try it:** after deploy → `https://YOUR_USER.github.io/Aegis/`  
> **About Aegis:** [imcmurray.github.io/Aegis/welcome.html](https://imcmurray.github.io/Aegis/welcome.html) — the marketing page; the vault stays at the link above.  
> Local: `./scripts/deploy-github-pages.sh` then `npx serve dist/freenet-release/ui -l 4173`

## For end users

1. Open the hosted URL (or local serve).
2. Create a master passphrase when prompted.
3. Add logins, labels, TOTP, folders.
4. **Export** encrypted `.aegis` backups regularly (restore creates a **new** vault identity).
5. Optionally generate a **Recovery Kit** (`.aegis-recovery`) and store its recovery secret **separately**. Kit + secret = control of this vault’s identity. The kit is not a backup of your passwords.

You do **not** need Freenet. See [docs/ACCESS.md](docs/ACCESS.md).

## Modes

| Mode | URL | Needs |
|------|-----|--------|
| **browser** (default) | `/` | Browser only |
| **native CLI** | `aegis` (no URL) | attested binary from the GitHub Release (see [docs/CLI.md](docs/CLI.md)) |
| freenet | Freenet web container URL ([docs/FREENET.md](docs/FREENET.md)) | `freenet local` |
| dev | URL printed by the server (`?mode=dev`) | `cargo run -p aegis-dev-vault-server` |
| mock | `?mode=mock` | Demo only |

Details: [docs/MODES.md](docs/MODES.md)

## Deploy so others can open it (GitHub Pages)

```bash
# One-time on GitHub: create empty repo, then:
git init
git add .
git commit -m "Aegis: browser vault + optional Freenet"
git branch -M main
git remote add origin git@github.com:YOUR_USER/Aegis.git
git push -u origin main
```

Then:

1. Repo **Settings → Pages → Source: GitHub Actions**
2. Push to `main` (or run the **Deploy GitHub Pages** workflow)
3. Share `https://YOUR_USER.github.io/Aegis/`

Workflow: [`.github/workflows/pages.yml`](.github/workflows/pages.yml)  
The deploy job runs only after the CI workflow, audits included, passes for that commit. If a new advisory or a yanked crate stops a deploy, update the package, or record an exception with its reason in `deny.toml` (and `.cargo/audit.toml` for an advisory).  
Local package only: `./scripts/deploy-github-pages.sh`

## Developer quick start

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.100   # match wasm-bindgen crate if needed

./scripts/build-wasm.sh
cd ui && npm ci && npm run dev
# http://localhost:5173/  → browser vault
```

```bash
cargo test --workspace
./scripts/package-release.sh    # → dist/freenet-release/
```

## Docs

| Document | Contents |
|----------|----------|
| [docs/ACCESS.md](docs/ACCESS.md) | **How people use Aegis** |
| [docs/MODES.md](docs/MODES.md) | Browser / Freenet / dev matrix |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, keys, roadmap |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Adversaries & guarantees |
| [docs/CRYPTO.md](docs/CRYPTO.md) | Implemented v2 algorithms and workflows |
| [docs/CRYPTO-V2.md](docs/CRYPTO-V2.md) | v2 cryptographic architecture (security contract) |
| [docs/CRYPTO-V2-GAP.md](docs/CRYPTO-V2-GAP.md) | v1 vs v2 gap matrix (73 items) |
| [docs/CRYPTO-V2-DECISIONS.md](docs/CRYPTO-V2-DECISIONS.md) | Frozen v2 decisions (D1–D17) |
| [docs/THREAT_MODEL-V2-DELTA.md](docs/THREAT_MODEL-V2-DELTA.md) | v1 residuals vs v2 target properties |
| [docs/FREENET.md](docs/FREENET.md) | Peer + delegate |
| [docs/PUBLISH.md](docs/PUBLISH.md) | Freenet web container publish |
| [docs/VAULTSYNC.md](docs/VAULTSYNC.md) | Multi-device mesh Sync (hybrid Ed25519 **and** ML-DSA-65) |
| [docs/DEV.md](docs/DEV.md) | Local development |
| [docs/CLI.md](docs/CLI.md) | Native `aegis` CLI (unix agent, JSON/CBOR RPC) |
| [docs/RC-TEST-CHECKLIST.md](docs/RC-TEST-CHECKLIST.md) | Human soak for `v2.0.0-rc.1` (not a security claim) |

## Layout

```
Aegis/
├── common/                   # types, crypto, vault logic
├── contracts/vault-sync/     # encrypted multi-device contract (WASM)
├── delegates/vault-delegate/ # Freenet private vault agent (WASM)
├── tools/browser-wasm/       # browser vault (wasm-bindgen)
├── tools/cli/                # native `aegis` CLI (file-backed)
├── tools/dev-vault-server/   # local HTTP vault
├── ui/                       # TypeScript + Vite
├── scripts/                  # build, package, publish, pages
└── docs/
```

## Design snapshot

- Master passphrase → Argon2id → wraps `MasterSecret`
- Vault DEK seals the document (XChaCha20-Poly1305)
- Browser: WASM crypto + IndexedDB for sealed blobs
- Freenet: delegate secrets; contracts never see plaintext

## Scripts

| Script | Purpose |
|--------|---------|
| `scripts/build-wasm.sh` | Freenet WASM + browser WASM → `ui/public` |
| `scripts/package-release.sh` | Full static site under `dist/freenet-release/ui` |
| `scripts/deploy-github-pages.sh` | Package + print Pages instructions |
| `scripts/publish-freenet.sh` | Optional Freenet web container publish |

## License

MIT OR Apache-2.0
