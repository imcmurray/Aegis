#!/usr/bin/env bash
# Build Freenet WASM artifacts and stage them for the UI (public/).
set -euo pipefail
ROOT_GIVEN="$(cd "$(dirname "$0")/.." && pwd)"
# The physical path: that is the one cargo sees.
ROOT="$(cd "$ROOT_GIVEN" && pwd -P)"
cd "$ROOT"

die() {
  echo "error: $*" >&2
  exit 1
}

# Local folders are mapped to fixed paths, so the WASM bytes do not depend on them.
[ -n "${HOME:-}" ] || die "HOME is not set"
RUSTC_BIN="${RUSTC:-rustc}"
SYSROOT="$("$RUSTC_BIN" --print sysroot)" || die "'$RUSTC_BIN --print sysroot' failed"
[ -n "$SYSROOT" ] || die "'$RUSTC_BIN --print sysroot' printed nothing"
RUSTC_VERSION="$("$RUSTC_BIN" -vV)" || die "'$RUSTC_BIN -vV' failed"
COMMIT_HASH="$(printf '%s\n' "$RUSTC_VERSION" | sed -n 's/^commit-hash: //p')"
[ -n "$COMMIT_HASH" ] || die "no commit-hash in '$RUSTC_BIN -vV'"

CARGO_HOME_GIVEN="${CARGO_HOME:-${HOME%/}/.cargo}"
case "$CARGO_HOME_GIVEN" in
  /*) ;;
  *) CARGO_HOME_GIVEN="$ROOT/$CARGO_HOME_GIVEN" ;;
esac
mkdir -p "$CARGO_HOME_GIVEN"
CARGO_HOME="$(cd "$CARGO_HOME_GIVEN" && pwd -P)"
export CARGO_HOME

# /rustc/<commit-hash> is what the precompiled standard library already uses, so
# builds with and without the rust-src component give the same bytes.
RUST_SRC="$SYSROOT/lib/rustlib/src/rust"
RUST_SRC_PHYSICAL="$RUST_SRC"
if [ -d "$RUST_SRC" ]; then
  RUST_SRC_PHYSICAL="$(cd "$RUST_SRC" && pwd -P)"
fi

remap() {
  printf '%d\t--remap-path-prefix=%s=%s\n' "${#1}" "$1" "$2"
}

# rustc applies the last matching mapping. Sorting by length puts a folder
# inside another one after it, so the most specific mapping wins.
REMAPS=()
while IFS= read -r flag; do
  REMAPS+=("$flag")
done < <(
  {
    remap "$CARGO_HOME" /aegis-build/cargo
    remap "$ROOT" /aegis-build/src
    remap "$RUST_SRC" "/rustc/$COMMIT_HASH"
    if [ "$RUST_SRC_PHYSICAL" != "$RUST_SRC" ]; then
      remap "$RUST_SRC_PHYSICAL" "/rustc/$COMMIT_HASH"
    fi
  } | sort -s -n -k1,1 | cut -f2-
)

# build_wasm <getrandom backend> <cargo args...>
# CARGO_ENCODED_RUSTFLAGS replaces the rustflags in .cargo/config.toml, so the
# --cfg is repeated here. It is set for this one command only.
build_wasm() {
  local backend="$1"
  shift
  local flags=(--cfg "getrandom_backend=\"$backend\"" "${REMAPS[@]}")
  local IFS=$'\x1f'
  CARGO_ENCODED_RUSTFLAGS="${flags[*]}" \
    cargo build --release --target wasm32-unknown-unknown "$@"
}

echo "==> Building vault-sync contract…"
build_wasm custom -p aegis-vault-sync --features freenet-main-contract

echo "==> Building link-drop contract…"
build_wasm custom -p aegis-link-drop --features freenet-main-contract

echo "==> Building vault-delegate…"
build_wasm custom -p aegis-vault-delegate --features freenet-main-delegate

OUT="$ROOT/target/wasm32-unknown-unknown/release"

# Freenet WASM may import only freenet_* host modules (no wasm-bindgen / env).
# Check before building the browser crate and before staging anything.
echo "==> Checking Freenet WASM imports…"
python3 "$ROOT/scripts/check-wasm-imports.py" \
  "$OUT/aegis_vault_sync.wasm" \
  "$OUT/aegis_link_drop.wasm" \
  "$OUT/aegis_vault_delegate.wasm"

echo "==> Building browser vault WASM (no Freenet)…"
build_wasm wasm_js -p aegis-browser-wasm

echo "==> Checking WASM files for local folders…"
python3 "$ROOT/scripts/check-wasm-paths.py" \
  --forbid "$CARGO_HOME_GIVEN" --forbid "$CARGO_HOME" \
  --forbid "$ROOT_GIVEN" --forbid "$ROOT" \
  --forbid "$HOME" \
  "$OUT/aegis_vault_sync.wasm" \
  "$OUT/aegis_link_drop.wasm" \
  "$OUT/aegis_vault_delegate.wasm" \
  "$OUT/aegis_browser_wasm.wasm"

UI_PUBLIC="$ROOT/ui/public"
mkdir -p "$UI_PUBLIC" "$UI_PUBLIC/browser-wasm"

cp -f "$OUT/aegis_vault_delegate.wasm" "$UI_PUBLIC/aegis_vault_delegate.wasm"
# The VaultSync contract is PINNED (contracts/vault-sync/pinned/README.md): its
# code hash is part of every user's sync-contract address, so stage the released
# binary, never an incidental rebuild.
PINNED_SYNC="$ROOT/contracts/vault-sync/pinned/aegis_vault_sync.wasm"
if ! cmp -s "$OUT/aegis_vault_sync.wasm" "$PINNED_SYNC"; then
  echo "warning: the fresh vault-sync build differs from the pinned release contract." >&2
  echo "  Staging the PINNED contract so existing sync contracts keep their address." >&2
  echo "  To ship a new sync contract on purpose, see contracts/vault-sync/pinned/README.md." >&2
fi
cp -f "$PINNED_SYNC" "$UI_PUBLIC/aegis_vault_sync.wasm"
# The link-drop contract is pinned for the same reason (contracts/link-drop/pinned/README.md).
PINNED_LINK="$ROOT/contracts/link-drop/pinned/aegis_link_drop.wasm"
if ! cmp -s "$OUT/aegis_link_drop.wasm" "$PINNED_LINK"; then
  echo "warning: the fresh link-drop build differs from the pinned release contract; staging the PINNED one." >&2
fi
cp -f "$PINNED_LINK" "$UI_PUBLIC/aegis_link_drop.wasm"

if command -v wasm-bindgen >/dev/null 2>&1; then
  wasm-bindgen --target web --out-dir "$UI_PUBLIC/browser-wasm" \
    "$OUT/aegis_browser_wasm.wasm"
else
  echo "warning: wasm-bindgen not on PATH — browser mode will fail until installed" >&2
  echo "  cargo install wasm-bindgen-cli --version 0.2.126 --locked" >&2
fi

# Write blake3 + base58 of WASM for Freenet registration / VaultSync instance ids.
# The hash files record the path they are given, so it is relative to the repository.
cargo run -q -p aegis-wasm-hash -- \
  ui/public/aegis_vault_delegate.wasm \
  > "$UI_PUBLIC/aegis_vault_delegate.hash.json"
cargo run -q -p aegis-wasm-hash -- \
  ui/public/aegis_vault_sync.wasm \
  > "$UI_PUBLIC/aegis_vault_sync.hash.json"
cargo run -q -p aegis-wasm-hash -- \
  ui/public/aegis_link_drop.wasm \
  > "$UI_PUBLIC/aegis_link_drop.hash.json"

# Delegate history manifest (D20): older delegates the UI may find a vault in.
cp -f "$ROOT/delegates/vault-delegate/history.json" \
  "$UI_PUBLIC/aegis_vault_delegate.history.json"
# VaultSync history (D24): earlier sync contracts the UI also reads and updates.
cp -f "$ROOT/contracts/vault-sync/history.json" \
  "$UI_PUBLIC/aegis_vault_sync.history.json"

echo "==> Staged:"
ls -la "$UI_PUBLIC"/*.wasm "$UI_PUBLIC"/*.hash.json "$UI_PUBLIC"/*.history.json 2>/dev/null || true
ls -la "$UI_PUBLIC/browser-wasm" 2>/dev/null || true
echo "Done."
echo "  Browser (default):  cd ui && npm run dev   →  http://localhost:5173/"
echo "  Freenet:            freenet local + ?mode=freenet&register=1"
