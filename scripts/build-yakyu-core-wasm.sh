#!/usr/bin/env bash
set -euo pipefail

# Build `yakyu-core-wasm` into `apps/fluux/src/core-bridge/pkg/` using the exact
# wasm-bindgen + getrandom flags proven by `packages/sequoia-wasm`.
# Supports `CARGO_TARGET_DIR` override so CI / Docker builds can reuse a shared target cache.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

EXPECTED_WASM_BINDGEN_VERSION="0.2.130"
TARGET_TRIPLE="wasm32-unknown-unknown"
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
OUT_DIR="${YAKYU_CORE_WASM_OUT_DIR:-$REPO_ROOT/apps/fluux/src/core-bridge/pkg}"

if ! command -v cargo >/dev/null 2>&1; then
  echo "Error: cargo is required to build yakyu-core-wasm." >&2
  exit 1
fi

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "Error: wasm-bindgen CLI (version ${EXPECTED_WASM_BINDGEN_VERSION}) is not installed." >&2
  echo "Install it with:" >&2
  echo "  cargo install --locked wasm-bindgen-cli --version ${EXPECTED_WASM_BINDGEN_VERSION}" >&2
  exit 1
fi

INSTALLED_WASM_BINDGEN_VERSION="$(wasm-bindgen --version | awk '{print $2}')"
if [[ "$INSTALLED_WASM_BINDGEN_VERSION" != "$EXPECTED_WASM_BINDGEN_VERSION" ]]; then
  echo "Error: wasm-bindgen CLI version mismatch: found '${INSTALLED_WASM_BINDGEN_VERSION}', expected '=${EXPECTED_WASM_BINDGEN_VERSION}' (pinned in Cargo.toml)." >&2
  echo "Install the matching version with:" >&2
  echo "  cargo install --locked wasm-bindgen-cli --version ${EXPECTED_WASM_BINDGEN_VERSION}" >&2
  exit 1
fi

GETRANDOM_FLAG='--cfg getrandom_backend="wasm_js"'
if [[ -n "${RUSTFLAGS:-}" ]]; then
  if [[ "$RUSTFLAGS" != *'getrandom_backend="wasm_js"'* ]]; then
    export RUSTFLAGS="$RUSTFLAGS $GETRANDOM_FLAG"
  fi
else
  export RUSTFLAGS="$GETRANDOM_FLAG"
fi

echo "Building yakyu-core-wasm (${TARGET_TRIPLE}, release)..."
cargo build \
  --manifest-path "$REPO_ROOT/Cargo.toml" \
  --target "$TARGET_TRIPLE" \
  --release \
  -p yakyu-core-wasm

WASM_IN="$TARGET_DIR/$TARGET_TRIPLE/release/yakyu_core_wasm.wasm"
if [[ ! -f "$WASM_IN" ]]; then
  echo "Error: expected compiled WASM artifact at '$WASM_IN' but it was not found." >&2
  exit 1
fi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

echo "Generating web bindings into $OUT_DIR..."
wasm-bindgen \
  --target web \
  --out-dir "$OUT_DIR" \
  "$WASM_IN"

WASM_OUT="$OUT_DIR/yakyu_core_wasm_bg.wasm"
if command -v wasm-opt >/dev/null 2>&1 && [[ -f "$WASM_OUT" ]]; then
  echo "Optimizing $(basename "$WASM_OUT") with wasm-opt -Os..."
  if wasm-opt -Os "$WASM_OUT" -o "$WASM_OUT.opt"; then
    mv "$WASM_OUT.opt" "$WASM_OUT"
  else
    rm -f "$WASM_OUT.opt"
    echo "Warning: wasm-opt -Os failed; keeping unoptimized wasm-bindgen output." >&2
  fi
else
  echo "wasm-opt not found — skipping optional WASM size optimization."
fi

echo "Built yakyu-core-wasm web bundle in $OUT_DIR:"
ls -lh "$OUT_DIR"
