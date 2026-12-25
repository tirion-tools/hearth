#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT/browser-extension/wasm"
mkdir -p "$OUT_DIR"

echo "Building hearth-wasm-browser (wasm32-unknown-unknown, release)..."
cargo build \
  --manifest-path "$ROOT/crates/hearth-wasm-browser/Cargo.toml" \
  --target wasm32-unknown-unknown \
  --release

WASM_SRC="$ROOT/crates/hearth-wasm-browser/target/wasm32-unknown-unknown/release/hearth_wasm_browser.wasm"
cp "$WASM_SRC" "$OUT_DIR/hearth_wasm_browser.wasm"

ls -lh "$OUT_DIR/hearth_wasm_browser.wasm"
echo "Done: $OUT_DIR/hearth_wasm_browser.wasm"
