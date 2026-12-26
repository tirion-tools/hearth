#!/usr/bin/env bash
# Package clean, validator-ready browser store archives for:
#   1. Chrome Web Store & Microsoft Edge Add-ons (MV3 service_worker manifest)
#   2. Firefox Add-ons / AMO (MV3 background.scripts + gecko manifest)
#   3. Firefox AMO reproducible source-code archive (required by Mozilla for bundled Wasm)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT_DIR="$ROOT/browser-extension"
OUT_DIR="$ROOT/dist/stores"

VERSION="$(python3 -c "import json; print(json.load(open('$EXT_DIR/manifest.json'))['version'])")"
echo "Packaging Tirion Hearth Browser Shield v$VERSION for browser stores..."

# 1. Ensure Wasm is freshly built and all JS + PCI compatibility tests pass
"$EXT_DIR/build.sh"
node "$EXT_DIR/test-wasm.mjs"
node "$EXT_DIR/test-sentinel.mjs"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

STAGE_CHROME="$(mktemp -d)"
STAGE_FIREFOX="$(mktemp -d)"
STAGE_AMO_SRC="$(mktemp -d)"
trap 'rm -rf "$STAGE_CHROME" "$STAGE_FIREFOX" "$STAGE_AMO_SRC"' EXIT

copy_extension_runtime() {
  local dest="$1"
  cp "$EXT_DIR/background.js" "$dest/"
  cp "$EXT_DIR/content-bridge.js" "$dest/"
  cp "$EXT_DIR/content-main.js" "$dest/"
  cp "$EXT_DIR/wasm-bridge.js" "$dest/"
  cp "$EXT_DIR/popup.html" "$dest/"
  cp "$EXT_DIR/popup.js" "$dest/"
  cp "$ROOT/LICENSE" "$dest/LICENSE"
  mkdir -p "$dest/icons" "$dest/wasm"
  cp "$EXT_DIR/icons/"*.png "$dest/icons/"
  cp "$EXT_DIR/wasm/hearth_wasm_browser.wasm" "$dest/wasm/"
}

# 2. Chrome Web Store / Microsoft Edge Add-ons bundle (strip Firefox-only keys)
copy_extension_runtime "$STAGE_CHROME"
python3 - <<PY
import json
m = json.load(open("$EXT_DIR/manifest.json"))
m["background"].pop("scripts", None)
m.pop("browser_specific_settings", None)
# Strip em-dash from display name/title for clean store listing
m["name"] = "Tirion Hearth: Browser Shield"
m["action"]["default_title"] = "Tirion Hearth: Protection is on"
with open("$STAGE_CHROME/manifest.json", "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
    f.write("\n")
PY
(cd "$STAGE_CHROME" && zip -qr "$OUT_DIR/hearth-browser-shield-chrome-edge-v${VERSION}.zip" .)

# 3. Firefox Add-ons (AMO) bundle (strip Chrome-only service_worker, declare zero data collection)
copy_extension_runtime "$STAGE_FIREFOX"
python3 - <<PY
import json
m = json.load(open("$EXT_DIR/manifest.json"))
m["background"].pop("service_worker", None)
m["name"] = "Tirion Hearth: Browser Shield"
m["action"]["default_title"] = "Tirion Hearth: Protection is on"
m.setdefault("browser_specific_settings", {}).setdefault("gecko", {})["data_collection_permissions"] = {
    "required": ["none"]
}
with open("$STAGE_FIREFOX/manifest.json", "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
    f.write("\n")
PY
(cd "$STAGE_FIREFOX" && zip -qr "$OUT_DIR/hearth-browser-shield-firefox-amo-v${VERSION}.zip" .)

# 4. Firefox AMO reproducible source archive (required because of hearth_wasm_browser.wasm)
SRC_ROOT="$STAGE_AMO_SRC/hearth-browser-shield-v${VERSION}-source"
mkdir -p "$SRC_ROOT/crates" "$SRC_ROOT/browser-extension"
cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$ROOT/LICENSE" "$SRC_ROOT/"
cp -R "$ROOT/crates/hearth-intel" "$SRC_ROOT/crates/"
cp -R "$ROOT/crates/hearth-wasm-browser" "$SRC_ROOT/crates/"
rm -rf "$SRC_ROOT/crates/hearth-wasm-browser/target"
cp "$EXT_DIR/"*.js "$EXT_DIR/"*.html "$EXT_DIR/"*.json "$EXT_DIR/"*.sh "$EXT_DIR/"*.mjs "$EXT_DIR/README.md" "$SRC_ROOT/browser-extension/"
cp -R "$EXT_DIR/icons" "$SRC_ROOT/browser-extension/"

cat > "$SRC_ROOT/BUILD_FOR_AMO.md" <<'EOF'
# Reproducible Build Instructions for Mozilla AMO Reviewers

Tirion Hearth Browser Shield uses zero npm, webpack, or JavaScript bundlers.
All JavaScript files (`background.js`, `content-bridge.js`, `content-main.js`,
`wasm-bridge.js`, `popup.js`) are shipped verbatim and unminified.

The single compiled file is `wasm/hearth_wasm_browser.wasm`, compiled from the
pure-Rust crate `crates/hearth-wasm-browser` (which wraps `crates/hearth-intel`).

## Prerequisites
- Stable Rust toolchain (1.88+) with the `wasm32-unknown-unknown` target:
  ```bash
  rustup target add wasm32-unknown-unknown
  ```

## Build Command
From the root of this extracted source archive:
```bash
./browser-extension/build.sh
```
This compiles `crates/hearth-wasm-browser` in release mode for `wasm32-unknown-unknown`
and copies the output to `browser-extension/wasm/hearth_wasm_browser.wasm`.

## Verification Tests (Optional, Node.js 20+)
```bash
node browser-extension/test-wasm.mjs
node browser-extension/test-sentinel.mjs
```
EOF

(cd "$STAGE_AMO_SRC" && tar -czf "$OUT_DIR/hearth-browser-shield-firefox-amo-source-v${VERSION}.tar.gz" "hearth-browser-shield-v${VERSION}-source")

# 5. SHA-256 checksums
(cd "$OUT_DIR" && sha256sum hearth-browser-shield-* > SHA256SUMS.txt)

echo ""
echo "Store packages ready in $OUT_DIR:"
ls -lh "$OUT_DIR"
