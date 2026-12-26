#!/usr/bin/env bash
# Package Tirion Hearth for macOS (Apple Silicon / Intel / Universal) with LaunchAgents and install/uninstall scripts.
# Usage: ./packaging/macos/build-macos.sh <version> <bin_dir> <out_dir> [arch_label]
set -euo pipefail

VER="${1:?usage: build-macos.sh <version> <bin_dir> <out_dir> [arch_label]}"
BIN_DIR="${2:?usage: build-macos.sh <version> <bin_dir> <out_dir> [arch_label]}"
OUT_DIR="${3:?usage: build-macos.sh <version> <bin_dir> <out_dir> [arch_label]}"
ARCH_LABEL="${4:-universal}"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

PKG_ROOT="$STAGE/hearth-v${VER}-macos-${ARCH_LABEL}"
mkdir -p "$PKG_ROOT/bin" "$PKG_ROOT/LaunchAgents" "$OUT_DIR"

for bin in hearth-desktop hearth-guard hearth-vault hearth-radar; do
  if [[ ! -f "$BIN_DIR/$bin" ]]; then
    echo "missing binary: $BIN_DIR/$bin" >&2
    exit 1
  fi
  install -m 0755 "$BIN_DIR/$bin" "$PKG_ROOT/bin/$bin"
done

cat > "$PKG_ROOT/LaunchAgents/tools.tirion.hearth-guard.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>tools.tirion.hearth-guard</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/hearth-guard</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF

cat > "$PKG_ROOT/LaunchAgents/tools.tirion.hearth-vault.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>tools.tirion.hearth-vault</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/hearth-vault</string>
    <string>watch</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF

cat > "$PKG_ROOT/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${HEARTH_PREFIX:-/usr/local/bin}"
AGENTS_DIR="$HOME/Library/LaunchAgents"

echo "Installing Tirion Hearth binaries to $PREFIX ..."
if [[ -w "$PREFIX" ]]; then
  for b in hearth-desktop hearth-guard hearth-vault hearth-radar; do
    install -m 0755 "$HERE/bin/$b" "$PREFIX/$b"
  done
else
  sudo mkdir -p "$PREFIX"
  for b in hearth-desktop hearth-guard hearth-vault hearth-radar; do
    sudo install -m 0755 "$HERE/bin/$b" "$PREFIX/$b"
  done
fi

mkdir -p "$AGENTS_DIR"
for plist in tools.tirion.hearth-guard.plist tools.tirion.hearth-vault.plist; do
  sed "s|/usr/local/bin|$PREFIX|g" "$HERE/LaunchAgents/$plist" > "$AGENTS_DIR/$plist"
  chmod 0644 "$AGENTS_DIR/$plist"
  launchctl unload "$AGENTS_DIR/$plist" 2>/dev/null || true
  launchctl load "$AGENTS_DIR/$plist"
done

echo "Tirion Hearth installed and background shields started."
echo "Run 'hearth-desktop' to open the local status dashboard."
EOF
chmod 0755 "$PKG_ROOT/install.sh"

cat > "$PKG_ROOT/uninstall.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
PREFIX="${HEARTH_PREFIX:-/usr/local/bin}"
AGENTS_DIR="$HOME/Library/LaunchAgents"

for plist in tools.tirion.hearth-guard.plist tools.tirion.hearth-vault.plist; do
  if [[ -f "$AGENTS_DIR/$plist" ]]; then
    launchctl unload "$AGENTS_DIR/$plist" 2>/dev/null || true
    rm -f "$AGENTS_DIR/$plist"
  fi
done

for b in hearth-desktop hearth-guard hearth-vault hearth-radar; do
  if [[ -f "$PREFIX/$b" ]]; then
    if [[ -w "$PREFIX" ]]; then
      rm -f "$PREFIX/$b"
    else
      sudo rm -f "$PREFIX/$b"
    fi
  fi
done
echo "Tirion Hearth uninstalled."
EOF
chmod 0755 "$PKG_ROOT/uninstall.sh"

OUT_TAR="$OUT_DIR/hearth-v${VER}-macos-${ARCH_LABEL}.tar.gz"
tar -C "$STAGE" -czf "$OUT_TAR" "hearth-v${VER}-macos-${ARCH_LABEL}"
echo "Built $OUT_TAR"
