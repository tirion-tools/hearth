#!/usr/bin/env bash
set -euo pipefail

# Build a Debian/Ubuntu .deb package for Tirion Hearth:
#   hearth-desktop, hearth-guard, hearth-vault, hearth-radar
#
# Usage:
#   ./packaging/linux/build-deb.sh <version> <bin-dir> [out-dir]

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <version> <bin-dir> [out-dir]" >&2
  exit 1
fi

VERSION="${1#v}"
BIN_DIR="$2"
OUT_DIR="${3:-.}"

DESKTOP_BIN="$BIN_DIR/hearth-desktop"
GUARD_BIN="$BIN_DIR/hearth-guard"
VAULT_BIN="$BIN_DIR/hearth-vault"
RADAR_BIN="$BIN_DIR/hearth-radar"

for b in "$DESKTOP_BIN" "$GUARD_BIN" "$VAULT_BIN" "$RADAR_BIN"; do
  if [ ! -f "$b" ]; then
    echo "missing required binary: $b" >&2
    exit 1
  fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

PKG_ROOT="$STAGE/hearth_${VERSION}_amd64"
mkdir -p \
  "$PKG_ROOT/DEBIAN" \
  "$PKG_ROOT/usr/bin" \
  "$PKG_ROOT/usr/lib/systemd/user" \
  "$PKG_ROOT/usr/share/applications" \
  "$PKG_ROOT/usr/share/icons/hicolor/scalable/apps" \
  "$PKG_ROOT/usr/share/doc/hearth"

install -m 0755 "$DESKTOP_BIN" "$PKG_ROOT/usr/bin/hearth-desktop"
install -m 0755 "$GUARD_BIN" "$PKG_ROOT/usr/bin/hearth-guard"
install -m 0755 "$VAULT_BIN" "$PKG_ROOT/usr/bin/hearth-vault"
install -m 0755 "$RADAR_BIN" "$PKG_ROOT/usr/bin/hearth-radar"
install -m 0644 "$REPO_ROOT/assets/icon-badge.svg" "$PKG_ROOT/usr/share/icons/hicolor/scalable/apps/tirion-hearth.svg"

cat > "$PKG_ROOT/usr/lib/systemd/user/hearth-guard.service" <<'EOF'
[Unit]
Description=Tirion Hearth Clipboard Guard (offline ClickFix & copy-paste malware protection)
Documentation=https://tirion.tools/hearth
PartOf=graphical-session.target
After=graphical-session.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/bin/hearth-guard run
Restart=always
RestartSec=1
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
MemoryMax=64M

[Install]
WantedBy=graphical-session.target
EOF
chmod 0644 "$PKG_ROOT/usr/lib/systemd/user/hearth-guard.service"

cat > "$PKG_ROOT/usr/lib/systemd/user/hearth-vault.service" <<'EOF'
[Unit]
Description=Tirion Hearth Password Vault & Remote-Access Scam Guard
Documentation=https://tirion.tools/hearth
PartOf=graphical-session.target
After=graphical-session.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/usr/bin/hearth-vault watch
Restart=always
RestartSec=1
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=%h/.config/hearth
PrivateTmp=yes
MemoryMax=96M

[Install]
WantedBy=graphical-session.target
EOF
chmod 0644 "$PKG_ROOT/usr/lib/systemd/user/hearth-vault.service"

cat > "$PKG_ROOT/usr/lib/systemd/user/hearth-radar.service" <<'EOF'
[Unit]
Description=Tirion Hearth Home Device & Urgent Patch Radar (signed feed refresh)
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/hearth-radar update-feed
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=%h/.config/hearth
PrivateTmp=yes
MemoryMax=64M
EOF
chmod 0644 "$PKG_ROOT/usr/lib/systemd/user/hearth-radar.service"

cat > "$PKG_ROOT/usr/lib/systemd/user/hearth-radar.timer" <<'EOF'
[Unit]
Description=Refresh Tirion Hearth signed home-device security advisories every 6 hours

[Timer]
OnBootSec=10m
OnUnitActiveSec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF
chmod 0644 "$PKG_ROOT/usr/lib/systemd/user/hearth-radar.timer"

cat > "$PKG_ROOT/usr/share/applications/tirion-hearth.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Tirion Hearth
Comment=Calm protection for your browser, saved passwords, and home devices
Exec=/usr/bin/hearth-desktop
Icon=tirion-hearth
Terminal=false
Categories=Utility;Security;
EOF
chmod 0644 "$PKG_ROOT/usr/share/applications/tirion-hearth.desktop"

cp "$REPO_ROOT/LICENSE" "$PKG_ROOT/usr/share/doc/hearth/copyright"

INSTALLED_KB="$(du -sk "$PKG_ROOT/usr" | awk '{print $1}')"

cat > "$PKG_ROOT/DEBIAN/control" <<EOF
Package: tirion-hearth
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_KB}
Maintainer: Tirion <https://tirion.tools>
Homepage: https://tirion.tools/hearth
Depends: libc6
Description: Tirion Hearth — calm protection for your browser, passwords, and home devices
 Offline clipboard guard, infostealer canary vault, remote-access scam interrupter,
 home Wi-Fi/router/mobile patch radar, and calm desktop dashboard. Zero telemetry.
EOF

cat > "$PKG_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  echo "Tirion Hearth installed (/usr/bin/hearth-desktop, hearth-guard, hearth-vault, hearth-radar)."
  echo "Enable background protection for your user:"
  echo "  systemctl --user daemon-reload"
  echo "  systemctl --user enable --now hearth-guard.service hearth-vault.service hearth-radar.timer"
  echo "Open the dashboard from your app menu or run: hearth-desktop"
fi
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/postinst"

cat > "$PKG_ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if [ -n "${SUDO_USER:-}" ] && command -v su >/dev/null 2>&1; then
    su - "$SUDO_USER" -c 'systemctl --user disable --now hearth-guard.service hearth-vault.service hearth-radar.timer >/dev/null 2>&1 || true' || true
  fi
fi
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/prerm"

mkdir -p "$OUT_DIR"
OUT_DEB="$OUT_DIR/hearth_${VERSION}_amd64.deb"
dpkg-deb --build --root-owner-group "$PKG_ROOT" "$OUT_DEB"
echo "Built $OUT_DEB"
