#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Install Tidewire Lite for the current user (~/.local). Use --uninstall to remove it.
# An install of the older names (SShark, SharkWG) is moved over.
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
SHARE="$HOME/.local/share/tidewire-lite"; BIN="$HOME/.local/bin/tidewire-lite"
DESK="$HOME/.local/share/applications/tidewire-lite.desktop"
if [ "$1" = "--uninstall" ]; then
    nmcli connection delete tidewire-lite >/dev/null 2>&1 || true
    rm -rf "$SHARE" "$BIN" "$DESK"
    echo "Removed. Your key and settings are still in ~/.config/tidewire-lite (delete it yourself if you want)."
    exit 0
fi
PY=""
for p in "$(command -v python3)" /usr/bin/python3; do
    [ -x "$p" ] && "$p" -c "import PySide6" 2>/dev/null && { PY="$p"; break; }
done
if [ -z "$PY" ] || ! command -v nmcli >/dev/null; then
    echo "PySide6 and NetworkManager are required. Install the packages, then run this again:"
    echo "  Arch:          sudo pacman -S --needed networkmanager pyside6 qt6-svg curl iputils"
    echo "  Debian/Ubuntu: sudo apt install network-manager python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore python3-pyside6.qtnetwork qt6-svg-plugins curl iputils-ping"
    echo "  Fedora:        sudo dnf install NetworkManager python3-pyside6 qt6-qtsvg curl iputils"
    exit 1
fi
# Never pull the files away from under a running older version.
if nmcli -t -f NAME connection show --active 2>/dev/null | grep -qxE 'sshark|sharkwg'; then
    echo "SShark is still connected. Disconnect it, quit it from its tray icon, then run this again."
    exit 1
fi
# Settings, key and cache of the older names move over (nothing is overwritten).
"$PY" "$DIR/tidewire_lite.py" help >/dev/null

mkdir -p "$SHARE" "$(dirname "$BIN")" "$(dirname "$DESK")"
cp "$DIR/tidewire_lite.py" "$DIR/tidewire.svg" "$SHARE/"
printf '#!/bin/sh\nexec %s %s/tidewire_lite.py "$@"\n' "$PY" "$SHARE" > "$BIN"; chmod +x "$BIN"
cat > "$DESK" <<EOF
[Desktop Entry]
Type=Application
Name=Tidewire Lite
Comment=Unofficial WireGuard client for Surfshark
Exec=$BIN
Icon=$SHARE/tidewire.svg
Categories=Network;
StartupWMClass=tidewire-lite
EOF

# The older program goes.
for old in sshark sharkwg; do
    nmcli connection delete id "$old" >/dev/null 2>&1 || true
    rm -rf "$HOME/.local/bin/$old" "$HOME/.local/share/applications/$old.desktop" \
        "$HOME/.local/share/$old/$old.py" "$HOME/.local/share/$old/$old.svg" "$HOME/.local/share/$old/__pycache__"
    rmdir "$HOME/.local/share/$old" 2>/dev/null || true
done
echo "Installed: run 'tidewire-lite' or find it in your app menu."
[ -f "$HOME/.config/tidewire-lite/private.key" ] || echo "Next: save your Surfshark WireGuard private key to ~/.config/tidewire-lite/private.key (see README)."
