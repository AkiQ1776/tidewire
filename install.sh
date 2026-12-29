#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Install sshark for the current user (~/.local). Use --uninstall to remove it.
set -e
SHARE="$HOME/.local/share/sshark"; BIN="$HOME/.local/bin/sshark"
DESK="$HOME/.local/share/applications/sshark.desktop"
if [ "$1" = "--uninstall" ]; then
    nmcli connection delete sshark >/dev/null 2>&1 || true
    rm -rf "$SHARE" "$BIN" "$DESK"
    echo "Removed. Your key and settings are still in ~/.config/sshark (delete it yourself if you want)."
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
# Upgrade from the old name (sharkwg): key and settings move over once; the old tunnel and launcher go.
for d in .config .cache; do
    if [ -d "$HOME/$d/sharkwg" ] && [ ! -e "$HOME/$d/sshark" ]; then mv "$HOME/$d/sharkwg" "$HOME/$d/sshark"; fi
done
nmcli connection delete sharkwg >/dev/null 2>&1 || true
rm -rf "$HOME/.local/share/sharkwg" "$HOME/.local/bin/sharkwg" "$HOME/.local/share/applications/sharkwg.desktop"
mkdir -p "$SHARE" "$(dirname "$BIN")" "$(dirname "$DESK")"
cp "$(dirname "$0")/sshark.py" "$(dirname "$0")/sshark.svg" "$SHARE/"
printf '#!/bin/sh\nexec %s %s/sshark.py "$@"\n' "$PY" "$SHARE" > "$BIN"; chmod +x "$BIN"
cat > "$DESK" <<EOF
[Desktop Entry]
Type=Application
Name=SShark
Comment=Unofficial Surfshark WireGuard client
Exec=$BIN
Icon=$SHARE/sshark.svg
Categories=Network;
StartupWMClass=sshark
EOF
echo "Installed: run 'sshark' or find it in your app menu."
[ -f "$HOME/.config/sshark/private.key" ] || echo "Next: save your Surfshark WireGuard private key to ~/.config/sshark/private.key (see README)."
