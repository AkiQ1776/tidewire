#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Installs sshark-plus for the current user. --uninstall removes it (and the root helper, if present).
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
SHARE="$HOME/.local/share/sshark-plus/app"
BIN="$HOME/.local/bin/sshark-plus"
DESK="$HOME/.local/share/applications/sshark-plus.desktop"

if [ "$1" = "--uninstall" ]; then
    "$BIN" down 2>/dev/null || true
    if [ -e /usr/local/libexec/sshark-helper ] || [ -e /usr/local/libexec/sharkwg-helper ]; then
        pkexec sh -c 'nft delete table inet sshark 2>/dev/null; nft delete table ip sshark_nat 2>/dev/null;
            nft delete table inet sharkwg 2>/dev/null; nft delete table ip sharkwg_nat 2>/dev/null;
            rm -f /usr/local/libexec/sshark-helper /usr/share/polkit-1/actions/io.github.sshark.helper.policy \
                /usr/local/libexec/sharkwg-helper /usr/share/polkit-1/actions/io.github.sharkwg.helper.policy'
    fi
    rm -rf "$SHARE" "$BIN" "$DESK" "$HOME/.config/autostart/sshark-plus.desktop"
    echo "Removed. Your settings stay in ~/.config/sshark-plus (delete it to wipe the key)."
    exit 0
fi

PY=""
for p in "$(command -v python3)" /usr/bin/python3; do
    [ -x "$p" ] && "$p" -c 'import PySide6' 2>/dev/null && { PY=$p; break; }
done
if [ -z "$PY" ] || ! command -v nmcli >/dev/null; then
    echo "PySide6 and NetworkManager are required. Install the packages, then run this again:"
    echo "  Arch:          sudo pacman -S --needed networkmanager pyside6 qt6-svg curl iputils nftables libnotify xdg-utils"
    echo "  Debian/Ubuntu: sudo apt install network-manager python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore python3-pyside6.qtnetwork qt6-svg-plugins curl iputils-ping nftables libnotify-bin xdg-utils"
    echo "  Fedora:        sudo dnf install NetworkManager python3-pyside6 qt6-qtsvg curl iputils nftables libnotify xdg-utils"
    exit 1
fi

# Upgrade from the old name (sharkwg-plus): settings, cache and history move over once.
for d in .config .cache .local/share; do
    if [ -d "$HOME/$d/sharkwg-plus" ] && [ ! -e "$HOME/$d/sshark-plus" ]; then mv "$HOME/$d/sharkwg-plus" "$HOME/$d/sshark-plus"; fi
done
rm -f "$HOME/.local/bin/sharkwg-plus" "$HOME/.local/share/applications/sharkwg-plus.desktop" \
    "$SHARE/sharkwg_plus.py" "$SHARE/sharkwg-helper" "$SHARE/io.github.sharkwg.helper.policy" "$SHARE/sharkwg.svg"
OLDAUTO="$HOME/.config/autostart/sharkwg-plus.desktop"
if [ -f "$OLDAUTO" ]; then sed 's/sharkwg/sshark/g' "$OLDAUTO" > "$HOME/.config/autostart/sshark-plus.desktop"; rm -f "$OLDAUTO"; fi

mkdir -p "$SHARE" "$(dirname "$BIN")" "$(dirname "$DESK")"
install -m755 "$DIR/sshark_plus.py" "$SHARE/sshark_plus.py"
install -m755 "$DIR/sshark-helper" "$SHARE/sshark-helper"
install -m644 "$DIR/io.github.sshark.helper.policy" "$SHARE/io.github.sshark.helper.policy"
install -m644 "$DIR/map.json.gz" "$SHARE/map.json.gz"
install -m644 "$DIR/sshark.svg" "$SHARE/sshark.svg"
printf '#!/bin/sh\nexec %s %s "$@"\n' "$PY" "$SHARE/sshark_plus.py" > "$BIN"; chmod 755 "$BIN"
cat > "$DESK" <<EOF
[Desktop Entry]
Type=Application
Name=SShark Plus
Comment=Unofficial Surfshark client (WireGuard, OpenVPN, IKEv2)
Exec=$BIN
Icon=$SHARE/sshark.svg
Categories=Network;
EOF

KEY="$HOME/.config/sshark-plus/private.key"
if [ ! -s "$KEY" ]; then
    mkdir -p "$(dirname "$KEY")"
    for old in "$HOME/.config/sshark/private.key" "$HOME/.config/sharkwg/private.key"; do [ -s "$old" ] && install -m600 "$old" "$KEY" && break; done
fi
[ -s "$KEY" ] || echo "Next: save your Surfshark WireGuard private key to $KEY (chmod 600)."
echo "Installed. Optional (kill switch, Invisible on LAN, app bypass): Settings → Install root helper."
