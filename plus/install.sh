#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Installs Tidewire for the current user. --uninstall removes it (and the root helper, if present).
# An install of the older names (SShark Plus, SharkWG Plus) is moved over.
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
SHARE="$HOME/.local/share/tidewire/app"
BIN="$HOME/.local/bin/tidewire"
DESK="$HOME/.local/share/applications/tidewire.desktop"

if [ "$1" = "--uninstall" ]; then
    [ ! -x "$BIN" ] || ! grep -q '"match_location": true' "$HOME/.config/tidewire/config.json" 2>/dev/null || "$BIN" location off ||
        { echo "Browser location couldn't be turned off, so nothing was removed."; exit 1; }
    [ ! -x "$BIN" ] || "$BIN" down || { echo "Couldn't disconnect, so nothing was removed."; exit 1; }
    for f in tidewire-helper sshark-helper sharkwg-helper; do
        [ -e "/usr/local/libexec/$f" ] || continue
        pkexec sh -c 'for n in tidewire sshark sharkwg; do
                nft delete table inet $n 2>/dev/null; nft delete table ip ${n}_nat 2>/dev/null
            done
            rm -f /usr/local/libexec/tidewire-helper /usr/local/libexec/sshark-helper /usr/local/libexec/sharkwg-helper
            cd /usr/share/polkit-1/actions && rm -f io.github.akiq1776.tidewire.helper.policy \
                io.github.sshark.helper.policy io.github.sharkwg.helper.policy'
        break
    done
    rm -rf "$SHARE" "$BIN" "$DESK" "$HOME/.config/autostart/tidewire.desktop"
    echo "Removed. Your settings stay in ~/.config/tidewire (delete it to wipe the key)."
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

# Never pull the files away from under a running older version.
if nmcli -t -f NAME connection show --active 2>/dev/null | grep -qxE 'shkp|shkphop|shkpovpn|shkpike'; then
    echo "SShark Plus is still connected. Disconnect it, quit it from its tray icon, then run this again."
    exit 1
fi
# Settings, keys, history and cache of the older names move over (nothing is overwritten).
"$PY" "$DIR/tidewire.py" help >/dev/null

mkdir -p "$SHARE" "$(dirname "$BIN")" "$(dirname "$DESK")"
install -m755 "$DIR/tidewire.py" "$SHARE/tidewire.py"
install -m755 "$DIR/tidewire-helper" "$SHARE/tidewire-helper"
install -m644 "$DIR/io.github.akiq1776.tidewire.helper.policy" "$SHARE/io.github.akiq1776.tidewire.helper.policy"
install -m644 "$DIR/map.json.gz" "$SHARE/map.json.gz"
install -m644 "$DIR/tidewire.svg" "$SHARE/tidewire.svg"
printf '#!/bin/sh\nexec %s %s "$@"\n' "$PY" "$SHARE/tidewire.py" > "$BIN"; chmod 755 "$BIN"
cat > "$DESK" <<EOF
[Desktop Entry]
Type=Application
Name=Tidewire
Comment=Unofficial client for Surfshark (WireGuard, OpenVPN, IKEv2)
Exec=$BIN
Icon=$SHARE/tidewire.svg
Categories=Network;
StartupWMClass=tidewire
EOF

# The older program goes; its saved connections (all disconnected) too.
for c in shkp shkphop shkpovpn shkpike; do nmcli connection delete id "$c" >/dev/null 2>&1 || true; done
for old in sshark-plus sharkwg-plus; do
    rm -rf "$HOME/.local/bin/$old" "$HOME/.local/share/applications/$old.desktop" "$HOME/.local/share/$old/app"
    rmdir "$HOME/.local/share/$old" 2>/dev/null || true
done

KEY="$HOME/.config/tidewire/private.key"
if [ ! -s "$KEY" ]; then
    mkdir -p "$(dirname "$KEY")"
    for old in tidewire-lite sshark sharkwg; do
        [ -s "$HOME/.config/$old/private.key" ] && install -m600 "$HOME/.config/$old/private.key" "$KEY" && break
    done
fi
[ -s "$KEY" ] || echo "Next: save your Surfshark WireGuard private key to $KEY (chmod 600)."
echo "Installed. Recommended (kill switch, IPv6 block, app bypass): Settings → Install root helper."
