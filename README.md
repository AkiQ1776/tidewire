# Tidewire

Unofficial Surfshark client for Linux, using NetworkManager. Not affiliated with or endorsed by Surfshark. Beta.

<p align="center">
  <img src="docs/home.png" width="300" alt="Home screen">
  <img src="docs/locations.png" width="300" alt="Server list">
</p>

## Features

- WireGuard, OpenVPN and IKEv2, with automatic fallback
- Server search, favorites, live ping and load, and a map
- Browser location: your browser's time zone and location match the VPN server
- Kill switch, ad-blocking DNS, Invisible on LAN
- Split tunneling for apps and websites
- MultiHop, rotating IP, dedicated IP, auto-connect, leak check

<img src="docs/map.png" width="700" alt="Server map">

<img src="docs/browser.png" width="460" alt="Browser location window">

<img src="docs/settings.png" width="300" alt="Settings">

There's also Tidewire Lite, which only does WireGuard and has no kill switch.

## Install

You need a Surfshark subscription, NetworkManager and PySide6. Ubuntu 24.04 doesn't package PySide6, 25.04 and Debian 13 do.

```sh
# Arch
sudo pacman -S --needed git networkmanager pyside6 qt6-svg curl iputils nftables libnotify xdg-utils

# Debian / Ubuntu
sudo apt install git network-manager python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore python3-pyside6.qtnetwork qt6-svg-plugins curl iputils-ping nftables libnotify-bin xdg-utils

# Fedora
sudo dnf install git NetworkManager python3-pyside6 qt6-qtsvg curl iputils nftables libnotify xdg-utils
```

For OpenVPN also install `networkmanager-openvpn` (Arch), `network-manager-openvpn` (Debian/Ubuntu) or `NetworkManager-openvpn` (Fedora).

```sh
git clone https://github.com/AkiQ1776/tidewire
cd tidewire/plus
./install.sh
```

For Lite, run `./install.sh` in the `tidewire` folder instead.

If you used SShark or SharkWG before, disconnect and quit it first. The installer moves your key and settings over. Install the root helper again afterwards.

## Setup

1. On [my.surfshark.com](https://my.surfshark.com/vpn/manual-setup), go to Manual setup → Router / Other device → WireGuard and create a key pair.
2. Run this and paste the private key (it's only shown once):

   ```sh
   mkdir -p ~/.config/tidewire
   bash -c 'umask 077; read -rsp "Private key: " k; echo "$k" > ~/.config/tidewire/private.key'
   ```

   For Lite, use `~/.config/tidewire-lite/`.
3. For OpenVPN, IKEv2 or NoBorders, copy the service credentials from the same website into Settings. These are different from your email and password.
4. Click "Install / update root helper" in Settings. The kill switch, IPv6 blocking, Invisible on LAN and per-app split tunneling need it.
5. Quit the official Surfshark app.

## Usage

Click the big button or pick a location. In a terminal:

```
tidewire up [city or country]
tidewire down
tidewire status
tidewire log         # why the last sessions ended
tidewire unblock     # get the internet back
```

If the kill switch leaves you without internet, click "Unblock internet" or run `tidewire unblock`. A restart also clears it.

For a Surfshark dedicated IP, download its WireGuard config and add it under ⋮ → Add dedicated IP.

### Browser location

Websites can ask your browser for your location and read its time zone, even on a VPN. Turn this on from the button on the home screen, then close and reopen the browser. "Test" opens a local page that shows what websites see.

| Browser | Time zone | Location |
|---|---|---|
| Firefox | VPN server's | VPN server's |
| LibreWolf | hidden by LibreWolf | VPN server's |
| Brave, Chrome, Chromium, Edge, Vivaldi | VPN server's | hidden |
| Flatpak Chromium browsers | VPN server's | **not hidden**, choose Block when asked |

Reopen the browser after changing servers. Brave's "Relaunch" isn't enough, close it fully. Your language doesn't change, and sites you're signed in to may still know where you are. The Firefox snap and most Flatpaks are untested.

### Root helper

The helper runs as root and changes firewall rules. Before it's installed, the app shows two SHA-256 fingerprints. Compare them with [RELEASE_NOTES.md](RELEASE_NOTES.md), or check a fresh download:

```sh
sha256sum plus/tidewire-helper plus/io.github.akiq1776.tidewire.helper.policy
```

This won't help if malware is already running under your account.

You need your password for anything that lowers protection: disconnecting or pausing with the kill switch on, turning it or Invisible on LAN off, unblocking the internet, or adding a bypass while protected. Connecting never asks.

## Known limits

Nobody outside the project has tested this for leaks. It also uses Surfshark services that aren't documented for other apps, so it could stop working at any time.

IPv6:

- The VPN only carries IPv4. Tidewire blocks other IPv6 while connected, but **only with the root helper installed**. Without it, IPv6 goes around the VPN and shows your real address.
- Lite sends IPv6 into the tunnel, where it's dropped. This doesn't cover your local network.
- With IKEv2 and the kill switch off, the IPv6 block can be lifted without a password.

Kill switch:

- Off by default, and it needs the root helper. It's meant for accidental drops.
- It ends when you restart the PC, until the app connects again.
- It can't stop malware running under your account.
- Bridged virtual machines usually aren't covered. Containers and NAT ones are.
- System services can still reach the VPN server's address.
- With "Allow LAN" on (the default) your local network stays reachable, and with "Ping outside the VPN" on, pings get through.
- In "Only these go through the VPN" mode (experimental), only the listed apps and sites are blocked if the VPN drops, and DNS uses your normal connection.

Other:

- Ad blocking uses Mullvad's DNS, then AdGuard's, then plain Surfshark DNS. Encrypted DNS needs `systemd-resolved`.
- The app contacts 1.1.1.1, 8.8.8.8 and 9.9.9.9 to check the connection, Surfshark for your public IP, `ipinfo.io` for the leak check and Cloudflare for speed tests.
- IKEv2, OpenVPN and NoBorders haven't been used much.
- Translations are incomplete.

## Uninstall

```sh
cd tidewire/plus && ./install.sh --uninstall   # Tidewire and the root helper
cd tidewire && ./install.sh --uninstall        # Lite
```

Your key and settings stay in `~/.config/tidewire`, `~/.cache/tidewire` and `~/.local/share/tidewire` (`~/.config/tidewire-lite` and `~/.cache/tidewire-lite` for Lite).

## Bugs

Open an [issue](https://github.com/AkiQ1776/tidewire/issues). Don't post your private key, password or IP address.

## Tests

```sh
python3 -m unittest discover -s tests -v
python3 tests/browser_check.py   # checks browser location in your installed browsers
```

If you change the helper or its policy, update the fingerprints in `plus/tidewire.py` and `RELEASE_NOTES.md`.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) and [THIRD_PARTY.md](THIRD_PARTY.md).
