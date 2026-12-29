# Tidewire

A small, unofficial client for Surfshark on Linux.

**Not affiliated with or endorsed by Surfshark.** "Surfshark" is their trademark and is used here only to say which service this app connects to. This is a hobby project and a **beta**.

<p align="center">
  <img src="docs/home.png" width="300" alt="Home screen: connected to Tokyo, with speed, ping, map and recent servers">
  <img src="docs/locations.png" width="300" alt="Server list with ping, load and favorites">
</p>

## What it does

- **One-click connect** with WireGuard, OpenVPN or IKEv2. *Automatic* moves on to another one if the first doesn't get through.
- **Pick a server your way:** search, favorites, live ping and load, or the smart location.
- **Browser location:** makes your browser's location and time zone fit the VPN server.
- **Kill switch, ad-blocking DNS and Invisible on LAN** (optional).
- **Bypasser:** chosen apps or websites skip the VPN.
- **MultiHop, rotating IP, dedicated IP, auto-connect** and a leak check.

### Your browser matches the VPN

Tidewire finds out which browser you use and tells you whether it gives your real location away. One click tests it in the browser itself. [How it works](#browser-location)

<img src="docs/browser.png" width="460" alt="Browser location window: Brave and Firefox match Tokyo">

### Every server on a map

Click a dot to connect. The color shows how busy a server is.

<img src="docs/map.png" width="700" alt="World map with a dot for each server city">

### Everything in one settings page

<img src="docs/settings.png" width="300" alt="Settings: protocol, MultiHop, rotating IP, kill switch and more">

*The pictures use example data.*

Two editions:

| | For |
|---|---|
| **Tidewire** | Everything listed above |
| **Tidewire Lite** | WireGuard only, small and simple. No kill switch |

## Before you start

You need:

- A Surfshark subscription.
- Linux with **NetworkManager** (most desktop distributions).
- **PySide6**. Debian 13 and Ubuntu 25.04 or newer have it as a package. Ubuntu 24.04 does not.

Install the needed packages:

```sh
# Arch
sudo pacman -S --needed git networkmanager pyside6 qt6-svg curl iputils nftables libnotify xdg-utils

# Debian / Ubuntu
sudo apt install git network-manager python3-pyside6.qtwidgets python3-pyside6.qtgui python3-pyside6.qtcore python3-pyside6.qtnetwork qt6-svg-plugins curl iputils-ping nftables libnotify-bin xdg-utils

# Fedora
sudo dnf install git NetworkManager python3-pyside6 qt6-qtsvg curl iputils nftables libnotify xdg-utils
```

For OpenVPN also install `networkmanager-openvpn` (Arch), `network-manager-openvpn` (Debian/Ubuntu) or `NetworkManager-openvpn` (Fedora).

## Install

```sh
git clone https://github.com/AkiQ1776/tidewire
cd tidewire/plus
./install.sh
```

This installs for your user only. You will find **Tidewire** in your app menu. For the Lite edition, run `./install.sh` in the `tidewire` folder instead.

### Coming from SShark or SharkWG

Disconnect the old app and quit it from its tray icon first. Then run the installer as above. Your key, settings, history and saved server list move to the new names. Nothing you already have under the new names is overwritten. The old program is removed.

Then open **Settings** and click **Install / update root helper**. This also removes the old helper and its firewall rules.

## Set up

1. Sign in at [my.surfshark.com](https://my.surfshark.com/vpn/manual-setup) and go to **Manual setup → Router / Other device → WireGuard**. Create a key pair.
2. Save the **private key** (it is shown only once). Run this, paste the key and press Enter:

   ```sh
   mkdir -p ~/.config/tidewire
   bash -c 'umask 077; read -rsp "Private key: " k; echo "$k" > ~/.config/tidewire/private.key'
   ```

   For the Lite edition use `~/.config/tidewire-lite/` instead. Never share this key.
3. For OpenVPN, IKEv2 or NoBorders only: copy the **service credentials** from the same website into **Settings → Service credentials**. These are not your e-mail and password.
4. **Recommended:** open **Settings** and click **Install / update root helper**. It is needed for the kill switch, IPv6 blocking, Invisible on LAN and per-app split tunneling. See the next section.
5. Quit the official Surfshark app. Only one VPN can be connected at a time.

## The root helper

The helper is a small program that runs as administrator and changes firewall rules.

**Checking what gets installed.** Before asking for your password, the app shows two fingerprints (SHA-256). The installer only accepts files that match them. Compare them with the ones in [RELEASE_NOTES.md](RELEASE_NOTES.md) on the project page, or run this on a freshly downloaded copy:

```sh
sha256sum plus/tidewire-helper plus/io.github.akiq1776.tidewire.helper.policy
```

This stops files from being swapped while you type your password. It **cannot** protect you if a harmful program already runs under your account: it could change the app, its fingerprints, or show you a fake password box.

**When you are asked for your password:**

| Action | Password? |
|---|---|
| Connect, reconnect, change server | No |
| Turn protection on | No |
| Disconnect with the kill switch **off** | No |
| Disconnect or pause with the kill switch **on** | Yes |
| **Unblock internet** | Yes, if the kill switch is holding |
| Turn off the kill switch or Invisible on LAN | Yes |
| Add a website or app that skips the VPN while protected | Yes |
| Turn browser location on or off (for Chrome, Brave and similar browsers) | Yes |
| Install the helper | Yes |

After you type it, the desktop usually remembers it for about five minutes. If you cancel the box while connected, nothing changes and you stay connected. If the VPN has dropped and you cancel, the internet stays blocked, but **Connect** still works without a password.

## Use

Open the app and click the big button, or pick a location. In a terminal:

```
tidewire up [city or country]     connect
tidewire down                     disconnect
tidewire status                   connection state and public IP
tidewire log                      why the last sessions ended
tidewire unblock                  get the internet back
```

**No internet?** Click **Unblock internet** in the app, or run `tidewire unblock`. Restarting the computer also removes the kill switch.

### Browser location

Websites can ask your browser where you are and read its time zone, even with the VPN on. Tidewire finds out which browser you use and shows it on the home screen. Click that button, choose the browsers and click **Turn on**. It is off until you do.

| Browser | Time zone | Location |
|---|---|---|
| Firefox | VPN server's | VPN server's |
| LibreWolf | Hidden by LibreWolf itself | VPN server's |
| Brave, Brave Origin, Chrome, Chromium, Edge, Vivaldi | VPN server's | Hidden |
| The same browsers from Flatpak | VPN server's | Firefox and LibreWolf: VPN server's. Others: **not hidden**, choose Block when a website asks |

Close and reopen the browser after changing servers. To see whether it works, click **Test** in the same window: a page opens in your browser and shows what websites can see there. The page stays on your PC.

In a terminal: `tidewire location`, `tidewire location test`, `tidewire location on [browser...]`, `tidewire location off`.

To use a Surfshark Dedicated IP, download its WireGuard config from the website and choose **⋮ → Add dedicated IP…**.

## Known limits

Please read these before you rely on it.

- **It uses Surfshark services that are not documented for third-party apps.** Surfshark can change or block them at any time, and the app would stop working.
- **Leaks have not been tested independently.** Nobody outside the project has checked this app.
- **IPv6:** the VPN carries IPv4 only.
  - Tidewire blocks other IPv6 traffic while connected, **only if the root helper is installed**. Without it, IPv6 goes around the VPN and shows your real address.
  - Tidewire Lite sends IPv6 into the VPN, where it goes nowhere. This lasts only while connected. It does not cover traffic to your local network.
- **The kill switch is off by default**, needs the root helper and is only in the full edition. It is meant for a VPN that drops by accident. It has limits:
  - **it ends when you restart the computer**, until the app connects again;
  - it does not stop a harmful program running under your account. Such a program can ask NetworkManager for its own tunnel, or use a website or app bypass you turned on;
  - containers and virtual machines behind NAT are covered. **Bridged virtual machines** are usually not, or lose their internet, depending on your setup;
  - system services (not your own programs) can still reach the VPN server's address;
  - with **Allow LAN** on (the default), your local network stays reachable;
  - with **Ping outside the VPN** on, pings get through;
  - after a drop, the app reconnects using the server addresses it saved earlier. If a server moved, use **Unblock internet**.
- **"Only these go through the VPN" mode** (experimental): with the kill switch on, only the listed apps and websites are blocked if the VPN drops. Everything else uses your normal connection. Websites are matched by their IPv4 addresses at connect time, and name lookups use your normal DNS.
- With IKEv2 and the kill switch off, the helper cannot see whether the tunnel is still up, so the IPv6 block can be lifted without a password.
- **Ad blocking (CleanWeb)** uses Mullvad's DNS, then AdGuard's, then Surfshark's plain DNS if the others fail. It tells you when it switches. It needs `systemd-resolved` for encrypted DNS.
- The app contacts `1.1.1.1`, `8.8.8.8` and `9.9.9.9` to check that traffic gets through, and Surfshark to show your public IP. The leak check also uses `ipinfo.io`, and the speed test uses Cloudflare.
- IKEv2, OpenVPN and NoBorders have had little real use. NoBorders servers may time out.
- **Browser location** works with the browsers in the table above. With any other browser, the app says so.
  - All of them were tested with real, unchanged browsers, except: Firefox from Snap (Ubuntu) and the Flatpak versions of Firefox, LibreWolf, Brave, Chrome, Edge and Vivaldi. Those follow the documented folders and are untested.
  - A browser reads the place when it starts. "Relaunch" inside Brave keeps the old time zone: close it and open it again.
  - Starting a browser by its full path (`/usr/bin/firefox`) in a terminal skips the time zone.
  - Your language stays the same, and websites you sign in to can know your location from your account.
  - After disconnecting, browsers keep the last server's place.
- Only English is complete. Newer texts are not translated.
- Linux only.

## Uninstall

```sh
cd tidewire/plus && ./install.sh --uninstall      # Tidewire and its root helper
cd tidewire && ./install.sh --uninstall           # Lite
```

Your key and settings stay. To remove them too: `rm -r ~/.config/tidewire ~/.cache/tidewire ~/.local/share/tidewire` (for Lite: `~/.config/tidewire-lite ~/.cache/tidewire-lite`). You can also delete the key pair on the Surfshark website.

## Report a problem

Open an [issue](https://github.com/AkiQ1776/tidewire/issues). Do not post your private key, password or IP address.

## For developers

```sh
python3 -m unittest discover -s tests -v
```

The tests use fake system programs in a throwaway home folder, and private network namespaces for the firewall rules. To cut off the network as well: `unshare -rn python3 -m unittest discover -s tests`. One test sends real packets through the firewall rules and needs more than one user inside its namespace, so it is skipped under `unshare -rn`; run it on its own with `python3 -m unittest discover -s tests -k real_packets`.

`python3 tests/browser_check.py` checks browser location in the browsers installed on your PC, with throwaway profiles. Give it a folder of unpacked browser packages to test those too. Add `--net` to look for address leaks as well (needs a connected Tidewire).

After changing the helper or its policy, update their fingerprints in `plus/tidewire.py` and `RELEASE_NOTES.md`. A test checks both.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) and [THIRD_PARTY.md](THIRD_PARTY.md).
