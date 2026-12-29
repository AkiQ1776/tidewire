# SShark Plus

A small, unofficial app for using a Surfshark VPN subscription on Linux.

**Not affiliated with or endorsed by Surfshark.** "Surfshark" is their trademark and is used here only to say which service this app connects to. This is a hobby project and a **beta**.

## What it does

- Connects to Surfshark servers with WireGuard, OpenVPN or IKEv2
- Shows server load and ping, keeps favorites, and draws a map
- Optional kill switch, split tunneling, ad-blocking DNS, MultiHop and auto-connect

Two editions:

| | For |
|---|---|
| **SShark Plus** | Everything listed above |
| **SShark** (Lite) | WireGuard only, small and simple |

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
git clone https://github.com/AkiQ1776/sharkwg
cd sharkwg/plus
./install.sh
```

This installs for your user only. You will find **SShark Plus** in your app menu. For the Lite edition, run `./install.sh` in the `sharkwg` folder instead.

## Set up

1. Sign in at [my.surfshark.com](https://my.surfshark.com/vpn/manual-setup) and go to **Manual setup → Router / Other device → WireGuard**. Create a key pair.
2. Save the **private key** (it is shown only once). Run this, paste the key and press Enter:

   ```sh
   mkdir -p ~/.config/sshark-plus
   bash -c 'umask 077; read -rsp "Private key: " k; echo "$k" > ~/.config/sshark-plus/private.key'
   ```

   For the Lite edition use `~/.config/sshark/` instead. Never share this key.
3. For OpenVPN, IKEv2 or NoBorders only: copy the **service credentials** from the same website into **Settings → Service credentials**. These are not your e-mail and password.
4. **Recommended:** open **Settings** and click **Install root helper**. It asks for your password. It is needed for the kill switch, IPv6 blocking, Invisible on LAN and per-app split tunneling.
5. Quit the official Surfshark app. Only one VPN can be connected at a time.

## Use

Open the app and click the big button, or pick a location. In a terminal:

```
sshark-plus up [city or country]     connect
sshark-plus down                     disconnect
sshark-plus status                   connection state and public IP
sshark-plus log                      why the last sessions ended
sshark-plus unblock                  get the internet back
```

**No internet?** Click **Unblock internet** in the app, or run `sshark-plus unblock`. Restarting the computer also removes the kill switch.

To use a Surfshark Dedicated IP, download its WireGuard config from the website and choose **⋮ → Add dedicated IP…**.

## Known limits

Please read these before you rely on it.

- **It uses Surfshark services that are not documented for third-party apps.** Surfshark can change or block them at any time, and the app would stop working.
- **Leaks have not been tested independently.** Nobody outside the project has checked this app.
- **IPv6:** the VPN carries IPv4 only. With the root helper installed, other IPv6 traffic is blocked while you are connected. **Without the helper, IPv6 goes around the VPN and shows your real address.** The Lite edition never blocks it. The new IPv6 rule has only been tested in an isolated test network.
- **The kill switch is off by default** and has gaps:
  - it is gone after a restart, until the app connects again;
  - it does not cover containers or virtual machines;
  - it lets traffic to `1.1.1.1` port 443 through, so the app can look up server names. Browsers using that DNS service can reach it too;
  - with **Allow LAN** on (the default), your local network stays reachable;
  - with **Ping outside the VPN** on, pings get through;
  - it does nothing in "only these go through the VPN" mode.
- **The root helper** lets anyone logged in at the computer change these firewall rules, including turning the kill switch off, without a password. That includes any program running as you.
- **Ad blocking (CleanWeb)** uses Mullvad's DNS, then AdGuard's, then Surfshark's plain DNS if the others fail. It tells you when it switches. It needs `systemd-resolved` for encrypted DNS.
- The app contacts `1.1.1.1`, `8.8.8.8` and `9.9.9.9` to check that traffic gets through, and Surfshark to show your public IP. The leak check also uses `ipinfo.io`, and the speed test uses Cloudflare.
- Reverse per-app split tunneling is experimental.
- IKEv2, OpenVPN and NoBorders have had little real use. NoBorders servers may time out.
- Only English is complete. Newer texts are not translated.
- **Windows: untested.** The Windows code has never run on a real Windows computer. Do not use it for privacy.

## Uninstall

```sh
cd sharkwg/plus && ./install.sh --uninstall      # SShark Plus and its root helper
cd sharkwg && ./install.sh --uninstall           # Lite
```

Your key and settings stay. To remove them too: `rm -r ~/.config/sshark-plus ~/.cache/sshark-plus ~/.local/share/sshark-plus` (and the same names without `-plus` for Lite). You can also delete the key pair on the Surfshark website.

## Report a problem

Open an [issue](https://github.com/AkiQ1776/sharkwg/issues). Do not post your private key, password or IP address.

## For developers

```sh
python3 -m unittest discover -s tests -v
```

The tests use a fake NetworkManager in a throwaway home folder. To cut off the network as well: `unshare -rn python3 -m unittest discover -s tests`.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) and [THIRD_PARTY.md](THIRD_PARTY.md).
