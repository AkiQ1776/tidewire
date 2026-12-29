## 1.1.0 (beta)

Unofficial Surfshark client for Linux. **Not affiliated with or endorsed by Surfshark.** GPL-3.0-or-later.

- WireGuard, OpenVPN and IKEv2, with an automatic choice between them
- Kill switch with an **Unblock internet** button and `sshark-plus unblock`
- IPv6 is blocked while connected, if the root helper is installed
- Ping goes through the VPN by default
- Ad-blocking DNS with a fallback if a server is down
- Disconnect log, real exit location, map

SharkWG Plus is now **SShark Plus**. Settings and key move over by themselves. After updating, install the root helper again from Settings.

**Windows is untested.** See "Known limits" in the README before relying on any of this.

| File | What |
|---|---|
| `sshark-plus-*-linux.tar.gz` | SShark Plus: extract, run `./install.sh` |
| `sshark-lite-*-linux.tar.gz` | SShark (Lite): extract, run `./install.sh` |
| `*-windows-untested.exe` | Windows, **untested** |
