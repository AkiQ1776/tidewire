## 1.3.0 (beta)

**Browser location** (the button on the home screen, or `tidewire location on`). Off by default. It keeps your browsers from giving away where you are.

- Brave, Brave Origin and Firefox start with the VPN server's time zone. The computer's own clock and language stay as they are.
- Firefox reports the server's position to websites you allow. In Brave, websites get no position.
- It follows the server you connect to. An open browser keeps the old place until you close and reopen it; Tidewire tells you when.
- The root helper changed: click **Install / update root helper** once.

## 1.2.0 (beta)

Unofficial client for Surfshark on Linux. **Not affiliated with or endorsed by Surfshark.** GPL-3.0-or-later.

**New name.** SShark Plus is now **Tidewire**, and SShark is now **Tidewire Lite**. Disconnect and quit the old app, then run the installer: your key, settings and history move over. Then install the root helper again from Settings.

Security fixes:

- Turning protection off or weakening it now needs an administrator password. Connecting does not. With the kill switch on, **disconnecting asks for your password**.
- The root helper is checked against a fingerprint before it is installed.
- The service username no longer appears in the list of running processes.
- The kill switch now covers containers and virtual machines behind NAT, no longer leaves `1.1.1.1` open, and guards the listed websites in "only these go through the VPN" mode.
- Tidewire Lite no longer lets IPv6 go around the VPN.

The Windows edition is removed. Protection still ends when you restart the computer. See "Known limits" in the README.

Fingerprints (SHA-256) of the root helper files:

```
19fb5c10637fbf675b6f94ace6dfccc652294dcdd0e3620ccba58ba75d96ec23  tidewire-helper
4c05a5b0f1b80779911370f6b8e02264b9fe2927f601c683247d493dd80c266f  io.github.akiq1776.tidewire.helper.policy
```

| File | What |
|---|---|
| `tidewire-*-linux.tar.gz` | Tidewire: extract, run `./install.sh` |
| `tidewire-lite-*-linux.tar.gz` | Tidewire Lite: extract, run `./install.sh` |
