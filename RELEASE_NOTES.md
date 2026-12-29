## 1.3.0 (beta)

- New: browser location. Your browser's time zone and location match the VPN server. Off by default, turn it on from the home screen or with `tidewire location on`.
- Works with Firefox, LibreWolf, Brave, Chrome, Chromium, Edge and Vivaldi. Flatpak versions have some limits, see the README.
- Restart button in the tray menu. The VPN stays connected.
- The root helper changed, so click "Install / update root helper" once.

## 1.2.0 (beta)

SShark Plus is now Tidewire, and SShark is Tidewire Lite. Quit the old app and run the installer, your key and settings move over. Then install the root helper again.

- Disconnecting with the kill switch on now asks for your password, and so does anything else that lowers protection
- The root helper is checked against a fingerprint before it's installed
- The service username no longer shows up in the process list
- The kill switch covers containers and NAT virtual machines, and no longer leaves 1.1.1.1 open
- Lite no longer lets IPv6 go around the VPN
- Removed the Windows version

SHA-256 of the root helper files:

```
dabcef7daef3055fb7f9837c0c68086a222f456e1745b7b928cee1d6c5fcc9fb  tidewire-helper
4c05a5b0f1b80779911370f6b8e02264b9fe2927f601c683247d493dd80c266f  io.github.akiq1776.tidewire.helper.policy
```

Unofficial, not affiliated with Surfshark.
