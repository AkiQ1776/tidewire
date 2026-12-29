#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""tidewire: unofficial full-featured Surfshark client for Linux (NetworkManager + Qt).

Not affiliated with or endorsed by Surfshark.

Linux only: NetworkManager + Qt.

CLI:  tidewire                  open the GUI (--minimized to start in the tray)
      tidewire up [query]       connect (city/country/code; default: last or smart)
      tidewire up dedicated     connect to your dedicated IP (add it in the GUI: ⋮ → Add dedicated IP…)
      tidewire up --take-over [query]   close the official Surfshark app first, then connect
      tidewire down             disconnect
      tidewire unblock          get the internet back: drops the tunnel and every kill switch rule
      tidewire status           connection state and public IP
      tidewire log              the last disconnects and why they happened
      tidewire list             locations with load
      tidewire ping             ping every location, fastest first
      tidewire speed            speed test through the current route
      tidewire bypass <cmd...>  launch a program outside the VPN (WireGuard only)
      tidewire stats            usage statistics
      tidewire location         what websites can learn from your browser
      tidewire location on [browser...] | off   make your browsers fit the VPN server
      tidewire location test    open a page in your browser and check what it really shows
"""
import hashlib, ipaddress, json, math, os, random, re, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.request, zipfile
from pathlib import Path

APP = "tidewire"
CFG = Path.home() / ".config" / APP
CACHE = Path.home() / ".cache" / APP
DATA = Path.home() / ".local" / "share" / APP
KEYFILE = CFG / "private.key"
CREDS = CFG / "service.json"        # OpenVPN / IKEv2 service credentials
IKE_CA = CFG / "ikev2-ca.pem"
STATE = CFG / "state.json"
SETTINGS = CFG / "config.json"
CUSTOM = CFG / "configs"            # dedicated-IP / own WireGuard .conf files
DEDICATED = CFG / "dedicated"         # dedicated IP WireGuard .conf files
SESSION = CACHE / "session.json"
HISTORY = DATA / "history.jsonl"
OVPN_ZIP = CACHE / "ovpn.zip"
ADDRS = CACHE / "addresses.json"     # last known server addresses, used when a name doesn't resolve
FW_FLAG = CACHE / "fw_on"            # firewall rules were loaded by us
NET = Path("/sys/class/net")
TESTING = bool(os.environ.get("TIDEWIRE_TEST"))
OP = threading.RLock()              # one connect / disconnect / firewall check at a time
UP_LIMIT = 120                      # seconds `tidewire up` may take in total
API = "https://api.surfshark.com/v4/server/clusters/"
OVPN_URL = "https://my.surfshark.com/vpn/api/v1/server/configurations"
IPAPI = "https://surfshark.com/api/v1/server/user"
HELPER = "/usr/local/libexec/tidewire-helper"
OLD_HELPERS = ("/usr/local/libexec/sshark-helper", "/usr/local/libexec/sharkwg-helper")   # they only clear their own rules
# What "Install root helper" installs. A test keeps these in step with the two files.
HELPER_SHA256 = "dabcef7daef3055fb7f9837c0c68086a222f456e1745b7b928cee1d6c5fcc9fb"
POLICY_SHA256 = "4c05a5b0f1b80779911370f6b8e02264b9fe2927f601c683247d493dd80c266f"
OFFICIAL_AUTOSTART = Path.home() / ".config" / "autostart" / "surfshark.desktop"
WG, HOP, OVPN, IKE = "tdw", "tdwhop", "tdwovpn", "tdwike"
ALL_CONS = (WG, HOP, OVPN, IKE)
MARK = 0x5357
VPNMARK, VPNTABLE = 0x5358, 51820        # reverse split tunneling (apps that use the VPN)
ADDRESS = "10.14.0.2/16"
SURF_DNS = ["162.252.172.57", "149.154.159.92"]
CLEAN_DNS = [("Mullvad", ["194.242.2.3#adblock.dns.mullvad.net"]),    # ad/tracker-blocking DNS over TLS;
             ("AdGuard", ["94.140.14.14#dns.adguard-dns.com", "94.140.15.15#dns.adguard-dns.com"])]  # next if one is down
# (Surfshark intercepts plain port-53 DNS inside the tunnel, so blocking DNS only works encrypted.)
LAND_URL = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_land.geojson"
ACCENT = "#02bd88"                # default; user-selectable (settings "accent")
PALETTES = {
    "dark":  dict(bg="#14161a", panel="#1f2228", border="#2c3038", fg="#e6e6e6", muted="#9aa0a6", dim="#666666",
                  unchk="#555555", mapbg="#0f1115", land="#22262d", landedge="#3a3f47", off="#3a3f47"),
    "light": dict(bg="#f5f6f8", panel="#ffffff", border="#d5d9e0", fg="#1d2026", muted="#5f6670", dim="#a0a4aa",
                  unchk="#9aa0a6", mapbg="#e3e8ee", land="#c9d1db", landedge="#aeb8c4", off="#9aa0a6"),
}
PROTO_TIPS = {
    "auto": "Starts with WireGuard and moves to another protocol if it doesn't get through. Remembers what worked for a day.",
    "wireguard": "Fastest and lightest. Best for everyday use, calls and screenshare.",
    "openvpn-udp": "Strong and widely supported, but slower than WireGuard. Use it if WireGuard won't connect.",
    "openvpn-tcp": "Hardest to block: looks like normal HTTPS. Use it when a network blocks VPNs: hotel, work or "
                   "public Wi-Fi, or a country with VPN filtering. Can lag on calls.",
    "ikev2": "Fast, and reconnects instantly when you switch networks. Mainly for phones moving between networks; "
             "it brings little benefit on a desktop. Easy for networks to block.",
}
PROTO_HELP = ("OpenVPN TCP or NoBorders: a network blocks VPNs, like hotel, work or public Wi-Fi, or a country with VPN filtering.\n"
              "IKEv2: mainly for phones moving between networks; it brings little benefit on a desktop.")
PAL = dict(PALETTES["dark"])     # the active palette (updated in place by apply_look)
LANGS = {"en": "English", "es": "Español", "pt": "Português (Brasil)", "de": "Deutsch", "fr": "Français",
         "ja": "日本語", "zh-Hans": "简体中文", "zh-Hant": "繁體中文", "ko": "한국어"}
LANG = ["en"]


def tr(text):
    """UI translation by exact English string (see TRANSLATIONS at the end of the file)."""
    return TRANSLATIONS.get(LANG[0], {}).get(text, text) if text else text
PROTOCOLS = {"auto": "Automatic", "wireguard": "WireGuard", "openvpn-udp": "OpenVPN (UDP)",
             "openvpn-tcp": "OpenVPN (TCP)", "ikev2": "IKEv2"}
ACCOUNT_LINKS = {"Alert (breach alerts)": "https://my.surfshark.com/",
                 "Search (private search)": "https://search.surfshark.com/",
                 "Alternative ID": "https://my.surfshark.com/",
                 "Incogni": "https://my.surfshark.com/",
                 "Smart DNS": "https://my.surfshark.com/vpn/manual-setup",
                 "Account dashboard": "https://my.surfshark.com/"}

# ---------------------------------------------------------------- upgrade from the older names
OLD_NAMES = ("sshark-plus", "sharkwg-plus")          # newest first
OLD_SOCKETS = ("sshark-gui", "sharkwg-gui")
OLD_IFACES = ("shkp", "shkphop", "shkpovpn", "shkpike", "sshark", "sharkwg")


def old_dirs():
    """(old folder, new folder) for everything the older names left that still has something to move."""
    out = []
    for new in (CFG, CACHE, DATA):
        for name in OLD_NAMES:
            old = new.with_name(name)
            try:                             # "app" is the old program itself, not the user's data
                if any(not (new == DATA and x.name == "app") for x in old.iterdir()): out.append((old, new))
            except OSError:
                pass
    return out


def old_app_running():
    """An older version with its window open, or with its tunnel up: its files must not move under it."""
    run_dir = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"
    for name in OLD_SOCKETS:
        with socket.socket(socket.AF_UNIX) as s:
            try:
                s.connect(f"{run_dir}/{name}-{os.getuid()}"); return True
            except OSError:
                pass
    return any((NET / i).exists() for i in OLD_IFACES)


def _merge(old, new, skip=()):
    """Move what is in `old` to `new`, permissions kept. Whatever `new` already has stays untouched."""
    if not os.path.lexists(new):
        new.mkdir(parents=True); new.chmod(old.stat().st_mode & 0o777)
    for src in list(old.iterdir()):
        dst = new / src.name
        if src.name in skip:
            continue
        if not os.path.lexists(dst):
            shutil.move(str(src), str(dst))
        elif src.is_dir() and dst.is_dir() and not src.is_symlink():
            _merge(src, dst)
    try: old.rmdir()
    except OSError: pass                                 # something had to stay


def migrate():
    for old, new in old_dirs():
        _merge(old, new, ("app",) if new == DATA else ())
    for name in OLD_NAMES:                               # "launch at login" carries over
        old = Path.home() / ".config" / "autostart" / f"{name}.desktop"
        new = old.with_name(f"{APP}.desktop")
        if old.is_file():
            if not new.exists():
                new.write_text(old.read_text().replace(name, APP).replace("sshark.svg", "tidewire.svg")
                               .replace("sharkwg.svg", "tidewire.svg").replace("SShark Plus", "Tidewire")
                               .replace("SharkWG Plus", "Tidewire"))
            old.unlink()


if not TESTING and old_dirs():
    if old_app_running():
        msg = "Quit SShark Plus and disconnect it first, then start Tidewire again."
        if shutil.which("notify-send"): subprocess.run(["notify-send", "Tidewire", msg])
        sys.exit(msg)
    migrate()

for d in (CFG, CACHE, DATA, CUSTOM, DEDICATED, CACHE / "flags"):
    d.mkdir(parents=True, exist_ok=True)
for d in (CFG, CACHE, DATA):
    d.chmod(0o700)                       # keys, credentials and history are for this user only

DEFAULT_SETTINGS = {
    "protocol": "auto",           # "auto" or a protocol that is always tried first
    "noborders": False,            # OpenVPN TCP via Surfshark's obfuscated servers
    "multihop_entry": "",          # entry server id; empty = MultiHop off (WireGuard only)
    "small_packets": False,        # MTU 1280
    "rotating_ip": False, "rotate_minutes": 10,
    "killswitch": False, "allow_lan": True,
    "invisible_lan": False,
    "cleanweb": False, "custom_dns": [],
    "bypass_mode": "bypass",       # "bypass" = listed sites skip the VPN; "only" = only they use it
    "bypass_sites": [], "bypass_apps": [],
    "autoconnect_startup": False, "launch_at_login": False,
    "match_location": False,       # browsers get the server's time zone and location (see match_location)
    "match_browsers": None,        # which ones, once chosen
    "untrusted_wifi": False, "trusted_ssids": [],
    "exclude_countries": [], "icmp_bypass": False, "notifications": True, "accent": "#02bd88", "theme": "system", "language": "",
    "shortcuts": [],               # "Name = command or URL", shown after connecting
}


# ---------------------------------------------------------------- small utils
def _get(url, timeout=10):
    if not url.startswith("https://"):       # some addresses come from the server list
        raise ValueError("not an https address")
    req = urllib.request.Request(url, headers={"User-Agent": "tidewire/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return default


def _atomic(path, text):
    """Write a file in one step, so a crash or a second reader never sees half of it."""
    tmp = Path(path).with_name(f"{Path(path).name}.{os.getpid()}-{threading.get_ident()}.tmp")
    tmp.write_text(text); os.replace(tmp, path)


def run(cmd, timeout=15, input=None):
    """Run a program with a hard time limit. Unlike subprocess.run it also gives up on pkexec, which
    runs as root and can't be killed by us."""
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL if input is None else subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        out, err = p.communicate(input, timeout=timeout)
    except subprocess.TimeoutExpired:
        try: p.kill()
        except OSError: pass
        raise RuntimeError(f"{Path(cmd[0]).name} didn't answer within {timeout} s")
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)


def bounded(fn, seconds, default=None):
    """fn()'s result, or default if it fails or takes longer (name lookups have no time limit of their own)."""
    box = []
    def work():
        try: box.append(fn())
        except Exception: pass
    th = threading.Thread(target=work, daemon=True); th.start(); th.join(seconds)
    return box[0] if box else default


def _write_private(path, text):
    path = Path(path)
    path.touch(mode=0o600); path.chmod(0o600); path.write_text(text)


def _accent(v):
    return v if isinstance(v, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", v) else None


def system_lang():
    import locale
    loc = (os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG")
           or (locale.getlocale()[0] or "")).replace("-", "_")
    if loc.startswith("zh"):
        return "zh-Hant" if any(x in loc for x in ("TW", "HK", "MO", "Hant")) else "zh-Hans"
    return loc[:2] if loc[:2] in LANGS else "en"


def settings():
    s = dict(DEFAULT_SETTINGS)
    if SETTINGS.exists():
        s.update(_json(SETTINGS, {}))
    else:
        save_settings(s)
    return s


def save_settings(s):
    _atomic(SETTINGS, json.dumps(s, indent=1))


def load_state():
    return {"favorites": [], "recent": [], "last": "smart", **_json(STATE, {})}


def save_state(s):
    _atomic(STATE, json.dumps(s, indent=1))


def IKEV2_READY():
    return Path("/usr/lib/NetworkManager/VPN/nm-strongswan-service.name").exists()


def open_path(p):
    subprocess.Popen(["xdg-open", str(p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def creds():
    c = _json(CREDS, {})
    return (c.get("user"), c.get("pass")) if c.get("user") and c.get("pass") else (None, None)


def notify(title, body):
    if settings()["notifications"]:
        subprocess.Popen(["notify-send", "-a", "Tidewire", "-i", "network-vpn", title, body],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ---------------------------------------------------------------- locations
def download_locations(limit=12):
    """The three server lists, fetched in parallel; None if any of them isn't there after `limit` seconds."""
    kinds = ("generic", "static", "obfuscated"); got = {}
    def one(k):
        try: got[k] = json.loads(_get(API + k))
        except Exception: pass
    ths = [threading.Thread(target=one, args=(k,), daemon=True) for k in kinds]
    end = time.monotonic() + limit
    for th in ths: th.start()
    for th in ths: th.join(max(0, end - time.monotonic()))
    got = dict(got)
    return {k: got[k] for k in kinds} if all(k in got for k in kinds) and got["generic"] else None


def fetch_locations(refresh=False, cached=False):
    """All servers. cached: never wait for the network when a saved list exists, however old."""
    cache = CACHE / "clusters.json"
    data = _json(cache, None)
    if refresh or not data or (not cached and time.time() - cache.stat().st_mtime > 6 * 3600):
        new = download_locations()
        if new:
            data = new; _atomic(cache, json.dumps(new))
    locs = []
    for kind, items in (data or {}).items():
        for x in items:
            if not x.get("pubKey") and kind != "obfuscated":
                continue
            locs.append({
                "id": x["connectionName"], "kind": "noborders" if kind == "obfuscated" else kind,
                "country": x["country"], "cc": x["countryCode"], "region": x["region"],
                "city": x["location"], "load": x.get("load", 0), "pub": x.get("pubKey"),
                "host": x["connectionName"], "virtual": "virtual" in x.get("tags", []),
                "flag": x.get("flagUrl"),
                "lat": (x.get("coordinates") or {}).get("latitude"),
                "lon": (x.get("coordinates") or {}).get("longitude"),
            })
    for l in locs:
        if (l["cc"], l["city"]) in COORD_FIX:
            l["lat"], l["lon"] = COORD_FIX[(l["cc"], l["city"])]
    for f in sorted(CUSTOM.glob("*.conf")):
        locs.append({"id": "custom:" + f.name, "kind": "custom", "country": "My configs", "cc": "",
                     "region": "Custom", "city": f.stem, "load": 0, "file": str(f),
                     "virtual": False, "flag": None})
    for f in sorted(DEDICATED.glob("*.conf")):
        locs.append(dedicated_loc(f, locs))
    return locs


def visible(locs):
    return [l for l in locs if l["kind"] != "noborders"]


OWN = ("custom", "dedicated")       # kinds that come from a user's own .conf file


def dedicated_loc(f, locs):
    """A dedicated IP .conf. Country/city/flag/map position come from the cluster with the same host prefix."""
    import re
    m = re.search(r"Endpoint\s*=\s*\[?([^\]\s]+?)\]?:\d+", f.read_text(errors="replace"))
    host = m.group(1) if m else ""
    base = {}
    for pre in (host.split(".")[0] if not re.fullmatch(r"[\d.:]+", host) else "", f.stem.lower()):
        base = (next((l for l in locs if pre and l.get("host") and l["host"].split(".")[0] == pre), None)
                or next((l for l in locs if len(pre) >= 6 and l.get("host") and l["host"].startswith(pre[:6])), None) or {})
        if base: break
    d = {k: v for k, v in base.items() if k in ("country", "cc", "city", "flag", "lat", "lon", "coord")}
    d.setdefault("country", ""); d.setdefault("cc", ""); d.setdefault("city", f.stem)
    d.setdefault("flag", None); d.setdefault("coord", {})
    d.update(id="dedicated:" + f.name, kind="dedicated", region="Dedicated IP", load=0, file=str(f),
             virtual=False, endpoint=host)
    return d


def initials(loc):
    """Two letters for the tray: "New York" -> NY, "Atlanta" -> AT."""
    words = re.findall(r"[^\W_]+", loc["city"] or loc["country"] or "")
    return ("".join(w[0] for w in words[:2]) if len(words) > 1 else "".join(words)[:2]).upper()


def label(loc):
    if loc["kind"] == "dedicated":
        return "Dedicated IP – " + ", ".join(x for x in (loc["city"], loc["country"]) if x)
    if loc["kind"] in OWN:
        return f"{loc['city']} (custom)"
    s = f"{loc['country']} – {loc['city']}"
    return s + {"static": " (static IP)", "noborders": " (NoBorders)"}.get(loc["kind"], "")


def fmt_ip(r):
    if r is None: return "public IP unknown (no answer)"
    if not isinstance(r, dict): return str(r)
    return f"IP {r.get('ip')} · {r.get('city')}, {r.get('countryCode')} · {r.get('isp')}" + (" · protected" if r.get("secured") else "")


def flag_path(loc):
    if not loc.get("flag") or not re.fullmatch(r"[A-Za-z]{2}", loc["cc"]):     # cc becomes a file name
        return None
    p = CACHE / "flags" / f"{loc['cc']}.png"
    if not p.exists():
        try:
            p.write_bytes(_get(loc["flag"], 6))
        except Exception:
            return None
    return p


_SEEN = {}                          # addresses noticed while pinging: host -> IP


def ping_one(loc):
    host = loc.get("host")
    if loc["kind"] in OWN:
        m = re.search(r"Endpoint\s*=\s*([^:\s]+)", Path(loc["file"]).read_text())
        host = m and m.group(1)
    if not host:
        return None
    try:
        r = run(["ping", "-n", "-q", "-c", "3", "-i", "0.2", "-W", "1", "--", host], 8)
        m = re.match(r"PING \S+ \(([\d.]+)\)", r.stdout)
        if m and loc["kind"] not in OWN: _SEEN[host] = m.group(1)
        return round(float(r.stdout.rsplit("=", 1)[1].split("/")[1]))
    except Exception:
        return None


def ping_all(locs):
    from concurrent.futures import ThreadPoolExecutor
    locs = visible(locs)
    with ThreadPoolExecutor(40) as ex:
        res = dict(zip([l["id"] for l in locs], ex.map(ping_one, locs)))
    remember({h: [ip] for h, ip in dict(_SEEN).items()}, merge=True)
    if any(res.values()) or not cached_pings()["ms"]:      # an offline run doesn't wipe good results
        _atomic(CACHE / "ping.json", json.dumps({"t": time.time(), "ms": res}))
    return res


def cached_pings():
    return _json(CACHE / "ping.json", {"t": 0, "ms": {}})


def smart(locs, pings=None):
    """Of the 5 lowest-ping physical servers, the least loaded. Pings are measured if missing."""
    ex = {c.upper() for c in settings()["exclude_countries"]}
    pool = [l for l in locs if l["kind"] == "generic" and not l["virtual"] and l["cc"] not in ex]
    if pings is None:
        c = cached_pings()
        pings = c["ms"] if time.time() - c["t"] < 3600 else ping_all(locs)
    near = sorted([l for l in pool if pings.get(l["id"])], key=lambda l: pings[l["id"]])[:5]
    return min(near, key=lambda l: l["load"]) if near else (min(pool, key=lambda l: l["load"]) if pool else None)


def find(locs, query):
    if not query or query == "smart":
        return smart(locs)
    q = query.lower()
    for l in locs:
        if l["id"].lower() == q:
            return l
    hits = [l for l in visible(locs) if q in label(l).lower() or q == l["cc"].lower() or l["id"].lower().startswith(q)]
    hits.sort(key=lambda l: (l["kind"] != "generic", l["load"]))
    return hits[0] if hits else None


# ---------------------------------------------------------------- system helpers
def nm(*args, check=True, input=None, timeout=15):
    r = run(["nmcli", *args], timeout, input)
    if check and r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip())
    return r.stdout


def helper_installed():
    return Path(HELPER).exists()


class NeedsAdmin(RuntimeError):
    """The helper won't weaken the protection without a password."""


def helper(*args, timeout=60):
    if not helper_installed():
        raise RuntimeError("This feature needs the root helper: Settings → Install helper.")
    r = run(["pkexec", HELPER, *args], 120 if args[0] == "admin" else timeout)     # time to type a password
    if r.returncode == 3 and args[0] == "apply":
        raise NeedsAdmin(r.stderr.strip())
    if r.returncode in (126, 127):
        raise RuntimeError("The password was refused or cancelled, so the protection stays as it was.")
    if r.returncode:
        raise RuntimeError("helper: " + (r.stderr or r.stdout).strip())
    return r.stdout


def lookup(host):
    """IPv4 addresses for host, [] if none. Uses DNS-over-HTTPS to 1.1.1.1, then the system resolver (the kill
    switch blocks both while the tunnel is down; resolve() then uses the saved addresses). Takes 13 s at most."""
    try:
        ans = json.loads(run(["curl", "-s", "--connect-timeout", "3", "-m", "6", "-H", "accept: application/dns-json",
                              f"https://1.1.1.1/dns-query?name={host}&type=A"], 8).stdout)
        ips = [a["data"] for a in ans.get("Answer", []) if a.get("type") == 1]
        if ips:
            return ips
    except Exception:
        pass
    return bounded(lambda: sorted({a[4][0] for a in socket.getaddrinfo(host, 51820, socket.AF_INET, socket.SOCK_DGRAM)}),
                   5, [])


def _public(ip):
    try: return ipaddress.ip_address(ip).is_global
    except ValueError: return False


def remember(found, merge=False):
    """Save server addresses for the day a name doesn't resolve. merge: keep the known ones too."""
    known = _json(ADDRS, {}); new = dict(known)
    for host, ips in found.items():
        ips = [i for i in ips if _public(i)]
        if ips: new[host] = list(dict.fromkeys(ips + (known.get(host, []) if merge else [])))[:8]
    if new != known: _atomic(ADDRS, json.dumps(new))


def resolve(host):
    """Addresses for host; the last known ones when it doesn't resolve or a blocker answers with a local address."""
    ips = lookup(host)
    good = [i for i in ips if _public(i)]
    if good:
        remember({host: good}); return good
    return _json(ADDRS, {}).get(host) or ips


def is_ip(s):
    return re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?", s) is not None


def bypass_ips(st):
    """Addresses of the listed websites. While the kill switch stays on they are not looked up again: sites
    change addresses often, and every new one would need your password."""
    from concurrent.futures import ThreadPoolExecutor
    saved = _json(CACHE / "bypass.json", {})
    if fw_locked() and saved.get("sites") == st["bypass_sites"]: return saved["ips"]
    def one(e):
        e = e.strip()
        if not is_ip(e): e = e.removeprefix("https://").removeprefix("http://").split("/")[0]
        return [] if not e else [e] if is_ip(e) else [ip + "/32" for ip in resolve(e)]
    with ThreadPoolExecutor(8) as ex:
        found = [ip for ips in ex.map(one, st["bypass_sites"]) for ip in ips]
    _atomic(CACHE / "bypass.json", json.dumps({"sites": st["bypass_sites"], "ips": found}))
    return found


def official_app_up():
    """The official app has a tunnel up. (surfshark_ipv6 is only its IPv6 blocker, not a tunnel.)"""
    try: return any(p.name.startswith("surfshark") and p.name != "surfshark_ipv6" for p in NET.iterdir())
    except OSError: return False


def official_autostart():
    """Does the official app start by itself at login?"""
    try: return not re.search(r"(?im)^Hidden\s*=\s*true", OFFICIAL_AUTOSTART.read_text())
    except OSError: return False


def official_autostart_off():
    """Switch its login entry off the standard way (Hidden=true); deleting that line undoes it."""
    if official_autostart():
        txt = re.sub(r"(?im)^Hidden\s*=.*\n?", "", OFFICIAL_AUTOSTART.read_text())
        _atomic(OFFICIAL_AUTOSTART, txt.replace("[Desktop Entry]", "[Desktop Entry]\nHidden=true", 1))


def take_over(stop_autostart=False):
    """Close the official app and wait until its tunnel is gone."""
    if stop_autostart: official_autostart_off()
    run(["pkill", "-x", "-u", str(os.getuid()), "surfshark"], 5)
    start = time.monotonic()
    while official_app_up() and time.monotonic() - start < 20:
        if time.monotonic() - start > 4:       # it didn't clean up by itself
            for name in nm("-t", "-f", "NAME", "connection", "show", "--active", check=False).splitlines():
                if name.startswith("surfshark"): nm("-w", "5", "connection", "down", "id", name, check=False)
        time.sleep(0.5)
    if official_app_up():
        raise RuntimeError("The official Surfshark app kept its connection. Disconnect it in that app, then try again.")


def active_cons():
    return set(nm("-t", "-f", "NAME", "connection", "show", "--active", check=False).split()) & set(ALL_CONS)


def session():
    return _json(SESSION, None)


def is_up():
    s = session()
    main = {"wireguard": WG, "openvpn-udp": OVPN, "openvpn-tcp": OVPN, "ikev2": IKE}.get((s or {}).get("proto"), WG)
    return main in active_cons()


def traffic():
    s = session() or {}
    iface = s.get("iface")
    try:
        base = NET / iface / "statistics"
        return int((base / "rx_bytes").read_text()), int((base / "tx_bytes").read_text())
    except Exception:
        return None


def helpers():
    return [h for h in (HELPER, *OLD_HELPERS) if Path(h).exists()]


def rules_off():
    """Remove every firewall rule of ours, those of the older names included. Asks for a password."""
    bad = []
    for h in helpers():
        try:
            r = run(["pkexec", h, *(["admin", "off"] if h == HELPER else ["off"])], 120)
            if r.returncode: bad.append((r.stderr or r.stdout).strip() or "the password was refused or cancelled")
        except RuntimeError as e:
            bad.append(str(e))
    if bad: raise RuntimeError("Couldn't remove the firewall rules: " + "; ".join(bad))
    FW_FLAG.unlink(missing_ok=True)


def release():
    """Remove the rules: without a password when the helper agrees nothing is given up, otherwise with one."""
    if helper_installed():
        try:
            helper("apply", "{}")
            for h in helpers()[1:]: run(["pkexec", h, "off"], 60)
            FW_FLAG.unlink(missing_ok=True); return
        except NeedsAdmin:
            pass
    rules_off()


def fw_locked():
    """Are the loaded rules ones that only a password removes (the kill switch)?"""
    try: return FW_FLAG.read_text() == "locked"
    except OSError: return False


def fw_live():
    """Are any of our rules really loaded? None when that can't be told (no root helper, or it didn't answer)."""
    res = []
    for h in helpers():
        try: r = run(["pkexec", h, "status"], 20)
        except RuntimeError: return None
        if r.returncode: return None
        res.append("table inet" in r.stdout)
    return any(res) if res else None


def fw_check():
    """At start: compare the flag with the rules that are really loaded and release a leftover block.
    Rules stay only while a dropped session is about to be reconnected."""
    with OP:
        live = fw_live()
        if live is None: return "unknown"
        if not live:
            FW_FLAG.unlink(missing_ok=True); return "clean"
        FW_FLAG.touch()
        if is_up() or (session() and not official_app_up()): return "kept"
        release(); fw_apply(connected=False)            # puts Invisible on LAN back if it is on
        return "released"


def startup_check():
    """First thing the window does: log a session cut off by a crash or power loss, then check the rules."""
    with OP:
        s = session()
        if s and not is_up():
            note_drop("Tidewire or the PC stopped while connected", at=s.get("seen") or s["start"])
            if official_app_up():                       # the user moved on; don't try to bring it back
                log_session(session()); SESSION.unlink(missing_ok=True)
        return fw_check()


def blocked():
    """The kill switch is holding the internet after a drop."""
    return FW_FLAG.exists() and settings()["killswitch"] and (session() is not None or fw_locked())


def unblock():
    """Get the internet back whatever state things are in: no tunnel, no rules."""
    with OP:
        if fw_locked() and helpers(): release()         # password first: refusing it changes nothing
        s = session()
        if s: log_session(s, "Unblocked by you")
        try: teardown()
        except Exception: pass                          # the rules have to go even if NetworkManager is stuck
        SESSION.unlink(missing_ok=True)
        if helpers(): release()
        elif FW_FLAG.exists():
            raise RuntimeError("The root helper is missing, so the rules can't be checked. If the internet is still "
                               "blocked, restart the PC (the rules don't survive that).")


def fw_apply(allow=(), connected=True, endpoints=(), guard=()):
    st = settings()
    reverse = st["bypass_mode"] == "only" and (st["bypass_sites"] or st["bypass_apps"])
    ks = st["killswitch"] and connected and not reverse   # in reverse mode only the listed traffic is guarded
    lock = st["killswitch"] and connected and bool(reverse)  # turning that guard off takes a password too
    v6 = connected and not reverse and helper_installed()    # IPv6 can only be blocked with the root helper
    guard = list(guard) if lock else []
    want = ks or v6 or st["invisible_lan"] or (st["bypass_apps"] and connected) or bool(guard)
    if not want:
        try: run(["systemctl", "--user", "-q", "stop", "tidewireapps-anchor"], 10)
        except (OSError, RuntimeError): pass               # never keeps the rules from being removed
        if FW_FLAG.exists() and helpers():
            release()
        return
    anchor = ["systemctl", "--user", "-q"]
    if st["bypass_apps"] and connected:      # keeps the bypass slice alive so nft can match it
        if run(anchor + ["is-active", "tidewireapps-anchor"], 10).returncode:
            run(["systemd-run", "--user", "-q", "--slice=tidewireapps.slice",
                 "--unit=tidewireapps-anchor", "sleep", "infinity"], 10)
    else:
        run(anchor + ["stop", "tidewireapps-anchor"], 10)
    cfg = {"killswitch": ks, "allow_lan": st["allow_lan"], "invisible_lan": st["invisible_lan"],
           "bypass_apps": bool(st["bypass_apps"]) and connected, "allow_icmp": st["icmp_bypass"],
           "app_mode": st["bypass_mode"], "block_ipv6": v6,
           "lock": lock, "allow": list(allow), "endpoints": list(endpoints), "guard": guard}
    locked = ks or lock
    FW_FLAG.write_text("locked" if locked or fw_locked() else "")   # before the rules: a crash can't hide them
    try:
        helper("apply", json.dumps(cfg))
    except NeedsAdmin:
        helper("admin", "apply", json.dumps(cfg))
    FW_FLAG.write_text("locked" if locked else "")


# ---------------------------------------------------------------- connection builders
def clean_level():
    """Which CleanWeb DNS to use: an index into CLEAN_DNS, or len(CLEAN_DNS) = none answers, plain Surfshark DNS.
    A switch is remembered for a day, then the first one gets another chance."""
    d = _json(CACHE / "clean_dns.json", {})
    return min(d.get("level", 0), len(CLEAN_DNS)) if time.time() - d.get("t", 0) < 86400 else 0


def set_clean_level(n):
    _atomic(CACHE / "clean_dns.json", json.dumps({"level": n, "t": time.time()}))


def clean_dns(st):
    """CleanWeb's servers, or None when it is off, overridden by custom DNS or has no working server."""
    n = clean_level()
    return CLEAN_DNS[n][1] if st["cleanweb"] and not st["custom_dns"] and n < len(CLEAN_DNS) else None


def dns_for(st):
    return st["custom_dns"] or clean_dns(st) or SURF_DNS


def names_work(wait=8):
    """Do website names resolve? Uses names that exist: some routers never answer for ones that don't.
    (Each tunnel is a new link with an empty DNS cache, so an old answer can't hide a dead server.)"""
    end = time.monotonic() + wait
    while (left := end - time.monotonic()) > 0:
        for d in ("example.com", "surfshark.com"):
            if bounded(lambda: socket.getaddrinfo(d, 443, socket.AF_INET), min(4, max(left, 0.1))): return True
        time.sleep(0.3)
    return False


def dns_alive():
    """Does the DNS server answer right now? Skips the DNS cache, which could hide a dead server mid-session."""
    if not shutil.which("resolvectl"): return names_work()
    for d in ("example.com", "surfshark.com"):
        try:
            if run(["resolvectl", "query", "-4", "--cache=no", d], 8).returncode == 0: return True
        except (OSError, RuntimeError, subprocess.SubprocessError): pass
    try: resolved = run(["systemctl", "-q", "is-active", "systemd-resolved"], 5).returncode == 0
    except (OSError, RuntimeError, subprocess.SubprocessError): resolved = True
    return False if resolved else names_work()


def next_clean_dns():
    """Move on to the next CleanWeb DNS. Returns the names of the old and the new one."""
    n = clean_level(); set_clean_level(n + 1)
    return CLEAN_DNS[n][0], f"{CLEAN_DNS[n + 1][0]}'s" if n + 1 < len(CLEAN_DNS) else "Surfshark's (no ad blocking)"


def wg_conf(pub, ip, allowed, address, dns=None, mtu=None, key=None):
    key = key or KEYFILE.read_text().strip()
    return ("[Interface]\n" f"Address = {address}\nPrivateKey = {key}\n"
            + (f"DNS = {', '.join(dns)}\n" if dns else "") + (f"MTU = {mtu}\n" if mtu else "")
            + f"\n[Peer]\nPublicKey = {pub}\nAllowedIPs = {allowed}\nEndpoint = {ip}:51820\nPersistentKeepalive = 25\n")


def ensure_keepalive(text):
    """Surfshark's downloaded configs (dedicated IP included) have no PersistentKeepalive. Behind NAT/CGNAT the
    router forgets the idle UDP mapping and the tunnel stalls for a moment (calls drop and reconnect)."""
    if re.search(r"(?im)^\s*PersistentKeepalive\s*=", text):
        return text
    return re.sub(r"(?im)^(\s*Endpoint\s*=.*)$", r"\1\nPersistentKeepalive = 25", text)


def secret_dir():
    """A new private folder for a file with a key or password. Never a shared, guessable path in /tmp."""
    return tempfile.TemporaryDirectory(prefix="tidewire-", dir=os.environ.get("XDG_RUNTIME_DIR") or None)


def nm_import(name, kind, text, suffix):
    with secret_dir() as d:
        f = Path(d) / f"{name}{suffix}"               # nmcli names the connection after the file
        _write_private(f, text)
        nm("connection", "import", "type", kind, "file", str(f))


def nm_up(name, password=None):
    if password is None:
        return nm("-w", "25", "connection", "up", name, timeout=30)
    with secret_dir() as d:
        pf = Path(d) / "pw"
        _write_private(pf, f"vpn.secrets.password:{password}\n")
        return nm("-w", "25", "connection", "up", name, "passwd-file", str(pf), timeout=30)


def nm_set_private(name, prop, value, check):
    """Set a connection property that must not show up in the process list: nmcli reads it from stdin."""
    if any(c in value for c in "\r\n"):
        raise RuntimeError("The service username can't contain a line break.")
    nm("connection", "edit", "id", name, input=f"set {prop} {value}\nsave persistent\nquit\n")
    # the editor exits successfully even when a line fails, so look at what was saved
    if check not in nm("-g", prop, "connection", "show", "id", name):
        raise RuntimeError("NetworkManager didn't save the service username.")


def install_ikev2():
    """Install NetworkManager's strongSwan plugin. Plain pkexec, so it always asks for an admin password."""
    for mgr, args in (("pacman", ["-S", "--needed", "--noconfirm", "networkmanager-strongswan"]),
                      ("apt-get", ["install", "-y", "network-manager-strongswan", "libcharon-extra-plugins"]),
                      ("dnf", ["install", "-y", "NetworkManager-strongswan"])):
        path = shutil.which(mgr)
        if path:
            r = run(["pkexec", path, *args], 900)
            if r.returncode:
                raise RuntimeError((r.stderr or r.stdout).strip() or "Installation was cancelled.")
            return "IKEv2 support installed."
    raise RuntimeError("Install NetworkManager's strongSwan plugin with your package manager.")


# Root copies both files into its own folder first and checks them there, so nothing can change them
# between the check and the install.
INSTALL_SCRIPT = """set -eu
umask 077
t=$(mktemp -d /run/tidewire-install.XXXXXX)
trap 'rm -rf "$t"' EXIT
cp -- "$1" "$t/tidewire-helper"
cp -- "$2" "$t/policy"
printf '%s  %s\\n' "$3" "$t/tidewire-helper" "$4" "$t/policy" | sha256sum -c --quiet - >/dev/null
/usr/bin/python3 -I "$t/tidewire-helper" install "$t/policy"
"""


def install_command():
    src = Path(__file__).resolve().parent
    return ["pkexec", "/bin/sh", "-c", INSTALL_SCRIPT, "tidewire-install", str(src / "tidewire-helper"),
            str(src / "io.github.akiq1776.tidewire.helper.policy"), HELPER_SHA256, POLICY_SHA256]


def dns_mods(st, full_tunnel=True):
    if not full_tunnel:
        return ["ipv4.ignore-auto-dns", "yes"]
    dot = ["connection.dns-over-tls", "yes" if clean_dns(st) else "default"]
    return dot + ["ipv4.dns", ",".join(dns_for(st)), "ipv4.ignore-auto-dns", "yes",
            "ipv4.dns-priority", "-100", "ipv4.dns-search", "~."]


def teardown():
    existing = set(nm("-t", "-f", "NAME", "connection", "show", check=False).split())
    for c in (WG, OVPN, IKE, HOP):            # inner tunnels first
        if c in existing:
            nm("connection", "down", c, check=False)
            nm("connection", "delete", c, check=False)


def up_wireguard(loc, ip, st, entry=None, entry_ip=None):
    custom = loc["kind"] in OWN
    only = st["bypass_mode"] == "only" and (st["bypass_sites"] or st["bypass_apps"])
    sites = bypass_ips(st) if st["bypass_sites"] else []
    allowed = "0.0.0.0/0"
    mtu = 1280 if st["small_packets"] else (1340 if entry else None)
    if entry:                                  # outer tunnel only carries packets to the exit server
        nm_import(HOP, "wireguard", wg_conf(entry["pub"], entry_ip, f"{ip}/32", "10.14.0.2/32"), ".conf")
        nm("connection", "modify", HOP, "connection.autoconnect", "no", "ipv6.method", "disabled",
           "wireguard.fwmark", str(MARK), "ipv4.ignore-auto-dns", "yes")
        nm_up(HOP)
    if custom:
        text = Path(loc["file"]).read_text()
        text = re.sub(r"(?m)^DNS\s*=.*$", "DNS = " + ", ".join(dns_for(st)), text)
        text = ensure_keepalive(text)
    else:
        text = wg_conf(loc["pub"], ip, allowed, ADDRESS, dns_for(st), mtu)
    nm_import(WG, "wireguard", text, ".conf")
    mods = ["connection.autoconnect", "no", "ipv6.method", "disabled", "wireguard.fwmark", str(MARK)]
    mods += dns_mods(st, full_tunnel=not only)
    rules = []
    if only:      # reverse split: the tunnel gets its own table; only listed apps/sites are routed to it
        mods += ["wireguard.ip4-auto-default-route", "no", "ipv4.route-table", str(VPNTABLE)]
        rules.append(f"priority 30900 fwmark {VPNMARK} table {VPNTABLE}")
        rules += [f"priority 30901 to {s} table {VPNTABLE}" for s in sites]
    if not only:  # NM ignores wireguard.fwmark with its auto default route, so route bypass-marked packets explicitly
        rules.append(f"priority 30800 fwmark {MARK} table 254")
    if st["icmp_bypass"] and not only:
        rules.append("priority 31000 ipproto 1 table 254")
    if sites and not only:
        rules += [f"priority 30990 to {s} table 254" for s in sites]
    mods += ["ipv4.routing-rules", ", ".join(rules)]
    nm("connection", "modify", WG, *mods)
    nm_up(WG)
    return WG


def ovpn_text(host, ip, tcp, st):
    if not OVPN_ZIP.exists() or time.time() - OVPN_ZIP.stat().st_mtime > 7 * 86400:
        try:
            OVPN_ZIP.write_bytes(_get(OVPN_URL, 30))
        except Exception:
            if not OVPN_ZIP.exists():
                raise RuntimeError("Couldn't download Surfshark's OpenVPN configs.")
    proto = "tcp" if tcp else "udp"
    with zipfile.ZipFile(OVPN_ZIP) as z:
        names = z.namelist()
        name = f"{host}_{proto}.ovpn"
        if name not in names:                  # NoBorders servers reuse a regular config template
            name = next(n for n in names if n.endswith(f"_{proto}.ovpn"))
        t = z.read(name).decode()
    port = "1443" if tcp else "1194"
    t = re.sub(r"(?m)^remote .*$", f"remote {ip} {port}", t)
    t = re.sub(r"(?m)^(remote-random|dev .*)$", "", t)
    t = "dev tdwovpn\ndev-type tun\n" + t
    if st["small_packets"]:
        t = re.sub(r"(?m)^tun-mtu .*$", "tun-mtu 1280", t)
        t = re.sub(r"(?m)^mssfix .*$", "mssfix 1200", t)
    return t


def up_openvpn(loc, ip, st, tcp):
    user, pw = creds()
    if not user:
        raise RuntimeError("OpenVPN needs your service credentials: Settings → Service credentials.")
    nm_import(OVPN, "openvpn", ovpn_text(loc["host"], ip, tcp, st), ".ovpn")
    nm("connection", "modify", OVPN, "connection.autoconnect", "no", "ipv6.method", "disabled",
       "+vpn.data", "password-flags=0", *dns_mods(st))
    nm_set_private(OVPN, "vpn.user-name", user, user)
    nm_up(OVPN, pw)
    return OVPN


def up_ikev2(loc, ip, st):
    user, pw = creds()
    if not user:
        raise RuntimeError("IKEv2 needs your service credentials: Settings → Service credentials.")
    if not Path("/usr/lib/NetworkManager/VPN/nm-strongswan-service.name").exists():
        raise RuntimeError("IKEv2 support isn't installed: Settings → Install IKEv2 support.")
    if "," in user:
        raise RuntimeError("The service username can't contain a comma.")
    data = f"address={loc['host']},method=eap,virtual=yes,encap=yes,ipcomp=no,password-flags=0"
    if IKE_CA.exists():
        data += f",certificate={IKE_CA}"
    nm("connection", "add", "type", "vpn", "con-name", IKE, "vpn-type", "strongswan",
       "vpn.data", data, "connection.autoconnect", "no", "ipv6.method", "disabled", *dns_mods(st))
    nm_set_private(IKE, "vpn.data", f"user={user}", f"user = {user}")
    nm_up(IKE, pw)
    return None


# ---------------------------------------------------------------- browser location
# The user's browsers follow the VPN server: its time zone, and its position (Firefox family) or no position at all
# (Chromium family, whose policy can only block). Read when a browser starts; the system clock never changes.
def _browser(name, programs=(), menus=(), exe="", policy="", profiles=()):
    """programs: its commands. menus: its .desktop names. exe: how its real program path ends. policy: whose managed
    policy it reads. profiles: where its Firefox-style profiles are (in the home folder)."""
    return {"name": name, "programs": programs, "menus": menus, "exe": exe, "policy": policy, "profiles": profiles}


BROWSERS = {
    "brave": _browser("Brave", ("brave-browser-stable", "brave-browser", "brave"), ("brave-browser", "com.brave.Browser"),
                      r"/(brave\.com/brave|brave-bin|brave-browser)/brave", "brave"),
    "brave-origin": _browser("Brave Origin", ("brave-origin-stable", "brave-origin"), ("brave-origin", "com.brave.Origin"),
                             r"/brave-origin(-bin)?/brave(-origin)?", "brave"),
    "chrome": _browser("Google Chrome", ("google-chrome-stable", "google-chrome"), ("google-chrome", "com.google.Chrome"),
                       r"/google/chrome/chrome", "chrome"),
    "chromium": _browser("Chromium", ("chromium", "chromium-browser"), ("chromium", "chromium-browser", "chromium_chromium"),
                         r"/(chromium|chromium-browser)/(chromium|chromium-browser|chrome)", "chromium"),
    "edge": _browser("Microsoft Edge", ("microsoft-edge-stable", "microsoft-edge"), ("microsoft-edge", "com.microsoft.Edge"),
                     r"/msedge/msedge", "edge"),
    "vivaldi": _browser("Vivaldi", ("vivaldi-stable", "vivaldi"), ("vivaldi-stable", "vivaldi"), r"/vivaldi/vivaldi-bin", "vivaldi"),
    "firefox": _browser("Firefox", ("firefox", "firefox-esr"), ("firefox", "firefox-esr", "firefox_firefox", "org.mozilla.firefox"),
                        r"/firefox(-esr)?(-bin)?", profiles=(".mozilla/firefox", ".config/mozilla/firefox",
                                                              "snap/firefox/common/.mozilla/firefox")),
    "librewolf": _browser("LibreWolf", ("librewolf",), ("librewolf",), r"/librewolf(-bin)?",
                          profiles=(".librewolf", ".config/librewolf/librewolf")),
}
FLATPAKS = {"com.brave.Browser": "Brave", "com.google.Chrome": "Google Chrome", "org.chromium.Chromium": "Chromium",
            "io.github.ungoogled_software.ungoogled_chromium": "Ungoogled Chromium", "com.microsoft.Edge": "Microsoft Edge",
            "com.vivaldi.Vivaldi": "Vivaldi", "org.mozilla.firefox": "Firefox", "io.gitlab.librewolf-community": "LibreWolf"}
for _id, _name in FLATPAKS.items():          # a Flatpak goes by its app id
    BROWSERS[_id] = _browser(_name + " (Flatpak)", menus=(_id,), profiles={
        "org.mozilla.firefox": (f".var/app/{_id}/.mozilla/firefox", f".var/app/{_id}/config/mozilla/firefox"),
        "io.gitlab.librewolf-community": (f".var/app/{_id}/.librewolf", f".var/app/{_id}/config/librewolf/librewolf")}.get(_id, ()))
FIRST_THREE = ("brave", "brave-origin", "firefox")      # what "on" meant before browsers could be chosen
MENU_DIRS = [Path(d) for d in ("/usr/share/applications", "/usr/local/share/applications", "/var/lib/snapd/desktop/applications")]
FLATPAK_DIRS = [Path("/var/lib/flatpak"), Path.home() / ".local" / "share" / "flatpak"]
ZONES = Path("/usr/share/zoneinfo/zone.tab")
TZFILE = CFG / "browser.env"          # "TZ=...", for a shell and for systemd
ETC = Path("/etc")
POLICY_DIRS = {"brave": ("brave",), "chrome": ("opt/chrome",), "chromium": ("chromium", "chromium-browser"),
               "edge": ("opt/edge",), "vivaldi": ("vivaldi",)}           # the root helper has the same list
OURS = "Tidewire location match"        # marks every file and block we may change or remove
GEO_BLOCK = re.compile(rf"// {OURS}: begin\n.*?// {OURS}: end\n", re.S)
GEO_SAVED = re.compile(r'^user_pref\("geo\.provider\.(?:network\.url|use_geoclue)",.*\n', re.M)
TZ_FIX = {("US", c): "America/" + z for z, cities in (        # where the nearest zone city is in another zone
    ("New_York", ("Atlanta", "Buffalo", "Charlotte", "Miami")), ("Denver", ("Salt Lake City",)),
    ("Chicago", ("Dallas", "Houston", "Kansas City", "Nashville")), ("Los_Angeles", ("Bend", "Seattle")))
    for c in cities}
TZ_FIX["DE", "Frankfurt am Main"] = "Europe/Berlin"


def timezone(loc):
    """The server's time zone: the nearest zone city in its country (tzdata's zone.tab). None if unknown."""
    if (loc.get("cc"), loc.get("city")) in TZ_FIX: return TZ_FIX[(loc["cc"], loc["city"])]
    if loc.get("lat") is None or loc.get("lon") is None: return None
    def deg(sign, d, m, sec): return (-1 if sign == "-" else 1) * (int(d) + int(m) / 60 + int(sec or 0) / 3600)
    best = None
    try: rows = ZONES.read_text().splitlines()
    except OSError: return None
    for row in rows:
        cc, _, rest = row.partition("\t"); pos, _, name = rest.partition("\t")
        m = cc == loc["cc"] and re.fullmatch(r"([+-])(\d\d)(\d\d)(\d\d)?([+-])(\d{3})(\d\d)(\d\d)?", pos)
        if not m: continue
        g = m.groups(); y, x = deg(*g[:4]), deg(*g[4:])
        d = (y - loc["lat"]) ** 2 + ((x - loc["lon"]) * math.cos(math.radians(y))) ** 2
        if best is None or d < best[0]: best = (d, name.split("\t")[0])
    return best and best[1]


def running_browsers():
    """{open browser: when it was started}. (Not its TZ: Chromium wipes its own environment.)"""
    found = {}
    try: boot = int(re.search(r"^btime (\d+)", Path("/proc/stat").read_text(), re.M)[1])
    except (OSError, TypeError): return found
    for p in Path("/proc").glob("[0-9]*/exe"):
        try:
            exe = os.readlink(p)
            if exe.startswith("/app/"):                  # a Flatpak
                app = re.search(r"^name=(.*)$", p.with_name("root").joinpath(".flatpak-info").read_text(), re.M)
                b = app[1] if app and app[1] in FLATPAKS else None
            else: b = next((k for k, x in BROWSERS.items() if x["exe"] and re.search(x["exe"] + "$", exe)), None)
            if not b or re.search(rb"[\0 ](--type=|-contentproc)|crashpad", p.with_name("cmdline").read_bytes()): continue
            ticks = int(p.with_name("stat").read_text().rpartition(")")[2].split()[19])
        except OSError: continue                       # gone, or another user's
        start = boot + ticks / os.sysconf("SC_CLK_TCK"); found[b] = min(start, found.get(b, start))
    return found


def outdated(browser):
    """Open since before its place last changed."""
    try: return running_browsers()[browser] < TZFILE.stat().st_mtime - 1      # the clock ticks above are a bit coarse
    except (KeyError, OSError): return False


def matched_place():
    """(city, time zone) the browsers are set to, or None."""
    try: city, tz = re.fullmatch(r"# (.*)\nTZ=(.*)\n", TZFILE.read_text()).groups()
    except (OSError, AttributeError): return None
    return city, tz


def programs(browser):
    """{command: its real path}, looking past our own start scripts."""
    ours = str(Path.home() / ".local" / "bin")
    path = os.pathsep.join(d for d in os.environ.get("PATH", "").split(os.pathsep) if d and d.rstrip("/") != ours)
    return {c: p for c in BROWSERS[browser]["programs"] if (p := shutil.which(c, path=path))}


def installed_browsers():
    """The browsers on this PC that we can set, in the order of BROWSERS."""
    return [b for b in BROWSERS if (any((d / "app" / b).is_dir() for d in FLATPAK_DIRS) if b in FLATPAKS else programs(b))]


def chosen_browsers():
    """The installed browsers that should match the server."""
    st = settings()
    if not st["match_location"]: return []
    return [b for b in installed_browsers() if b in (FIRST_THREE if st["match_browsers"] is None else st["match_browsers"])]


def menu_entry(name, flatpak=False):
    """The menu entry of that name ("" if there is none). flatpak: also look at those of Flatpak apps."""
    for d in [*MENU_DIRS, *(f / "exports" / "share" / "applications" for f in FLATPAK_DIRS if flatpak)]:
        try: return (d / f"{name}.desktop").read_text(errors="replace")
        except OSError: pass
    return ""


def your_browser():
    """(browser, name) the user is on: the default one, unless only others are open. (None, name) if we can't set it."""
    try: menu = run(["xdg-settings", "get", "default-web-browser"], 5).stdout.strip().removesuffix(".desktop")
    except (OSError, RuntimeError): menu = ""
    has = installed_browsers()
    default = next((b for b in has if menu in BROWSERS[b]["menus"] and (b in FLATPAKS or menu_entry(menu))), None)
    up = running_browsers(); now = [b for b in has if b in up]
    b = default if default in now or not now else now[0]
    if b: return b, BROWSERS[b]["name"]
    name = re.search(r"^Name=(.+)$", menu_entry(menu, True), re.M) if menu else None
    if name: return None, name[1].strip()
    return (has[0], BROWSERS[has[0]]["name"]) if has else (None, "")


def starter_files(browser):
    """(start scripts, menu entries, additions to the units systemd starts it with). A login entry calls the browser
    by full path, past the script, so it needs the last one."""
    x = BROWSERS[browser]; h = Path.home()
    if browser in FLATPAKS: return {}, {}, {}
    return ({c: h / ".local" / "bin" / c for c in x["programs"]},
            {n: h / ".local" / "share" / "applications" / f"{n}.desktop" for n in x["menus"]},
            {n: h / ".config" / "systemd" / "user" / ("app-" + n.replace("-", "\\x2d") + "@.service.d") /
             "20-tidewire-location.conf" for n in x["menus"]})


def is_ours(f):
    try: return OURS in f.read_text(errors="replace")
    except OSError: return False


def write_starters(browser):
    """Every way this browser gets started sets TZ. The user's own files of that name are left alone.
    True if systemd has to read its units again."""
    import shlex
    scripts, menus, units = starter_files(browser); real = programs(browser); texts = {}
    for c, p in real.items():
        texts[scripts[c]] = f"""#!/bin/sh
# {OURS}: opens the browser with the VPN server's time zone. Turn it off in Tidewire.
f={shlex.quote(str(TZFILE))}
[ -r "$f" ] && . "$f" && export TZ
exec {shlex.quote(p)} "$@"
"""
    names = "|".join(re.escape(c) for c in real)
    for n in menus:
        entry = menu_entry(n)
        if not entry: continue
        texts[menus[n]] = f"# {OURS}\n" + re.sub(rf"^(Exec=(?:env (?:\S+=\S* )*)?)(?:/\S*/)?({names})(?=\s|$)",
                                                lambda m: m[1] + str(scripts[m[2]]), entry, flags=re.M)
        texts[units[n]] = f"# {OURS}\n[Service]\nEnvironmentFile=-{str(TZFILE).replace('%', '%%')}\n"
    reload = False
    for f, text in texts.items():
        if f.is_symlink() or (f.exists() and not is_ours(f)): continue
        if f.exists() and f.read_text() == text: continue
        f.parent.mkdir(parents=True, exist_ok=True)
        _atomic(f, text)
        if text.startswith("#!"): f.chmod(0o755)
        reload = reload or f in units.values()
    return reload


def remove_starters(browser):
    gone = False
    for group in starter_files(browser):
        for f in group.values():
            if not is_ours(f): continue
            f.unlink(); gone = True
            if f.suffix == ".conf" and not any(f.parent.iterdir()): f.parent.rmdir()
    return gone


def flatpak_zone(app, tz):
    """TZ in the user's own Flatpak override file, which every start of the app reads. tz "": take ours out again."""
    import configparser
    f = Path.home() / ".local" / "share" / "flatpak" / "overrides" / app
    c = configparser.RawConfigParser(delimiters=("=",), strict=False); c.optionxform = str
    try: c.read_string(f.read_text() if f.exists() else "")
    except configparser.Error: return
    old = c.get("Environment", "TZ", fallback=None); place = matched_place()
    if tz:
        if not c.has_section("Environment"): c.add_section("Environment")
        c.set("Environment", "TZ", tz)
    elif old and place and old == place[1]:
        c.remove_option("Environment", "TZ")
        if not c.options("Environment"): c.remove_section("Environment")
    if c.get("Environment", "TZ", fallback=None) == old: return
    if not c.sections(): f.unlink(); return
    f.parent.mkdir(parents=True, exist_ok=True); tmp = f.with_name(f.name + ".tidewire")
    with tmp.open("w") as out: c.write(out, space_around_delimiters=False)
    os.replace(tmp, f)


def firefox_profiles(browser):
    for d in BROWSERS[browser]["profiles"]:
        yield from (p.parent for p in (Path.home() / d).glob("*/prefs.js"))


def write_firefox(browser, lat=None, lon=None):
    """Fixed position in every Firefox profile's user.js, read at the next start. Without one: take it out again."""
    block = ""
    if lat is not None:
        url = "data:application/json," + json.dumps({"location": {"lat": lat, "lng": lon}, "accuracy": 2000})
        block = (f"// {OURS}: begin\nuser_pref(\"geo.provider.network.url\", {json.dumps(url)});\n"
                 f"user_pref(\"geo.provider.use_geoclue\", false);\n// {OURS}: end\n")
    for prof in firefox_profiles(browser):
        f = prof / "user.js"
        old = f.read_text() if f.exists() else ""
        rest = GEO_BLOCK.sub("", old)
        if not block and rest != old:                   # Firefox copied the values here; it is closed (checked)
            prefs = prof / "prefs.js"; _atomic(prefs, GEO_SAVED.sub("", prefs.read_text())); prefs.chmod(0o600)
        new = rest + ("\n" if block and rest and not rest.endswith("\n") else "") + block
        if new == old: continue
        if new: _atomic(f, new); f.chmod(0o600)
        else: f.unlink()


def match_location(loc):
    """Point the browsers at this server. Called before the tunnel comes up, so a browser waiting for it is right."""
    mine = chosen_browsers(); tz = timezone(loc) if mine else None
    if not tz: return                                   # off, or an own config of unknown place: keep the last one
    city = re.sub(r"[^\w .'-]", " ", loc["city"])         # a shell reads this file, so nothing else gets in
    new = f"# {city}\nTZ={tz}\n"; old = TZFILE.read_text() if TZFILE.exists() else ""
    if old != new: _atomic(TZFILE, new)                 # its date says which open browsers are out of date
    reload = False
    for b in mine:
        if b in FLATPAKS: flatpak_zone(b, tz)
        else: reload = write_starters(b) or reload
        write_firefox(b, loc["lat"], loc["lon"])
    if reload: run(["systemctl", "--user", "daemon-reload"])
    if old != new:
        names = " and ".join(BROWSERS[b]["name"] for b in running_browsers() if b in mine)
        if names: notify(f"Reopen {names}", "It still has the previous location and time zone. Close it fully and open it again.")


def policies():
    """Whose location policy is in place."""
    return {k for k, dirs in POLICY_DIRS.items() if all((ETC / d / "policies/managed/tidewire-location.json").exists() for d in dirs)}


def set_policies(want):
    """Block the location in exactly these browser families, through the root helper (asks for a password)."""
    if want == policies(): return
    try: current = hashlib.sha256(Path(HELPER).read_bytes()).hexdigest() == HELPER_SHA256
    except OSError: current = False
    if not current: raise RuntimeError("Click Install / update root helper in Settings first, then try again.")
    helper("admin", "location", *sorted(want))


def browser_state(b):
    """One line on what websites get from this browser."""
    x = BROWSERS[b]; place = matched_place(); city = place[0] if place else "server's"
    zone = "" if "librewolf" in b else f"{city} time zone, "
    if x["profiles"]: what = zone + (f"location shows {city}" if place else "server's location") + ("" if zone else ". LibreWolf hides the time zone itself")
    elif x["policy"]: what = zone + "location hidden"
    else: what = f"{city} time zone. A Flatpak's location can't be hidden: choose Block when a website asks"
    if b not in chosen_browsers(): return what
    if x["policy"] and x["policy"] not in policies(): return "⚠ can still share your real location. Turn it off and on again"
    if place and outdated(b): return "⚠ close it fully and open it again to update it"
    return what


def match_info(mine=None):
    """What the browser location window says first, about the browser the user is on."""
    b, name = mine or your_browser(); place = matched_place()
    if not name: return "No web browser was found on this PC."
    if not b:
        known = ", ".join(x["name"] for k, x in BROWSERS.items() if k not in FLATPAKS)
        return f"Your browser is {name}. Tidewire can't change its location yet.\n\nIt works with {known}."
    if b not in chosen_browsers():
        return (f"Your browser is {name}. Websites can ask it where you are and read its time zone. That can give away "
                "your real location, even with the VPN on.\n\nTurn this on to make it fit your VPN server.")
    if not place: return f"On. {name} will match after you connect to a server."
    return f"Your browser, {name}, is set to match your VPN server: {place[0]}."


TEST_PAGE = """<!doctype html><meta charset="utf-8"><title>Tidewire browser test</title>
<style>body{font:18px/1.6 sans-serif;max-width:34em;margin:12vh auto;padding:0 1em;background:#14161a;color:#e6e6e6;white-space:pre-line}</style>
<body>Testing…<script>
(async () => {
  const out = {tz: Intl.DateTimeFormat().resolvedOptions().timeZone};
  try { out.permission = (await navigator.permissions.query({name: "geolocation"})).state; } catch (e) {}
  if (ASK && out.permission !== "denied") {
    document.body.textContent = "Your browser asks if this page may know your location. Click Allow.\\n\\nIt gets the VPN server's location, not yours, and this page stays on your PC.";
    await new Promise(r => navigator.geolocation.getCurrentPosition(
      p => { out.lat = p.coords.latitude; out.lon = p.coords.longitude; r(); }, e => { out.error = e.code; r(); }, {timeout: 60000}));
  }
  const r = await fetch(location.href, {method: "POST", body: JSON.stringify(out)});
  document.body.textContent = (await r.text()) + "\\n\\nYou can close this tab.";
})();
</script>"""


def test_verdict(browser, got):
    """(works, text) from what the test page saw in this browser."""
    x = BROWSERS[browser]; city, tz = matched_place() or ("", ""); lines = []; ok = True
    def line(good, text):
        nonlocal ok
        ok = ok and good; lines.append(("✓ " if good else "⚠ ") + text)
    if "librewolf" in browser: line(True, "Time zone: hidden by LibreWolf")
    elif got.get("tz") == tz: line(True, f"Time zone: {city}")
    else: line(False, "Time zone: not the VPN server's")
    if x["profiles"]:
        want = next((re.search(r'lat\\?": *(-?[\d.]+), *\\?"lng\\?": *(-?[\d.]+)', t) for p in firefox_profiles(browser)
                     if is_ours(p / "user.js") for t in [(p / "user.js").read_text()]), None)
        at = got.get("lat"), got.get("lon")
        if None in at:
            line(got.get("error") in (None, 1), "Location: refused, so this page got none" if got.get("error") in (None, 1) else "Location: no answer")
        else: line(bool(want) and all(abs(a - float(b)) < 0.01 for a, b in zip(at, want.groups())), f"Location: {city}" if want and
                   all(abs(a - float(b)) < 0.01 for a, b in zip(at, want.groups())) else "Location: not the VPN server's")
    elif x["policy"]: line(got.get("permission") == "denied", "Location: hidden" if got.get("permission") == "denied" else "Location: websites can ask for it")
    else: line(got.get("permission") == "denied", "Location: " + ("hidden" if got.get("permission") == "denied" else "websites can ask for it, choose Block"))
    return ok, "\n".join([f"It works in {x['name']}." if ok else f"Not right yet in {x['name']}.", "", *lines,
                          *(["", "Close the browser fully, open it again and repeat the test."] if any(
                              l.startswith("⚠") and "choose Block" not in l for l in lines) else [])])


def open_in(browser, url):
    if browser in FLATPAKS: cmd = ["flatpak", "run", browser, url]
    else:
        ours = [f for f in starter_files(browser)[0].values() if is_ours(f)]
        cmd = [str(ours[0]) if ours else next(iter(programs(browser).values())), url]
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def test_browser(browser, opener=open_in, wait=90):
    """Show a page from this PC in the browser and look at what it sees. Nothing leaves the PC or is kept."""
    import http.server, secrets
    name = BROWSERS[browser]["name"]; path = "/" + secrets.token_urlsafe(16); done = threading.Event(); result = []
    page = TEST_PAGE.replace("ASK", "true" if BROWSERS[browser]["profiles"] else "false").encode()
    class Page(http.server.BaseHTTPRequestHandler):
        timeout = 10
        def answer(self, code, body=b"", kind="text/html"):
            self.send_response(code); self.send_header("Content-Type", kind + "; charset=utf-8"); self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def do_GET(self): self.answer(200, page) if self.path == path else self.answer(404)
        def do_POST(self):
            size = self.headers.get("Content-Length", "")
            if self.path != path or not size.isdigit() or int(size) > 2000: return self.answer(404)
            try: res = test_verdict(browser, dict(json.loads(self.rfile.read(int(size)))))
            except (ValueError, TypeError): return self.answer(400)
            self.answer(200, res[1].encode(), "text/plain"); result.append(res); done.set()
        def log_message(self, *a): pass
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page) as srv:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            opener(browser, f"http://127.0.0.1:{srv.server_port}{path}")
            if not done.wait(wait): raise RuntimeError(f"{name} didn't answer. If a tab opened there, look for a question in it, then test again.")
        finally: srv.shutdown()
    return result[0]


def match_button(mine):
    """The button on the home screen."""
    b, name = mine; place = matched_place()
    if not name: return "Browser location"
    if not b: return f"{name} location: not supported yet"
    if b not in chosen_browsers(): return f"{name} location: not hidden"
    if not place: return f"{name} location: on"
    return f"{name}: " + (f"reopen it to match {place[0]}" if browser_state(b).startswith("⚠ close") else f"matches {place[0]}")


def set_match_location(names):
    """Make exactly these browsers match the server (none: turn it off). Returns what to tell the user."""
    has = installed_browsers(); names = [b for b in has if b in names]
    drop = [b for b in BROWSERS if b not in names]      # also one that was uninstalled since
    for b in running_browsers():
        if b in drop and any(is_ours(p / "user.js") for p in firefox_profiles(b)):
            raise RuntimeError(f"Close {BROWSERS[b]['name']} first, then turn it off.")
    want = {BROWSERS[b]["policy"] for b in names} - {""}
    if policies() - want: set_policies(want)            # refusing the password leaves everything as it was
    if set(names) - set(chosen_browsers()): TZFILE.unlink(missing_ok=True)      # new ones need reopening: a new date
    st = settings(); st["match_location"] = bool(names); st["match_browsers"] = names; save_settings(st)
    reload = False
    for b in drop:
        if b in FLATPAKS: flatpak_zone(b, "")
        else: reload = remove_starters(b) or reload
        write_firefox(b)
    if reload: run(["systemctl", "--user", "daemon-reload"])
    if not names:
        TZFILE.unlink(missing_ok=True)
        return "Browser location is off. Close your browser fully and open it again."
    s = session(); locs = fetch_locations(cached=True)
    loc = next((l for l in locs if l["id"] == (s["id"] if s else load_state()["last"])), None)
    if loc: match_location(loc)
    try: set_policies(want)
    except RuntimeError as e:
        raise RuntimeError(f"The time zone is set, but websites can still ask for your location.\n{e}")
    text = " and ".join(filter(None, [", ".join(BROWSERS[b]["name"] for b in names[:-1]), BROWSERS[names[-1]]["name"]]))
    return f"Browser location is on for {text}. Close them fully and open them again." if len(names) > 1 else \
        f"Browser location is on for {text}. Close it fully and open it again."


def connect(loc, avoid_ip=None, proto=None, noborders=None):
    """One attempt with one protocol. True if traffic gets through. Use connect_fallback, which cleans up."""
    if official_app_up():
        raise RuntimeError("The official Surfshark app is connected. Quit it first.")
    st = settings()
    locs = fetch_locations(cached=True)
    proto = proto or ("wireguard" if st["protocol"] == "auto" else st["protocol"])
    target = loc
    nbon = st["noborders"] if noborders is None else noborders
    if nbon and loc["kind"] not in OWN:
        nb = [l for l in locs if l["kind"] == "noborders"]
        same = [l for l in nb if l["cc"] == loc["cc"]]
        target = (same or sorted(nb, key=lambda l: l["load"]))[0]
        proto = "openvpn-tcp"
    if loc["kind"] in OWN:
        proto = "wireguard"
    entry = find(locs, st["multihop_entry"]) if st["multihop_entry"] and proto == "wireguard" and loc["kind"] not in OWN else None
    if entry and entry["id"] == loc["id"]:
        entry = None
    if loc["kind"] in OWN:
        m = re.search(r"Endpoint\s*=\s*([^:\s]+)", Path(loc["file"]).read_text())
        host = m.group(1) if m else "the server (no Endpoint in the config file)"
        ips = ([host] if is_ip(host) else resolve(host)) if m else []
    else:
        host = target["host"]; ips = resolve(host)
    if not ips:
        raise RuntimeError(f"Couldn't find the address of {host}, and none is saved from earlier")
    choices = [i for i in ips if i != avoid_ip] or ips
    ip = random.choice(choices)
    entry_ips = resolve(entry["host"]) if entry else []
    if entry and not entry_ips:
        raise RuntimeError(f"Couldn't find the address of the MultiHop entry server {entry['host']}")
    entry_ip = random.choice(entry_ips) if entry else None
    servers = [ip + "/32"] + ([entry_ip + "/32"] if entry_ip else [])
    if proto == "ikev2":
        servers += [i + "/32" for i in ips]
    sites = bypass_ips(st)
    if proto != "wireguard" and not creds()[0]:
        raise RuntimeError(("NoBorders" if nbon else PROTOCOLS[proto]) +
                           " needs your service credentials: Settings → Service credentials.")
    if proto == "ikev2" and not IKEV2_READY():
        raise RuntimeError("IKEv2 support isn't installed: Settings → Install IKEv2 support.")
    prev = session()
    if prev:
        log_session(prev, "Rotating IP" if avoid_ip else "Reconnected" if prev["id"] == loc["id"] else "Switched server")
    teardown()
    try: match_location(target)
    except (OSError, ValueError, RuntimeError) as e: notify("Browser location failed", f"Your browsers may show another place. {e}")
    only = st["bypass_mode"] == "only"          # kill switch is armed before the tunnel comes up
    fw_apply([] if only else sites, connected=True, endpoints=servers, guard=sites if only else [])
    if proto == "wireguard":
        iface = up_wireguard(loc, ip, st, entry, entry_ip)
    elif proto.startswith("openvpn"):
        iface = up_openvpn(target, ip, st, tcp=proto == "openvpn-tcp")
    else:
        iface = up_ikev2(target, ip, st)
    _atomic(SESSION, json.dumps({"id": loc["id"], "label": label(loc), "proto": proto, "iface": iface,
                                 "ip": ip, "start": time.time(), "hop": entry and label(entry),
                                 "noborders": target is not loc}))
    s = load_state()
    ok = tunnel_works()
    if ok:
        s["last"] = loc["id"]                    # last *working* server: used for reconnects and crash recovery
    s["recent"] = ([loc["id"]] + [r for r in s["recent"] if r != loc["id"]])[:4]
    save_state(s)
    return ok


class Cancelled(Exception):
    """Stopped on request. With the argument "swap" nothing was cleaned up: another connect follows at once."""


def connect_fallback(loc, avoid_ip=None, report=lambda msg: None, cancelled=lambda: False, hold=False):
    """Connect with the chosen protocol; if it fails or passes no traffic, try the other usable ones in turn.
    hold: this is a reconnect after a drop, so if everything fails the kill switch keeps blocking."""
    with OP:
        return _connect_fallback(loc, avoid_ip, report, cancelled, hold)


LADDER = ("wireguard", "openvpn-udp", "openvpn-tcp", "ikev2")


def network_id():
    """NetworkManager's own random id for the cable or Wi-Fi connection in use; "" if unknown."""
    try: out = nm("-t", "-f", "UUID,TYPE", "connection", "show", "--active", check=False, timeout=3)
    except (OSError, RuntimeError): return ""
    return next((u for u, _, t in (l.partition(":") for l in out.splitlines())
                 if t in ("802-3-ethernet", "802-11-wireless")), "")


def learned(net):
    """{server id: [protocol, time]} for what Automatic found to work on this network in the last day."""
    d = _json(CACHE / "protocols.json", {}).get(net, {})
    return {k: v for k, v in d.items() if 0 <= time.time() - v[1] < 86400}


def learn(net, sid, proto):
    d = learned(net); old = d.get(sid)
    if not old or old[0] != proto or proto == "wireguard":       # others keep their time, so WireGuard is retried after a day
        d[sid] = [proto, time.time()]
    f = CACHE / "protocols.json"
    _atomic(f, json.dumps({**_json(f, {}), net: d}))


def auto_protocol(net, sid):
    """What to try first: what worked for this server. For another server, a different protocol than WireGuard
    only if the last two servers both needed it: one failure says more about the server than the network."""
    d = learned(net)
    if sid in d: return d[sid][0]
    last = [p for p, _ in sorted(d.values(), key=lambda v: -v[1])[:2]]
    return last[0] if len(last) == 2 and last[0] == last[1] else "wireguard"


def give_up(hold=False):
    """Drop a failed or cancelled attempt. If lifting the kill switch needs a password and that is refused,
    the tunnel still goes and the block stays. Returns False in that case."""
    try:
        disconnect(hold=hold)
    except RuntimeError:
        if not fw_locked(): raise
        teardown(); return False
    return True


def _connect_fallback(loc, avoid_ip, report, cancelled, hold):
    def stop():
        if cancelled() == "swap": raise Cancelled("swap")
        give_up(); raise Cancelled()
    if official_app_up():
        raise RuntimeError("The official Surfshark app is connected. Quit it first.")
    st = settings()
    auto = st["protocol"] == "auto" and not st["noborders"] and loc["kind"] not in OWN
    net = network_id() if auto else ""
    if loc["kind"] in OWN:
        order = [("wireguard", False)]                   # dedicated IP / own config: WireGuard only
    else:
        first = auto_protocol(net, loc["id"]) if auto else "wireguard" if st["protocol"] == "auto" else st["protocol"]
        order = [(x, False) for x in [first] + [x for x in LADDER if x != first]
                 if (x == "wireguard" or creds()[0]) and (x != "ikev2" or IKEV2_READY())]
        if st["noborders"]:                              # NoBorders first, then the regular protocols
            order = [("openvpn-tcp", True)] + order
    errors = []
    for i, (proto, nb) in enumerate(order):
        name = "NoBorders" if nb else PROTOCOLS[proto]
        if cancelled(): stop()
        report(f"Connecting with {name}" if i == 0 else f"{errors[-1].split(':')[0]} failed, trying {name}")
        try:
            ok = connect(loc, avoid_ip, proto, nb)
            tunnel_dns = not (st["bypass_mode"] == "only" and st["bypass_sites"])
            while ok and tunnel_dns and not cancelled() and not names_work():
                if not clean_dns(st):                    # nothing left to switch to
                    if st["cleanweb"]: set_clean_level(0)
                    raise RuntimeError("connected, but the " + ("custom " if st["custom_dns"] else "") +
                                       "DNS server doesn't answer, so websites wouldn't open")
                old, to = next_clean_dns()
                report(f"{old}'s ad-blocking DNS doesn't answer, switching to {to}")
                notify("CleanWeb DNS changed", f"{old}'s server doesn't answer. Using {to} for now.")
                note_drop(f"{old}'s ad-blocking DNS didn't answer", kind="failed")
                ok = connect(loc, avoid_ip, proto, nb)
            if ok:
                if cancelled(): stop()
                if auto: learn(net, loc["id"], proto)
                return name
            errors.append(f"{name}: connected but no traffic got through")
            note_drop(f"{name} connected but no traffic got through", kind="failed")
        except Cancelled:
            raise
        except Exception as e:
            if isinstance(e, RuntimeError) and "official Surfshark app" in str(e):
                raise
            errors.append(f"{name}: {e}")
    if cancelled(): stop()
    if not give_up(hold):
        errors.append("The kill switch is still blocking the internet. Connect again, or use Unblock internet.")
    raise RuntimeError("Couldn't connect to " + label(loc) + ".\n\n" + "\n".join(errors))


def probe_rtt():
    """Round trip in ms to the fastest of three anycast hosts, or None if none answers within 1.5 s.
    The hosts are tried in parallel, so a dead connection is detected in 1.5 s."""
    times = []
    def try_host(host):
        t = time.monotonic()
        try:
            socket.create_connection((host, 443), timeout=1.5).close()
            times.append((time.monotonic() - t) * 1000)
        except OSError:
            pass
    threads = [threading.Thread(target=try_host, args=(h,), daemon=True) for h in ("1.1.1.1", "8.8.8.8", "9.9.9.9")]
    for t in threads: t.start()
    for t in threads: t.join(1.6)
    return round(min(times)) if times else None


def traffic_ok():
    """One quick check that traffic gets through right now."""
    return probe_rtt() is not None


def link_up():
    """Is a real network (cable or Wi-Fi) connected? True when it can't be told (e.g. no NetworkManager)."""
    try:
        out = subprocess.run(["nmcli", "-t", "-f", "TYPE,STATE", "device"], capture_output=True, text=True,
                             timeout=3).stdout
        return any(t in ("ethernet", "wifi") and st.startswith("connected")
                   for t, _, st in (ln.partition(":") for ln in out.splitlines()))
    except Exception:
        return True


def poll_state():
    """Tunnel up, traffic getting through, round trip (ms) and whether the network itself is connected."""
    up = is_up(); rtt = probe_rtt()
    if up and rtt is not None: heartbeat()
    return {"up": up, "ok": bool(up and rtt is not None), "rtt": rtt, "link": link_up()}


def tunnel_works(wait=8):
    """True once a TCP handshake through the tunnel succeeds (a server can be 'up' yet pass no traffic)."""
    end = time.time() + wait
    while time.time() < end:
        for host, port in (("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443)):
            try:
                socket.create_connection((host, port), timeout=2).close()
                return True
            except OSError:
                pass
        time.sleep(0.5)
    return False


_beat = [0]


def heartbeat():
    """Once a minute, note in the session file that it is alive and how much it moved, so a crash or a
    power cut is logged with the right end time."""
    if time.time() - _beat[0] < 60 or not OP.acquire(blocking=False): return      # a connect is running
    try:
        s = session()
        if s and not s.get("logged"):
            _beat[0] = time.time(); t = traffic() or (s.get("rx", 0), s.get("tx", 0))
            s.update(seen=time.time(), rx=t[0], tx=t[1])
            for k in ("drop", "end", "kind"): s.pop(k, None)                      # it came back by itself
            _atomic(SESSION, json.dumps(s))
    finally:
        OP.release()


def note_drop(reason, at=None, kind="drop"):
    """Remember why the session ended. The first reason wins; it is logged when the session is closed."""
    with OP:
        s = session()
        if not s or s.get("drop") or s.get("logged"): return
        t = traffic() or (s.get("rx", 0), s.get("tx", 0))
        s.update(drop=reason, end=at or time.time(), kind=kind, rx=t[0], tx=t[1])
        _atomic(SESSION, json.dumps(s))


def log_session(s, reason="You disconnected"):
    """Add the session to the history, once, with the reason it ended."""
    if s.get("logged"): return
    try:
        t = traffic() or (s.get("rx", 0), s.get("tx", 0))
        with HISTORY.open("a") as f:
            f.write(json.dumps({"id": s["id"], "label": s["label"], "proto": s["proto"], "start": s["start"],
                                "end": s.get("end") or time.time(), "rx": t[0], "tx": t[1],
                                "reason": s.get("drop") or reason, "kind": s.get("kind", "user")}) + "\n")
        s["logged"] = True; _atomic(SESSION, json.dumps(s))
    except (OSError, KeyError):
        pass                                               # a full disk must not stop a disconnect


def history():
    rows = []
    for ln in (HISTORY.read_text(errors="replace").splitlines() if HISTORY.exists() else []):
        try:
            x = json.loads(ln); x["end"] - x["start"]; x["label"]; rows.append(x)
        except (ValueError, KeyError, TypeError):
            pass                                           # a line cut off by a crash
    return rows


def disconnects(n=20):
    """The last n sessions that ended with a known reason, newest first."""
    return [x for x in history() if x.get("reason")][-n:][::-1]


def disconnect(reason="You disconnected", hold=False):
    """Close the tunnel and release the kill switch, even if NetworkManager misbehaves.
    hold: keep blocking (a reconnect failed and the user hasn't said to give up)."""
    with OP:
        hold = hold and blocked()
        if not hold and fw_locked():
            fw_apply(connected=False)                   # password first: refusing it leaves you connected
        s = session()
        if s: log_session(s, reason)
        try:
            teardown()
        finally:
            if not hold:
                SESSION.unlink(missing_ok=True)
                fw_apply(connected=False)


def launch_bypassed(cmd):
    """Start cmd in the apps cgroup: outside the VPN (bypass mode) or through it (reverse mode)."""
    import shlex
    subprocess.Popen(["systemd-run", "--user", "--scope", "--collect", "--slice=tidewireapps.slice",
                      "--", *shlex.split(cmd)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)


def stats_summary():
    rows = history(); now = time.time()
    midnight = time.mktime(time.localtime(now)[:3] + (0, 0, 0, 0, 0, -1))
    def agg(since):
        rs = [r for r in rows if r["end"] >= since]
        return (sum(r["end"] - r["start"] for r in rs), sum(r.get("rx", 0) for r in rs), sum(r.get("tx", 0) for r in rs), len(rs))
    by = {}
    for r in rows:
        by[r["label"]] = by.get(r["label"], 0) + r["end"] - r["start"]
    return {"today": agg(midnight), "week": agg(now - 7 * 86400), "all": agg(0),
            "top": sorted(by.items(), key=lambda kv: -kv[1])[:5]}


def human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"


def hms(sec):
    sec = int(sec)
    return f"{sec // 3600}h {sec % 3600 // 60:02d}m" if sec >= 3600 else f"{sec // 60}m {sec % 60:02d}s"


def public_ip():
    try:
        return json.loads(_get(IPAPI, 6))
    except Exception:
        return None


def speedtest():
    """(ping ms to the VPN server, down Mbps, up Mbps); throughput via Cloudflare."""
    base = "https://speed.cloudflare.com/"
    s = session()
    cur = find(fetch_locations(cached=True), s["id"]) if s and is_up() else None
    lat = ping_one(cur) if cur else None
    if lat is None:
        r = subprocess.run(["ping", "-n", "-q", "-c", "5", "-i", "0.2", "-W", "1", "1.1.1.1"], capture_output=True, text=True)
        lat = round(float(r.stdout.rsplit("=", 1)[1].split("/")[1])) if "=" in r.stdout else 0
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-A", "tidewire/1.0", "--max-time", "12",
                        "-w", "%{speed_download}", base + "__down?bytes=25000000"], capture_output=True, text=True)
    down = float(r.stdout or 0) * 8 / 1e6
    up = subprocess.run(["sh", "-c", "head -c 25000000 /dev/urandom | curl -s -o /dev/null -A tidewire/1.0 "
                         "--max-time 12 -w '%{speed_upload}' --data-binary @- " + base + "__up"],
                        capture_output=True, text=True).stdout
    return lat, round(down, 1), round(float(up or 0) * 8 / 1e6, 1)


_MAP = None


def load_map():
    """Country outlines and US state lines from the bundled map.json.gz (Natural Earth 1:50m, public domain).
    Falls back to the downloaded 110m land shapes (no borders) if the bundled file is missing."""
    global _MAP
    if _MAP is not None:
        return _MAP
    import gzip
    f = Path(__file__).resolve().parent / "map.json.gz"
    if f.is_file():
        m = json.loads(gzip.decompress(f.read_bytes()))
        pairs = lambda flat: list(zip(flat[0::2], flat[1::2]))
        _MAP = ([pairs(r) for c in m["countries"] for r in c], [pairs(l) for l in m["us_states"]])
        return _MAP
    _MAP = (load_land(), [])
    return _MAP


# Surfshark's own coordinates for these are off (Latham, NY is placed in Illinois; Panama and Bahamas
# sit in the sea or the countryside), so the map dots use the real city positions.
COORD_FIX = {("US", "Latham"): (42.75, -73.76), ("PA", "Panama"): (8.98, -79.52), ("BS", "Bahamas"): (25.05, -77.35)}


def load_land():
    """Natural Earth 110m land polygons (public domain), cached. Returns a list of [(lon, lat), ...] rings."""
    f = CACHE / "land.geojson"
    if not f.exists():
        f.write_bytes(_get(LAND_URL, 20))
    rings = []
    for feat in json.loads(f.read_text())["features"]:
        g = feat["geometry"]
        polys = [g["coordinates"]] if g["type"] == "Polygon" else g["coordinates"]
        rings += [p[0] for p in polys if max(pt[1] for pt in p[0]) > -55]   # skip Antarctica
    return rings


def run_shortcut(entry):
    import shlex
    target = entry.split("=", 1)[-1].strip()
    cmd = ["xdg-open", target] if re.match(r"^[a-z]+://", target) else shlex.split(target)
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def leak_check():
    """Public IP as Surfshark sees it + the DNS resolver websites see (whoami.akamai.net)."""
    ipi = public_ip() or {}
    try:
        res = socket.gethostbyname("whoami.akamai.net")
    except Exception:
        res = None
    org = None
    if res:
        try:
            org = json.loads(_get(f"https://ipinfo.io/{res}/json", 6)).get("org")
        except Exception:
            pass
    home = _json(CACHE / "home_isp.json", {})
    if not is_up() and ipi.get("isp"):
        home = {"isp": ipi["isp"], "dns": org}
        (CACHE / "home_isp.json").write_text(json.dumps(home))
    leak = bool(is_up() and home.get("dns") and org == home["dns"])
    return {"ip": ipi.get("ip"), "where": f"{ipi.get('city')}, {ipi.get('country')}", "isp": ipi.get("isp"),
            "secured": ipi.get("secured"), "dns": res, "dns_org": org, "leak": leak}


def APP_ICON():
    """The app's own icon file next to the script, else a generic theme icon."""
    f = Path(__file__).resolve().parent / "tidewire.svg"
    return str(f) if f.is_file() else "network-vpn"


def set_autostart(on):
    f = Path.home() / ".config" / "autostart" / f"{APP}.desktop"
    if on:
        f.parent.mkdir(parents=True, exist_ok=True)
        exe = Path.home() / ".local" / "bin" / APP
        run = (f"systemd-run --user --collect --unit={APP}-gui -p Restart=on-failure -p RestartSec=3 {exe} --minimized"
               if shutil.which("systemd-run") else f"{exe} --minimized")
        f.write_text(f"[Desktop Entry]\nType=Application\nName=Tidewire\nExec={run}\n"
                     f"Icon={APP_ICON()}\nX-GNOME-Autostart-enabled=true\n")
    else:
        f.unlink(missing_ok=True)


def wifi_ssid():
    try: out = nm("-t", "-f", "ACTIVE,SSID", "device", "wifi", check=False, timeout=3)
    except (OSError, RuntimeError): return None
    for line in out.splitlines():
        if line.startswith("yes:"):
            return line[4:]
    return None


# ---------------------------------------------------------------- CLI
def limited(fn, seconds, cancel):
    """Run fn with a hard time limit. At the limit (or Ctrl+C) it is asked to stop and gets a minute to clean up."""
    box = {}
    def work():
        try: box["ok"] = fn()
        except BaseException as e: box["err"] = e
    th = threading.Thread(target=work, daemon=True); th.start(); why = None
    try:
        th.join(seconds)
        if th.is_alive(): why = f"Gave up after {seconds} s"
    except KeyboardInterrupt:
        why = "Stopped"
    if why:
        cancel.set(); print(why + ", cleaning up…"); th.join(60)
        if "ok" not in box:
            sys.exit(why + ("." if not th.is_alive() else ". Something is still stuck; if you have no internet, "
                                                         "run: tidewire unblock"))
    if "err" in box: raise box["err"]
    return box["ok"]


def cli_up(argv):
    takeover = "--take-over" in argv; query = " ".join(a for a in argv if a != "--take-over")
    if official_app_up():
        if not takeover:
            sys.exit("The official Surfshark app is connected. Disconnect it first, or run: tidewire up --take-over")
        print("Closing the official Surfshark app"); take_over()
    cancel = threading.Event()
    def job():
        print("Loading the server list"); locs = fetch_locations()
        q = query or load_state().get("last", "smart")
        if q == "smart": print("Finding the fastest server")
        l = find(locs, q)
        if not l: raise RuntimeError("No matching location" if locs else "No server list: it couldn't be downloaded")
        print("Connecting to", label(l))
        return connect_fallback(l, report=print, cancelled=cancel.is_set)
    print("Connected with", limited(job, UP_LIMIT, cancel))
    print(fmt_ip(bounded(public_ip, 8)))


def cli_status():
    s = session(); up = is_up()
    print(f"connected: {s['label']} [{s['proto']}]" if s and up else "disconnected")
    if official_app_up(): print("the official Surfshark app is connected")
    if not up and blocked(): print("the kill switch is blocking the internet; to release it: tidewire unblock")
    print(fmt_ip(bounded(public_ip, 8)))


def cli(argv):
    import signal
    for f in (sys.stdout, sys.stderr):
        if hasattr(f, "reconfigure"): f.reconfigure(line_buffering=True)     # progress shows up in pipes too
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, signal.default_int_handler)            # `kill` cleans up like Ctrl+C
    try: _cli(argv)
    except RuntimeError as e: sys.exit(str(e))


def _cli(argv):
    cmd = argv[0]
    if cmd == "list":
        for l in sorted(visible(fetch_locations()), key=label):
            print(f"{l['id']:40} {label(l):45} load {l['load']}")
    elif cmd == "up":
        cli_up(argv[1:])
    elif cmd == "down":
        disconnect(); print("Disconnected")
    elif cmd == "status":
        cli_status()
    elif cmd == "unblock":
        unblock(); print("Unblocked: no Tidewire tunnel and no Tidewire firewall rules")
    elif cmd == "log":
        for x in disconnects(30):
            print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(x['end']))}  {x['label']:32} "
                  f"up {hms(x['end'] - x['start']):>8}  {x['reason']}")
    elif cmd == "ping":
        locs = fetch_locations(); ms = ping_all(locs)
        for l in sorted(visible(locs), key=lambda l: ms.get(l["id"]) or 9999):
            print(f"{str(ms.get(l['id']) or '-'):>5} ms  load {l['load']:>3}%  {label(l)}")
    elif cmd == "speed":
        p, d, u = speedtest(); print(f"ping {p} ms  down {d} Mbps  up {u} Mbps")
    elif cmd == "bypass" and len(argv) > 1:
        import shlex
        launch_bypassed(shlex.join(argv[1:]))
        print("Launched " + ("through" if settings()["bypass_mode"] == "only" else "outside") + " the VPN")
    elif cmd == "location" and argv[1:] == ["test"]:
        b, name = your_browser()
        if b not in chosen_browsers() or not matched_place(): sys.exit(match_info((b, name)))
        ok, text = test_browser(b); print(text)
        if not ok: sys.exit(1)
    elif cmd == "location" and (len(argv) == 1 or argv[1] == "on" or argv[1:] == ["off"]):
        bad = [b for b in argv[2:] if b not in installed_browsers()]
        if bad: sys.exit(f"Not found here: {', '.join(bad)}. You have: {', '.join(installed_browsers()) or 'none that work with this'}")
        if len(argv) > 1: print(set_match_location(argv[2:] or chosen_browsers() or installed_browsers() if argv[1] == "on" else []))
        else: print("\n".join([match_info(), "", *(f"{BROWSERS[b]['name']} [{b}]: {browser_state(b)}" for b in chosen_browsers())]))
    elif cmd == "stats":
        s = stats_summary()
        for k in ("today", "week", "all"):
            t, rx, tx, n = s[k]
            print(f"{k:6} {hms(t):>10}  ↓ {human(rx):>9}  ↑ {human(tx):>9}  {n} sessions")
        for name, t in s["top"]:
            print(f"  {hms(t):>10}  {name}")
    else:
        print(__doc__)
        if cmd not in ("help", "-h", "--help"): sys.exit(f"unknown command: {cmd}")


# ---------------------------------------------------------------- GUI
PRODUCT = {"plus": "Tidewire", "lite": "Tidewire Lite"}


def single_instance(app, edition):
    """One Tidewire window at a time (lite OR plus). A second launch of the same edition raises the
    running window; launching the other edition is refused. Returns the server, or None if we must exit."""
    from PySide6.QtNetwork import QLocalServer, QLocalSocket
    from PySide6.QtWidgets import QMessageBox
    # absolute path: independent of $TMPDIR
    name = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/tmp", f"tidewire-gui-{os.getuid()}")
    s = QLocalSocket(); s.connectToServer(name)
    if s.waitForConnected(500):
        s.write(b"show\n"); s.flush(); s.waitForReadyRead(1000)
        other = bytes(s.readAll()).decode().strip()
        s.disconnectFromServer()
        if other and other != edition:
            QMessageBox.warning(None, "Tidewire", f"{PRODUCT[other]} is already running.\n"
                                f"Quit it from its tray icon before opening {PRODUCT[edition]}.")
        return None
    QLocalServer.removeServer(name)                     # stale socket from a crash
    srv = QLocalServer(app); srv.listen(name)
    return srv


def serve_instance(srv, edition, win):
    def conn():
        c = srv.nextPendingConnection()
        c.write(edition.encode() + b"\n"); c.flush()
        win.showNormal(); win.raise_(); win.activateWindow()
        c.disconnected.connect(c.deleteLater)
    srv.newConnection.connect(conn)


def gui(minimized=False):
    global ACCENT
    _st = settings(); ACCENT = _accent(_st.get("accent")) or ACCENT
    LANG[0] = _st.get("language") or system_lang()
    from PySide6.QtCore import Qt, QObject, Signal, QTimer, QSize, QEvent, QVariantAnimation, QAbstractAnimation
    from PySide6.QtGui import QIcon, QPixmap, QPainter, QColor, QAction, QFont, QDesktopServices
    from PySide6.QtCore import QUrl
    from PySide6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel,
        QStackedWidget, QLineEdit, QTreeWidget, QTreeWidgetItem, QSystemTrayIcon, QMenu, QMessageBox,
        QHeaderView, QScrollArea, QFrame, QCheckBox, QComboBox, QSpinBox, QPlainTextEdit, QFormLayout, QGroupBox,
        QDialog, QFileDialog, QInputDialog, QGraphicsView, QGraphicsScene, QGraphicsEllipseItem, QGraphicsItem, QToolTip,
        QGraphicsDropShadowEffect, QAbstractButton)
    from PySide6.QtGui import QPainterPath, QPolygonF, QPen, QBrush, QImage, qGray
    from PySide6.QtCore import QPointF, QRectF

    class Bus(QObject):
        done = Signal(str, object)

    def glow(w, flash=True, color=None, base=None):
        """Accent glow around a widget. flash: a quick expanding burst that settles back to the widget's
        resting glow (w._glow_base, 0 = none), so every click visibly lands. base: set the resting glow."""
        if base is not None:
            w._glow_base = base
        rest = getattr(w, "_glow_base", 0)
        old = getattr(w, "_glow_anim", None)
        if old is not None:
            try: old.stop()
            except RuntimeError: pass
            w._glow_anim = None
        eff = w.graphicsEffect()
        if not isinstance(eff, QGraphicsDropShadowEffect):
            if not flash and not rest: return
            eff = QGraphicsDropShadowEffect(w); eff.setOffset(0, 0); eff.setBlurRadius(0); w.setGraphicsEffect(eff)
        c = QColor(color or getattr(w, "_glow_color", None) or ACCENT)
        if color and not flash: w._glow_color = color
        eff.setColor(c)
        if not flash:
            if rest: eff.setBlurRadius(rest)
            else: w.setGraphicsEffect(None)
            return
        a = QVariantAnimation(w); a.setDuration(450)
        a.setStartValue(float(max(eff.blurRadius(), 6))); a.setKeyValueAt(0.3, 38.0); a.setEndValue(float(rest))
        a.valueChanged.connect(lambda v, e=eff: e.setBlurRadius(v))
        def done():
            w._glow_anim = None
            if not getattr(w, "_glow_base", 0): w.setGraphicsEffect(None)
            else: eff.setColor(QColor(getattr(w, "_glow_color", None) or ACCENT))
        a.finished.connect(done); w._glow_anim = a; a.start(QAbstractAnimation.DeleteWhenStopped)

    class ClickGlow(QObject):
        """App-wide: any button, checkbox or dropdown glows the moment it's pressed."""
        def eventFilter(self, obj, ev):
            if ev.type() == QEvent.MouseButtonPress and isinstance(obj, (QAbstractButton, QComboBox)) and obj.isEnabled():
                glow(obj)
            return False

    def app_icon():
        f = APP_ICON()
        return QIcon(f) if f.endswith(".svg") else dot_icon(ACCENT)

    def dot_icon(color):
        pm = QPixmap(64, 64); pm.fill(Qt.transparent)
        p = QPainter(pm); p.setRenderHint(QPainter.Antialiasing)
        p.setBrush(QColor(color)); p.setPen(Qt.NoPen); p.drawEllipse(6, 6, 52, 52)
        p.setPen(QColor("white")); f = QFont(); f.setPixelSize(30); f.setBold(True); p.setFont(f)
        p.drawText(pm.rect(), Qt.AlignCenter, "T"); p.end()
        return QIcon(pm)

    def tray_icon(text="", stalled=False, on=True):
        """The server's initials on the app icon's tile (glowing, or dim if no traffic gets through); without text the app icon, grey when off."""
        icon = QIcon()
        for z in (22, 32, 44, 64):
            pm = QPixmap(z, z); pm.fill(Qt.transparent)
            p = QPainter(pm); p.setRenderHint(QPainter.Antialiasing)
            if text:
                p.scale(z / 64, z / 64); p.setPen(Qt.NoPen)
                tile = QRectF(7, 7, 50, 50)
                if not stalled:                                  # the glow: stacked faint outlines in the accent colour
                    g = QColor(ACCENT); g.setAlpha(48); p.setBrush(g)
                    for d in range(1, 8): p.drawRoundedRect(tile.adjusted(-d, -d, d, d), 13 + d, 13 + d)
                p.setBrush(QColor("#2a3b3d" if stalled else "#14474c")); p.drawRoundedRect(tile, 13, 13)
                f = QFont(); f.setPixelSize(40); f.setBold(True)
                path = QPainterPath(); path.addText(0, 0, f, text); r = path.boundingRect()
                k = min(42 / r.width(), 32 / r.height())         # as large as fits: a tray icon is about 22 px
                p.translate(32, 32); p.scale(k, k); p.translate(-r.center())
                p.setBrush(QColor("#8fa09c" if stalled else "#f6ead3")); p.drawPath(path)
            else:
                app_icon().paint(p, 0, 0, z, z)
            p.end()
            if not on:
                img = pm.toImage().convertToFormat(QImage.Format_ARGB32)
                for y in range(z):
                    for x in range(z):
                        c = img.pixelColor(x, y); g = qGray(c.rgb()); img.setPixelColor(x, y, QColor(g, g, g, c.alpha()))
                pm = QPixmap.fromImage(img)
            icon.addPixmap(pm)
        return icon

    def make_css():
        P = PAL; c = QColor(ACCENT); SEL = f"rgba({c.red()},{c.green()},{c.blue()},0.22)"
        return f"""
    QWidget {{ background:{P["bg"]}; color:{P["fg"]}; font-size:13px; }}
    QPushButton#power {{ border-radius:70px; font-size:52px; color:white; }}
    QToolTip {{ background:{P["panel"]}; color:{P["fg"]}; border:1px solid {P["border"]}; padding:4px; }}
    QPushButton#loc {{ background:{P["panel"]}; border:1px solid {P["border"]}; border-radius:10px; padding:12px; }}
    QPushButton#loc:hover, QPushButton#chip:hover {{ border-color:{ACCENT}; }}
    QPushButton#chip {{ background:{P["panel"]}; border:1px solid {P["border"]}; border-radius:14px; padding:6px 12px; }}
    QPushButton#chip:disabled {{ color:{P["dim"]}; }}
    QPushButton#flat {{ background:transparent; border:none; font-size:18px; padding:4px 8px; }}
    QLineEdit, QPlainTextEdit, QComboBox, QSpinBox {{ background:{P["panel"]}; border:1px solid {P["border"]}; border-radius:6px; padding:5px; }}
    QLineEdit:focus, QPlainTextEdit:focus {{ border-color:{ACCENT}; }}
    QGroupBox {{ border:1px solid {P["border"]}; border-radius:8px; margin-top:14px; padding:10px 8px 8px 8px; }}
    QGroupBox::title {{ subcontrol-origin: margin; left:10px; color:{ACCENT}; }}
    QCheckBox::indicator:checked {{ background:{ACCENT}; border:1px solid {ACCENT}; border-radius:3px; }}
    QCheckBox::indicator:unchecked {{ border:1px solid {P["unchk"]}; border-radius:3px; }}
    QTreeWidget {{ background:{P["bg"]}; border:none; }}
    QTreeWidget::item {{ padding:5px; }}
    QTreeWidget::item:selected {{ background:{SEL}; }}
    QHeaderView::section {{ background:{P["panel"]}; border:none; padding:5px; }}
    QLabel {{ background:transparent; }}
    QLabel#status {{ font-size:22px; font-weight:600; }}
    QLabel#sub {{ color:{P["muted"]}; }}
    QMenu {{ background:{P["panel"]}; border:1px solid {P["border"]}; }}
    QMenu::item:selected {{ background:{SEL}; }}
    """
    def resolve_pal():
        mode = settings().get("theme", "system")
        if mode == "system":
            try: mode = "light" if QApplication.styleHints().colorScheme() == Qt.ColorScheme.Light else "dark"
            except Exception: mode = "dark"
        PAL.clear(); PAL.update(PALETTES.get(mode, PALETTES["dark"]))

    def translate_ui(*roots):
        """Swap English UI strings for the chosen language (exact matches; dynamic text uses tr())."""
        T = TRANSLATIONS.get(LANG[0])
        if not T: return
        def acts(actions):
            for a in actions:
                if a.text() in T: a.setText(T[a.text()])
                if a.toolTip() in T: a.setToolTip(T[a.toolTip()])
                if a.menu(): acts(a.menu().actions())
        for root in roots:
            for w in [root] + root.findChildren(QWidget):
                for get, put in (("toolTip", "setToolTip"), ("placeholderText", "setPlaceholderText"),
                                 ("title", "setTitle"), ("windowTitle", "setWindowTitle")):
                    if hasattr(w, get) and hasattr(w, put):
                        t = getattr(w, get)()
                        if isinstance(t, str) and t in T: getattr(w, put)(T[t])
                if isinstance(w, (QLabel, QPushButton, QCheckBox)) and w.text() in T: w.setText(T[w.text()])
                if isinstance(w, QComboBox):
                    for i in range(w.count()):
                        if w.itemText(i) in T: w.setItemText(i, T[w.itemText(i)])
                if isinstance(w, QTreeWidget):
                    h = w.headerItem()
                    for i in range(h.columnCount()):
                        if h.text(i) in T: h.setText(i, T[h.text(i)])
                        if h.toolTip(i) in T: h.setToolTip(i, T[h.toolTip(i)])
                acts(w.actions())

    CSS = make_css()

    def sub(text=""):
        l = QLabel(text, objectName="sub"); l.setWordWrap(True); return l

    def load_color(load):
        return QColor(ACCENT if load < 40 else "#d9a400" if load < 70 else "#c0504d")

    class MapView(QGraphicsView):
        """Equirectangular world map; one dot per city, click to connect."""
        K = 4

        def __init__(self, owner):
            super().__init__(); self.owner = owner; self.press = None; self.zoomed = False
            self.setScene(QGraphicsScene(self)); self.setRenderHint(QPainter.Antialiasing)
            self.setDragMode(QGraphicsView.ScrollHandDrag)
            self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
            self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff); self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
            self.land = None; self.setMouseTracking(True); self.setMinimumHeight(150)

        def mouseMoveEvent(self, e):
            super().mouseMoveEvent(e)
            if e.buttons(): return
            it = self.itemAt(e.position().toPoint())
            if it and it.data(0):
                QToolTip.showText(e.globalPosition().toPoint(), it.data(1), self)
            else:
                QToolTip.hideText()

        def draw(self, locs, pings, current):
            K = self.K; sc = self.scene(); sc.clear()
            self.setBackgroundBrush(QColor(PAL["mapbg"])); self.setStyleSheet(f"border:none; background:{PAL['mapbg']}")
            if self.land is None:
                countries, states = load_map(); path = QPainterPath(); spath = QPainterPath()
                for ring in countries:
                    path.addPolygon(QPolygonF([QPointF(x * K, -y * K) for x, y in ring])); path.closeSubpath()
                for line in states:
                    spath.addPolygon(QPolygonF([QPointF(x * K, -y * K) for x, y in line]))
                self.land = (path, spath)
            edge = QColor(PAL["landedge"]); thin = QColor(edge); thin.setAlphaF(0.55)
            sc.addPath(self.land[0], QPen(edge, 0), QBrush(QColor(PAL["land"])))      # land + country borders
            sc.addPath(self.land[1], QPen(thin, 0, Qt.DashLine), QBrush(Qt.NoBrush))  # US state lines
            cities = {}
            for l in visible(locs):
                if l.get("lat") is None: continue
                key = (l["cc"], l["city"]); cur = cities.get(key)
                if not cur or (l["kind"] == "generic" and cur["kind"] != "generic"): cities[key] = l
            favs = set(self.owner.state.get("favorites", []))
            for l in sorted(cities.values(), key=lambda l: l["id"] == current):
                ms = pings.get(l["id"]); r = 7 if l["id"] == current else 5
                d = QGraphicsEllipseItem(-r, -r, 2 * r, 2 * r); d.setPos(l["lon"] * K, -l["lat"] * K)
                d.setFlag(QGraphicsItem.ItemIgnoresTransformations); d.setBrush(load_color(l["load"]))
                d.setPen(QPen(QColor(ACCENT if l["id"] == current else PAL["mapbg"]), 2 if l["id"] == current else 1))
                if l["id"] == current:
                    self.ring(d.pos(), loop=True)
                d.setData(1, f"{'★ ' if l['id'] in favs else ''}{label(l)}\nPing: {f'{ms} ms' if ms else '–'} · Load: {l['load']}%"
                             + ("\n(connected)" if l["id"] == current else ""))
                d.setData(0, l["id"]); d.setCursor(Qt.PointingHandCursor); d.setZValue(2 if l["id"] == current else 1)
                sc.addItem(d)
            sc.setSceneRect(-180 * K, -84 * K, 360 * K, 142 * K)
            if not self.zoomed: self.fit()

        def ring(self, pos, loop=False):
            """Expanding accent ring: once on a click, or repeating around the server you're on."""
            r = QGraphicsEllipseItem(-7, -7, 14, 14); r.setPos(pos); r.setZValue(3)
            r.setFlag(QGraphicsItem.ItemIgnoresTransformations); r.setPen(QPen(QColor(ACCENT), 2.5))
            r.setBrush(QBrush(Qt.NoBrush)); self.scene().addItem(r)
            a = QVariantAnimation(self); a.setDuration(1600 if loop else 600); a.setStartValue(0.0); a.setEndValue(1.0)
            if loop: a.setLoopCount(-1)
            def step(v, r=r):
                try: r.setScale(1 + 2.2 * v); r.setOpacity(1 - v)
                except RuntimeError: a.stop()            # the scene was redrawn and the ring is gone
            a.valueChanged.connect(step)
            if not loop: a.finished.connect(lambda r=r: r.scene() and r.scene().removeItem(r))
            a.start(QAbstractAnimation.DeleteWhenStopped)

        def fit(self):
            self.resetTransform(); self.fitInView(self.scene().sceneRect(), Qt.KeepAspectRatio); self.zoomed = False

        def resizeEvent(self, e):
            super().resizeEvent(e)
            if not self.zoomed: self.fit()

        def base_scale(self):
            r = self.scene().sceneRect()
            return min(self.viewport().width() / r.width(), self.viewport().height() / r.height()) if r.width() else 1

        def wheelEvent(self, e):
            f = 1.25 ** (e.angleDelta().y() / 120); cur = self.transform().m11(); base = self.base_scale()
            f = max(base / cur, min(f, base * 24 / cur)); self.scale(f, f)
            self.zoomed = self.transform().m11() > base * 1.01

        def mousePressEvent(self, e):
            self.press = e.position(); super().mousePressEvent(e)

        def mouseReleaseEvent(self, e):
            super().mouseReleaseEvent(e)
            if self.press is not None and (e.position() - self.press).manhattanLength() < 5:
                it = self.itemAt(e.position().toPoint())
                lid = it.data(0) if it else None
                if lid:
                    self.ring(it.pos())
                    l = find(self.owner.locs, lid)
                    if l and QMessageBox.question(self, "Tidewire", f"Connect to {label(l)}?") == QMessageBox.Yes:
                        self.owner.stack.setCurrentIndex(0); self.owner.go(l)
            self.press = None

    class Win(QWidget):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("Tidewire"); self.setMinimumSize(420, 420)
            self.resize(560, min(900, QApplication.primaryScreen().availableGeometry().height() - 60))
            resolve_pal(); self.setStyleSheet(make_css()); self.setWindowIcon(app_icon())
            self.bus = Bus(); self.bus.done.connect(self.on_done)
            self.state = load_state(); self.locs = fetch_locations(cached=True); self.busy = False; self.drop_why = None
            self.next_loc = self.target = self.exit = None; self._hold = False; self._ip_asked = (None, 0)
            self._dns = {"start": None}                    # the DNS watch: session, next check, misses, warned
            self.connected = False; self.icons = {}; self.pings = cached_pings()["ms"]
            self.sort = None; self.paused_until = 0; self.user_down = True; self.retries = 0
            self.last_ssid = None; self.last_rotate = time.time()
            self.stack = QStackedWidget(); lay = QVBoxLayout(self); lay.setContentsMargins(0, 0, 0, 0)
            lay.addWidget(self.stack)
            self.build_home(); self.build_picker(); self.build_settings(); self.build_stats(); self.build_map(); self.build_tray()
            translate_ui(self, self.tray.contextMenu())
            try: QApplication.styleHints().colorSchemeChanged.connect(
                    lambda *_: settings().get("theme", "system") == "system" and self.apply_look())
            except Exception: pass
            self.timer = QTimer(self, timeout=self.poll); self.timer.start(2000)
            self.bg("refresh", lambda: fetch_locations(refresh=True))
            self.bg("flags", self.load_flags)
            try: self.connected = is_up()
            except (OSError, RuntimeError): pass               # NetworkManager is stuck; the poll keeps asking
            self.user_down = not self.connected
            self.poll(); QTimer.singleShot(300, self.redraw_maps)
            if time.time() - cached_pings()["t"] > 600:     # so map hovers show fresh pings
                QTimer.singleShot(2000, self.run_ping)
            st = settings()
            if not TESTING: self.bg("fwcheck", startup_check)
            crashed = session() is not None              # disconnect() removes it, so it only survives a crash
            if (st["autoconnect_startup"] or crashed) and not self.connected and not official_app_up() \
                    and not TESTING:
                QTimer.singleShot(1500, self.toggle)

        # ---- helpers
        def bg(self, tag, fn):
            def run():
                try: res = fn()
                except Exception as e: res = e
                try: self.bus.done.emit(tag, res)
                except RuntimeError: pass                  # the window closed in the meantime
            threading.Thread(target=run, daemon=True).start()

        def load_flags(self):
            from concurrent.futures import ThreadPoolExecutor
            uniq = list({l["cc"]: l for l in self.locs if l.get("flag")}.values())
            with ThreadPoolExecutor(8) as ex:           # first run downloads ~100 flags; do it 8 at a time
                paths = list(ex.map(flag_path, uniq))
            return {l["cc"]: str(p) for l, p in zip(uniq, paths) if p}

        def icon_for(self, loc):
            if loc and loc.get("cc") in self.icons:
                return self.icons[loc["cc"]]
            return QIcon.fromTheme("network-vpn")

        def selected(self):
            """Reconnect target: the last server that passed traffic (or None for Smart)."""
            last = self.state.get("last", "smart")
            return find(self.locs, last) if last != "smart" else None

        def stats(self, l):
            """'  ·  23 ms  ·  41% load' for a server (load is unknown for dedicated/own configs)."""
            if not l: return ""
            out = []
            if self.pings.get(l["id"]): out.append(f"{self.pings[l['id']]} ms")
            if l["kind"] not in OWN: out.append(f"{l['load']}% load")
            return "".join("  ·  " + x for x in out)

        def current(self):
            """What to show: the server the live tunnel is actually on, else the reconnect target."""
            s = session() if self.connected else None
            if s:
                l = next((l for l in self.locs if l["id"] == s["id"]), None)
                if l: return l
            return self.selected()

        def exit_info(self):
            """Where websites see this connection, or None if unknown. Never a place that isn't the VPN's."""
            s = session() if self.connected else None
            if s and self.exit and self.exit[0] == s["start"] and self.exit[1].get("secured"): return self.exit[1]

        def exit_mismatch(self):
            """'Websites see you in Canada, not Chile', or '' when the countries match or can't be compared."""
            d, l = self.exit_info(), self.current()
            if not (d and l and l.get("cc") and d.get("countryCode")) or d["countryCode"].upper() == l["cc"].upper(): return ""
            return (tr("Websites see you in {exit}, not {server}").replace("{exit}", str(d.get("country")))
                    .replace("{server}", l["country"]))

        # ---- home
        def title_html(self):
            return f"<b style='color:{ACCENT}'>Tidewire</b>"

        def show_accent(self):
            self.accent_edit.setText(ACCENT)
            self.accent_btn.setStyleSheet(f"background:{ACCENT}; border-radius:6px; min-width:36px; min-height:22px;")

        def scrolled(self, w):
            """Wrap a page so a short window scrolls instead of squeezing its rows."""
            a = QScrollArea(); a.setWidgetResizable(True); a.setFrameShape(QFrame.NoFrame)
            a.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff); a.setWidget(w); return a

        def build_home(self):
            w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(24, 14, 24, 20)
            top = QHBoxLayout(); t = self.title_lbl = QLabel(self.title_html())
            t.setStyleSheet("font-size:16px")
            gear = QPushButton("⚙", objectName="flat"); gear.setToolTip(tr("Settings"))
            gear.clicked.connect(lambda: (self.load_settings_page(), self.stack.setCurrentIndex(2)))
            statsb = QPushButton("📊", objectName="flat"); statsb.setToolTip(tr("Statistics"))
            statsb.clicked.connect(lambda: (self.fill_stats(), self.stack.setCurrentIndex(3)))
            menu_btn = QPushButton("⋮", objectName="flat"); m = QMenu(self)
            m.addAction("Refresh locations", lambda: self.bg("refresh", lambda: fetch_locations(refresh=True)))
            self.bypass_menu = m.addMenu("Launch app (Bypasser)")
            acc = m.addMenu("Surfshark account features")
            for name, url in ACCOUNT_LINKS.items():
                acc.addAction(name, lambda u=url: QDesktopServices.openUrl(QUrl(u)))
            m.addAction("Check IP / DNS leaks", lambda: self.bg("leak", leak_check))
            m.addAction("Add dedicated IP…", self.add_dedicated)
            m.addAction("Open configs folder", lambda: open_path(CUSTOM))
            m.addAction("Quit", self.quit); menu_btn.setMenu(m)
            top.addWidget(t); top.addStretch()
            mapb = QPushButton("🗺", objectName="flat"); mapb.setToolTip(tr("Map"))
            mapb.clicked.connect(self.open_map)
            for b in (mapb, statsb, gear, menu_btn): top.addWidget(b)
            v.addLayout(top); v.addSpacing(16)
            self.power = QPushButton("⏻", objectName="power"); self.power.setFixedSize(140, 140)
            self.power.setCursor(Qt.PointingHandCursor); self.power.clicked.connect(self.toggle)
            v.addWidget(self.power, 0, Qt.AlignHCenter); v.addSpacing(12)
            self.status = QLabel("Not connected", objectName="status", alignment=Qt.AlignCenter)
            self.sub = sub(); self.sub.setAlignment(Qt.AlignCenter)
            self.features = sub(); self.features.setAlignment(Qt.AlignCenter)
            self.live = sub(); self.live.setAlignment(Qt.AlignCenter)
            self.exitwarn = QLabel(alignment=Qt.AlignCenter); self.exitwarn.setWordWrap(True); self.exitwarn.hide()
            self.exitwarn.setStyleSheet("color:#d9a400")
            self.exitwarn.setToolTip("Tidewire is on the server you picked, but the address Surfshark gives you there is\n"
                                     "registered in another country. Reconnecting may give you a different address.")
            for x in (self.status, self.sub, self.exitwarn, self.live, self.features): v.addWidget(x)
            self.matchbtn = QPushButton("🌐  Browser location", objectName="chip"); self.mine = None; self.mine_at = 0
            self.matchbtn.setToolTip("Makes your browser's location and time zone fit the VPN server.")
            self.matchbtn.clicked.connect(self.open_match); v.addWidget(self.matchbtn, 0, Qt.AlignHCenter)
            self.unblockbtn = QPushButton("Unblock internet", objectName="chip"); self.unblockbtn.hide()
            self.unblockbtn.setToolTip("The kill switch is holding your internet because the VPN dropped.\n"
                                       "This gives up on the VPN and lets traffic out with your real IP.")
            self.unblockbtn.clicked.connect(self.unblock); v.addWidget(self.unblockbtn, 0, Qt.AlignHCenter)
            row = QHBoxLayout(); row.addStretch()
            self.pausebtn = QPushButton("Pause", objectName="chip"); pm = QMenu(self)
            for mins in (5, 15, 30, 60):
                pm.addAction(f"{mins} minutes", lambda m=mins: self.pause(m))
            self.pausebtn.setMenu(pm)
            self.speedbtn = QPushButton("Speed test", objectName="chip"); self.speedbtn.clicked.connect(self.run_speed)
            row.addWidget(self.pausebtn); row.addWidget(self.speedbtn); row.addStretch(); v.addLayout(row)
            self.speedlbl = sub(); self.speedlbl.setAlignment(Qt.AlignCenter); v.addWidget(self.speedlbl)
            self.shortrow = QHBoxLayout(); v.addLayout(self.shortrow)
            self.homemap = MapView(self); self.homemap.setMinimumHeight(170); v.addWidget(self.homemap, 1)
            v.addWidget(sub("Selected location"))
            self.locbtn = QPushButton(objectName="loc"); self.locbtn.setMinimumHeight(56)
            bl = QHBoxLayout(self.locbtn); bl.setContentsMargins(12, 6, 12, 6)
            self.locflag = QLabel(); self.loctext = QLabel(); self.loctext.setWordWrap(True)
            arrow = QLabel("›")
            for lb in (self.locflag, self.loctext, arrow):
                lb.setAttribute(Qt.WA_TransparentForMouseEvents); lb.setStyleSheet("background:transparent")
            arrow.setStyleSheet("background:transparent;font-size:18px")
            bl.addWidget(self.locflag); bl.addWidget(self.loctext, 1); bl.addWidget(arrow)
            self.locbtn.setCursor(Qt.PointingHandCursor); self.locbtn.clicked.connect(self.open_picker)
            v.addWidget(self.locbtn); v.addSpacing(8)
            v.addWidget(sub("Dedicated IP"))
            self.dipbox = QVBoxLayout(); v.addLayout(self.dipbox)
            v.addWidget(sub("Recent"))
            self.chips = QVBoxLayout(); v.addLayout(self.chips)
            self.stack.addWidget(self.scrolled(w)); self.refresh_home()

        def refresh_home(self):
            if not self.isVisible():
                self._stale = True; return
            self.unblockbtn.setVisible(not self.connected and not self.busy and blocked())
            warn = self.exit_mismatch(); self.exitwarn.setText("⚠ " + warn); self.exitwarn.setVisible(bool(warn) and not self.busy)
            sel = self.current()
            shown = sel or smart(self.locs, self.pings)
            txt = label(sel) if sel else f"Smart location: {label(shown) if shown else '…'}"
            txt += self.stats(shown)
            self.loctext.setText(txt); self.locflag.setPixmap(self.icon_for(shown).pixmap(28, 20))
            dsig = (tuple(l["id"] for l in self.locs if l["kind"] == "dedicated"), self.connected,
                    (self.current() or {}).get("id"), len(self.icons), id(self.pings), id(self.locs))
            if dsig != getattr(self, "_dip_sig", None):
                self._dip_sig = dsig
                while self.dipbox.count():
                    it = self.dipbox.takeAt(0)
                    if it.widget(): it.widget().deleteLater()
                ded = [l for l in self.locs if l["kind"] == "dedicated"]
                for l in ded:
                    on = self.connected and (self.current() or {}).get("id") == l["id"]
                    b = QPushButton(("●  " if on else "") + label(l) + self.stats(l), objectName="chip"); b.setIcon(self.icon_for(l))
                    b.setStyleSheet("text-align:left" + (f"; border-color:{ACCENT}" if on else ""))
                    b.setToolTip("Disconnect" if on else "Connect to your dedicated IP")
                    b.clicked.connect(self.toggle if on else (lambda _=0, l=l: self.go(l)))
                    self.dipbox.addWidget(b)
                if not ded:
                    b = QPushButton(tr("＋ Add your dedicated IP…"), objectName="chip"); b.setStyleSheet("text-align:left")
                    b.clicked.connect(self.add_dedicated); self.dipbox.addWidget(b)
            st = settings()
            sig = (tuple(self.state.get("recent", [])), self.connected, tuple(st["shortcuts"]), tuple(st["bypass_apps"]), len(self.icons),
                   id(self.pings), id(self.locs))
            rebuild = sig != getattr(self, "_home_sig", None); self._home_sig = sig
            while rebuild and self.chips.count():
                it = self.chips.takeAt(0)
                if it.widget(): it.widget().deleteLater()
            for rid in (self.state.get("recent", []) if rebuild else []):
                l = find(self.locs, rid)
                if not l: continue
                b = QPushButton(label(l) + self.stats(l), objectName="chip"); b.setIcon(self.icon_for(l))
                b.setStyleSheet("text-align:left"); b.clicked.connect(lambda _=0, l=l: self.go(l))
                self.chips.addWidget(b)
            st = settings(); s = session() if self.connected else None
            proto = (s or {}).get("proto", "openvpn-tcp" if st["noborders"] else st["protocol"])
            feats = [PROTOCOLS[proto] + (" (automatic)" if s and st["protocol"] == "auto" and s.get("proto") in LADDER else "")]
            if st["noborders"]: feats.append("NoBorders")
            if st["multihop_entry"] and proto == "wireguard":
                e = find(self.locs, st["multihop_entry"]); feats.append(f"MultiHop via {e['city'] if e else '?'}")
            for k, n in (("killswitch", "Kill switch"), ("cleanweb", "CleanWeb"), ("invisible_lan", "Invisible on LAN"),
                         ("rotating_ip", "Rotating IP"), ("small_packets", "Small packets")):
                if st[k]: feats.append(n)
            if st["bypass_sites"] or st["bypass_apps"]: feats.append("Bypasser")
            self.features.setText(" · ".join(feats))
            if time.time() - self.mine_at > 20:
                self.mine_at = time.time(); self.bg("browser", lambda: (m := your_browser(), match_button(m)))
            paused = self.paused_until > time.time()
            color = ACCENT if self.flowing else ("#d9a400" if self.busy or paused or self.connected else PAL["off"])
            if getattr(self, "_power_color", None) != color:
                self._power_color = color; self.power.setStyleSheet(f"background:{color};")
            self.pausebtn.setEnabled(self.connected)
            if not rebuild: return
            self.bypass_menu.clear()
            for c in st["bypass_apps"]:
                self.bypass_menu.addAction(c, lambda c=c: self.bg("bypass", lambda: launch_bypassed(c)))
            if not st["bypass_apps"]:
                self.bypass_menu.addAction("(add apps in Settings → Bypasser)").setEnabled(False)
            while self.shortrow.count():
                it = self.shortrow.takeAt(0)
                if it.widget(): it.widget().deleteLater()
            if self.connected and st["shortcuts"]:
                self.shortrow.addStretch()
                for e in st["shortcuts"][:5]:
                    b = QPushButton(e.split("=", 1)[0].strip() if "=" in e else e[:18], objectName="chip")
                    b.setToolTip(e); b.clicked.connect(lambda _=0, e=e: run_shortcut(e)); self.shortrow.addWidget(b)
                self.shortrow.addStretch()

        def open_match(self):
            mine = your_browser(); has = installed_browsers(); chosen = chosen_browsers()
            d = QDialog(self); d.setWindowTitle("Browser location"); v = QVBoxLayout(d)
            top = QLabel(match_info(mine)); top.setWordWrap(True); v.addWidget(top); v.addSpacing(6)
            boxes = {}
            for b in sorted(has, key=lambda b: b != mine[0]):
                c = QCheckBox(BROWSERS[b]["name"] + (" (your browser)" if b == mine[0] else "")); boxes[b] = c
                c.setChecked(b in chosen if chosen else True); v.addWidget(c)
                line = sub(browser_state(b)); line.setIndent(24); v.addWidget(line)
            v.addSpacing(6)
            if has:
                v.addWidget(sub("It follows you when you change servers. An open browser updates after you close and reopen it. "
                                "Your PC's own clock and language stay the same." +
                                (" You may be asked for your password." if any(BROWSERS[b]["policy"] for b in has) else "")))
            row = QHBoxLayout(); row.addStretch(); v.addLayout(row)
            def button(text, names):
                p = QPushButton(text, objectName="chip"); row.addWidget(p)
                p.clicked.connect(lambda: (d.accept(), self.bg("msg", lambda n=names(): set_match_location(n))))
            if has: button("Save" if chosen else "Turn on", lambda: [b for b, c in boxes.items() if c.isChecked()])
            if chosen: button("Turn off", lambda: [])
            if mine[0] in chosen and matched_place():
                p = QPushButton(f"Test {mine[1]}", objectName="chip"); row.insertWidget(1, p)
                p.setToolTip("Opens a page in your browser that shows what websites can see. The page stays on your PC.")
                p.clicked.connect(lambda: (d.accept(), self.bg("tested", lambda: test_browser(mine[0]))))
            close = QPushButton("Close", objectName="chip"); close.clicked.connect(d.reject); row.addWidget(close); close.setDefault(True)
            width = max(340, min(460, self.width() - 20))       # wrapped text only gets its full height at a known width
            d.setFixedSize(width, v.totalHeightForWidth(width)); d.exec()

        # ---- picker
        def build_picker(self):
            w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(12, 12, 12, 12)
            h = QHBoxLayout(); back = QPushButton("‹", objectName="flat")
            back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
            self.search = QLineEdit(placeholderText="Search for a country or city")
            self.search.textChanged.connect(self.fill_tree)
            self.pingbtn = QPushButton("Ping all", objectName="chip"); self.pingbtn.clicked.connect(self.run_ping)
            h.addWidget(back); h.addWidget(self.search); h.addWidget(self.pingbtn); v.addLayout(h)
            self.tree = QTreeWidget(); self.tree.setColumnCount(4)
            self.tree.setHeaderLabels(["Location", "Ping", "Load", "★"])
            hi = self.tree.headerItem()
            hi.setToolTip(0, "Click Ping or Load to sort (again to flip); click Location for the grouped view")
            hi.setToolTip(1, "Round-trip time from your PC to the server (lower = snappier)")
            hi.setToolTip(2, "How busy the server is right now (lower = more free bandwidth)")
            self.tree.setIconSize(QSize(24, 16)); self.tree.setIndentation(14); self.tree.setTextElideMode(Qt.ElideNone)
            hd = self.tree.header(); hd.setStretchLastSection(False)
            hd.setSectionResizeMode(0, QHeaderView.Stretch); hd.setMinimumSectionSize(40)
            for c in (1, 2, 3): hd.setSectionResizeMode(c, QHeaderView.ResizeToContents)
            hd.setSectionsClickable(True); hd.sectionClicked.connect(self.header_click)
            self.tree.itemClicked.connect(self.tree_click); v.addWidget(self.tree)
            self.pinginfo = sub(); v.addWidget(self.pinginfo)
            v.addWidget(sub("Click a location to connect · ☆ to favorite · Load = how busy the server is"))
            self.stack.addWidget(w)

        def open_picker(self):
            self.fill_tree(); self.stack.setCurrentIndex(1); self.search.setFocus()
            if time.time() - cached_pings()["t"] > 600: self.run_ping()
            else: self.show_ping_age()

        def show_ping_age(self):
            age = int((time.time() - cached_pings()["t"]) / 60)
            how = "direct from your PC" if settings()["icmp_bypass"] or not self.connected else "through the VPN"
            self.pinginfo.setText(f"Pings measured {age} min ago, {how}.")

        def run_ping(self):
            self.pingbtn.setEnabled(False); self.pinginfo.setText(tr("Pinging all locations…"))
            self.bg("ping", lambda: ping_all(self.locs))

        def add_loc(self, parent, l, full=False):
            ms = self.pings.get(l["id"])
            it = QTreeWidgetItem(parent, [label(l) if full else l["city"] + (" (static IP)" if l["kind"] == "static" else ""),
                                          f"{ms} ms" if ms else "–",
                                          f"{l['load']}%" if l["kind"] not in OWN else "",
                                          "★" if l["id"] in self.state["favorites"] else "☆"])
            it.setIcon(0, self.icon_for(l)); it.setData(0, Qt.UserRole, l["id"]); it.setToolTip(0, label(l))
            it.setForeground(1, QColor(ACCENT if ms and ms < 150 else "#d9a400" if ms and ms < 250 else "#c0504d"))
            it.setForeground(3, QColor(ACCENT)); it.setForeground(2, QColor(PAL["muted"]))
            return it

        def header_click(self, col):
            if col in (1, 2):
                self.sort = (col, not self.sort[1]) if self.sort and self.sort[0] == col else (col, True)
            elif col == 0:
                self.sort = None
            names = ["Location", "Ping", "Load", "★"]
            if self.sort: names[self.sort[0]] += " ▲" if self.sort[1] else " ▼"
            self.tree.setHeaderLabels(names); self.fill_tree()

        def fill_tree(self):
            q = self.search.text().lower().strip(); self.tree.clear()
            locs = visible(self.locs)
            match = [l for l in locs if not q or q in label(l).lower() or q == l["cc"].lower()]
            if self.sort:
                col, asc = self.sort
                key = (lambda l: self.pings.get(l["id"]) or 99999) if col == 1 else (lambda l: l["load"])
                for l in sorted([l for l in match if l["kind"] not in OWN or col == 1], key=key, reverse=not asc):
                    self.add_loc(self.tree.invisibleRootItem(), l, full=True)
                return
            def group(name):
                g = QTreeWidgetItem(self.tree, [name]); f = g.font(0); f.setBold(True); g.setFont(0, f)
                g.setFlags(Qt.ItemIsEnabled); return g
            ded = [l for l in match if l["kind"] == "dedicated"]
            if ded or not q:
                g = group("Dedicated IP"); g.setExpanded(True)
                for l in ded: self.add_loc(g, l, full=True)
                if not ded:
                    a = QTreeWidgetItem(g, [tr("＋ Add your dedicated IP…")]); a.setData(0, Qt.UserRole, "add-dedicated")
                    a.setForeground(0, QColor(ACCENT))
            if not q:
                g = group("Recommended")
                sm = QTreeWidgetItem(g, ["Smart location", "", "", ""]); sm.setData(0, Qt.UserRole, "smart")
                sm.setIcon(0, QIcon.fromTheme("starred"))
                ex = {c.upper() for c in settings()["exclude_countries"]}
                for l in sorted([l for l in locs if l["kind"] == "generic" and not l["virtual"]
                                 and l["cc"] not in ex and self.pings.get(l["id"])],
                                key=lambda l: self.pings[l["id"]])[:5]:
                    self.add_loc(g, l, full=True)
                g.setExpanded(True)
            favs = [l for l in match if l["id"] in self.state["favorites"]]
            if favs:
                g = group("★ Favorites")
                for l in favs: self.add_loc(g, l, full=True)
                g.setExpanded(True)
            by_region = {}
            for l in match:
                if l["kind"] == "dedicated": continue
                by_region.setdefault(l["region"], {}).setdefault(l["country"], []).append(l)
            for region in sorted(by_region):
                g = group(region); g.setExpanded(bool(q) or region == "Custom")
                for country in sorted(by_region[region]):
                    ls = sorted(by_region[region][country], key=lambda l: (l["kind"], l["city"]))
                    if len(ls) == 1:
                        self.add_loc(g, ls[0], full=True)
                    else:
                        c = QTreeWidgetItem(g, [country]); c.setIcon(0, self.icon_for(ls[0]))
                        c.setFlags(Qt.ItemIsEnabled); c.setExpanded(bool(q))
                        for l in ls: self.add_loc(c, l)

        def add_dedicated(self):
            from PySide6.QtWidgets import QFileDialog, QMessageBox
            QMessageBox.information(self, "Add dedicated IP",
                "Tidewire connects to your dedicated IP with its WireGuard config file:\n\n"
                "1. Open my.surfshark.com → VPN → Manual setup → WireGuard.\n"
                "2. Choose your Dedicated IP as the location and download the .conf file.\n"
                "3. Select that file in the next window.\n\n"
                "It shows up under \"Dedicated IP\" at the top of the location list.")
            p, _ = QFileDialog.getOpenFileName(self, "Dedicated IP WireGuard config", str(Path.home() / "Downloads"),
                                               "WireGuard config (*.conf)")
            if not p: return
            t = Path(p).read_text(errors="replace")
            if not all(k in t for k in ("[Interface]", "PrivateKey", "[Peer]", "Endpoint")):
                QMessageBox.warning(self, "Tidewire", tr("That file isn't a WireGuard config.")); return
            import re
            dst = DEDICATED / (re.sub(r"[^\w.-]", "_", Path(p).stem)[:40] + ".conf")
            _write_private(dst, t)
            self.bg("refresh", lambda: fetch_locations(refresh=True))

        def tree_click(self, item, col):
            self.flash_row(item)
            lid = item.data(0, Qt.UserRole)
            if lid == "add-dedicated":
                self.add_dedicated(); return
            if not lid:
                item.setExpanded(not item.isExpanded()); return
            if col == 3 and lid != "smart":
                f = self.state["favorites"]
                f.remove(lid) if lid in f else f.append(lid)
                save_state(self.state); self.fill_tree(); return
            self.stack.setCurrentIndex(0)
            if lid == "smart":
                self.state["last"] = "smart"; save_state(self.state); self.go(smart(self.locs, self.pings))
            else:
                self.go(find(self.locs, lid))

        # ---- settings page
        def build_settings(self):
            outer = QWidget(); ov = QVBoxLayout(outer); ov.setContentsMargins(12, 12, 12, 12)
            h = QHBoxLayout(); back = QPushButton("‹", objectName="flat")
            back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
            h.addWidget(back); h.addWidget(QLabel("<b>Settings</b>")); h.addStretch()
            save = QPushButton("Save", objectName="chip"); save.clicked.connect(self.save_settings_page)
            h.addWidget(save); ov.addLayout(h)
            sa = QScrollArea(); sa.setWidgetResizable(True); sa.setFrameShape(QScrollArea.NoFrame)
            body = QWidget(); v = QVBoxLayout(body); sa.setWidget(body); ov.addWidget(sa)
            self.w = {}
            def box(title, note=None):
                g = QGroupBox(title); f = QFormLayout(g); f.setRowWrapPolicy(QFormLayout.WrapLongRows)
                if note: f.addRow(sub(note))
                v.addWidget(g); return f
            def chk(key, text, f, tip=None):
                c = QCheckBox(text); c.setToolTip(tip or ""); self.w[key] = c; f.addRow(c)
                if tip: f.addRow(sub(tip))
                return c

            f = box("Connection")
            self.w["protocol"] = QComboBox()
            for k, n in PROTOCOLS.items():
                self.w["protocol"].addItem(n, k)
                self.w["protocol"].setItemData(self.w["protocol"].count() - 1, tr(PROTO_TIPS[k]), Qt.ToolTipRole)
            self.w["protocol"].setToolTip(PROTO_HELP); f.addRow("Protocol", self.w["protocol"])
            f.addRow(sub(PROTO_HELP))
            chk("noborders", "NoBorders / Camouflage", f,
                "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.")
            self.w["multihop_entry"] = QComboBox(); f.addRow("MultiHop entry", self.w["multihop_entry"])
            f.addRow(sub("MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick."))
            chk("small_packets", "Small packets", f, "Smaller MTU (1280) for unstable or mobile networks.")
            chk("rotating_ip", "Rotating IP", f, "Switches to another server IP in the same location on a timer (brief reconnect).")
            self.w["rotate_minutes"] = QSpinBox(); self.w["rotate_minutes"].setRange(5, 240); self.w["rotate_minutes"].setSuffix(" min")
            f.addRow("Rotate every", self.w["rotate_minutes"])

            f = box("Privacy and security")
            chk("killswitch", "Kill switch", f, "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.")
            f.addRow(sub("With the kill switch on, disconnecting or weakening it asks for an administrator password."))
            chk("allow_lan", "Allow LAN while the kill switch blocks", f)
            chk("invisible_lan", "Invisible on LAN", f, "Other devices on your local network can't reach this PC. Needs the root helper.")
            chk("cleanweb", "CleanWeb / Threat protection", f, "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).")
            self.w["custom_dns"] = QLineEdit(placeholderText="e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)")
            f.addRow("Custom DNS", self.w["custom_dns"])

            f = box("Browser location", "Makes your browser's location and time zone fit the VPN server.")
            lb = QPushButton("Browser location…", objectName="chip"); lb.clicked.connect(self.open_match); f.addRow(lb)

            f = box("Bypasser", "WireGuard only.")
            self.w["bypass_mode"] = QComboBox()
            self.w["bypass_mode"].addItem("Bypass: listed sites/apps skip the VPN", "bypass")
            self.w["bypass_mode"].addItem("Route via VPN: only listed sites/apps use the VPN", "only")
            f.addRow(self.w["bypass_mode"])
            self.w["bypass_sites"] = QPlainTextEdit(placeholderText="one domain or IP per line"); self.w["bypass_sites"].setFixedHeight(80)
            f.addRow("Websites / IPs", self.w["bypass_sites"])
            self.w["bypass_apps"] = QPlainTextEdit(placeholderText="one command per line, e.g. steam"); self.w["bypass_apps"].setFixedHeight(80)
            f.addRow("Apps (reverse mode: experimental)", self.w["bypass_apps"])
            f.addRow(sub("Start listed apps from ⋮ → Launch app (or `tidewire bypass <cmd>`); apps already running aren't affected. "
                         "In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps."))

            f = box("Auto-connect")
            chk("autoconnect_startup", "Connect when the app starts", f)
            chk("launch_at_login", "Launch at login (in the tray)", f)
            chk("untrusted_wifi", "Connect automatically on untrusted Wi-Fi", f)
            self.w["trusted_ssids"] = QPlainTextEdit(placeholderText="trusted Wi-Fi names, one per line"); self.w["trusted_ssids"].setFixedHeight(60)
            f.addRow("Trusted networks", self.w["trusted_ssids"])
            tb = QPushButton("Trust the current Wi-Fi", objectName="chip"); tb.clicked.connect(self.trust_current)
            f.addRow(tb)

            f = box("Shortcuts", "Buttons shown on the home screen while connected. One per line: Name = command or URL")
            self.w["shortcuts"] = QPlainTextEdit(placeholderText="Discord = discord\nYouTube = https://youtube.com")
            self.w["shortcuts"].setFixedHeight(70); f.addRow(self.w["shortcuts"])

            f = box("Locations")
            self.w["exclude_countries"] = QLineEdit(placeholderText="ISO codes, e.g. US, GB")
            f.addRow("Smart location skips", self.w["exclude_countries"])
            chk("icmp_bypass", "Ping outside the VPN", f, "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.")
            chk("notifications", "Desktop notifications", f)

            f = box("Appearance", "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.")
            row = QHBoxLayout()
            self.accent_btn = QPushButton(); self.accent_btn.setToolTip(tr("Open the color picker (RGB, HSV or hex)"))
            self.accent_btn.clicked.connect(self.pick_accent)
            self.accent_edit = QLineEdit(maxLength=7, placeholderText="#02bd88"); self.accent_edit.setFixedWidth(90)
            self.accent_edit.setToolTip(tr("Type a hex color, e.g. #02bd88, and press Enter"))
            self.accent_edit.returnPressed.connect(lambda: self.set_accent(self.accent_edit.text().strip()) if _accent(
                self.accent_edit.text().strip()) else self.show_accent())
            rb = QPushButton("Reset", objectName="chip"); rb.setToolTip(tr("Back to the default green (#02bd88)"))
            rb.clicked.connect(lambda: self.set_accent("#02bd88"))
            for x in (self.accent_btn, self.accent_edit, rb): row.addWidget(x)
            row.addStretch(); f.addRow("Accent", row); self.show_accent()
            th = QComboBox()
            for k, n in (("system", "Match device"), ("dark", "Dark"), ("light", "Light")): th.addItem(n, k)
            th.setCurrentIndex(max(0, th.findData(settings().get("theme", "system"))))
            th.setToolTip(tr("Match device follows your system's light/dark setting and switches with it."))
            th.currentIndexChanged.connect(lambda _: self.set_theme(th.currentData())); f.addRow("Theme", th)
            lg = QComboBox()
            for k, n in LANGS.items(): lg.addItem(n, k)
            lg.setCurrentIndex(max(0, lg.findData(LANG[0])))
            lg.setToolTip(tr("Language of the app. Changing it restarts Tidewire (the VPN stays connected)."))
            lg.activated.connect(lambda _: self.set_language(lg.currentData())); f.addRow("Language", lg)

            def link(f, text, url, tip):
                b = QPushButton(text + " ↗", objectName="chip"); b.setToolTip(tip)
                b.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(url))); f.addRow(b); return b
            f = box("My account", "Opens your account on my.surfshark.com in the browser (sign in there). Tidewire itself never signs in.")
            link(f, "Subscription & billing", "https://my.surfshark.com/account/subscription/payments",
                 "See your plan, renewal date and payment method; upgrade, or cancel auto-renewal.")
            link(f, "Enter login code", "https://my.surfshark.com/account",
                 "Sign in a new device with a code: on the new device choose 'Logged in on another device?',\n"
                 "then on this page open My account → Enter login code and type the 6-character code it shows.")
            link(f, "Account dashboard", "https://my.surfshark.com/", "Your Surfshark account: devices, add-ons, Alert, Incogni and more.")

            f = box("Help & legal", "Tidewire is an unofficial app and collects no data. Surfshark's policies apply to your VPN account.")
            link(f, "Get help", "https://support.surfshark.com/", "Surfshark's help center and 24/7 live chat.")
            link(f, "Report a Tidewire bug", "https://github.com/AkiQ1776/tidewire/issues", "Problems with this app itself.")
            link(f, "Privacy policy", "https://surfshark.com/privacy", "Surfshark's privacy policy.")
            link(f, "Terms of service", "https://surfshark.com/terms-of-service", "Surfshark's terms of service.")

            f = box("Service credentials", "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).")
            self.cu = QLineEdit(placeholderText="service username"); self.cp = QLineEdit(placeholderText="service password")
            self.cp.setEchoMode(QLineEdit.Password)
            self.cred_lbl = QLabel(); self.cred_lbl.setWordWrap(True); f.addRow(self.cred_lbl)
            gb = QPushButton("Get my credentials ↗", objectName="chip")
            gb.setToolTip("Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\n"
                          "then open the Credentials tab to copy your service username and password.\n"
                          "These are NOT your Surfshark e-mail and password.")
            gb.clicked.connect(lambda: QDesktopServices.openUrl(QUrl("https://my.surfshark.com/vpn/manual-setup/main")))
            f.addRow(gb)
            f.addRow("Username", self.cu); f.addRow("Password", self.cp)
            self.ca_lbl = sub(); f.addRow(self.ca_lbl)
            cab = QPushButton("Choose IKEv2 certificate…", objectName="chip"); cab.clicked.connect(self.pick_ca)
            cab.setToolTip("Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\n"
                           "my.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\n"
                           "certificate authorities are tried, which usually works.")
            f.addRow(cab)

            f = box("System")
            self.helper_lbl = sub(); f.addRow(self.helper_lbl)
            hb = QPushButton("Install / update root helper", objectName="chip"); hb.clicked.connect(self.install_helper)
            hb.setToolTip("Installs a small root helper (asks for your password once). It's needed for the kill switch,\n"
                          "Invisible on LAN and per-app bypass, so Tidewire doesn't have to ask for your password every time.\n"
                          "Run it again after updating tidewire.")
            f.addRow(hb)
            ib = QPushButton("Install IKEv2 support", objectName="chip")
            ib.clicked.connect(lambda: self.bg("msg", install_ikev2))
            ib.setToolTip("Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n"
                          "(asks for your password). Only needed if you use the IKEv2 protocol.")
            f.addRow(ib)
            v.addStretch(); self.stack.addWidget(outer)

        def load_settings_page(self):
            st = settings()
            for k, c in self.w.items():
                if isinstance(c, QCheckBox): c.setChecked(bool(st[k]))
            p = self.w["protocol"]; p.setCurrentIndex(max(0, p.findData(st["protocol"])))
            mh = self.w["multihop_entry"]; mh.clear(); mh.addItem("Off", "")
            for l in sorted([l for l in self.locs if l["kind"] == "generic" and not l["virtual"]], key=label):
                mh.addItem(label(l), l["id"])
            mh.setCurrentIndex(max(0, mh.findData(st["multihop_entry"])))
            self.w["rotate_minutes"].setValue(st["rotate_minutes"])
            self.w["custom_dns"].setText(", ".join(st["custom_dns"]))
            bm = self.w["bypass_mode"]; bm.setCurrentIndex(max(0, bm.findData(st["bypass_mode"])))
            for k in ("bypass_sites", "bypass_apps", "trusted_ssids", "shortcuts"):
                self.w[k].setPlainText("\n".join(st[k]))
            self.w["exclude_countries"].setText(", ".join(st["exclude_countries"]))
            u, _ = creds(); self.cu.setText(u or ""); self.cp.clear()
            self.cp.setPlaceholderText("saved (type to change)" if u else "service password")
            self.load_cred_lbl()
            self.ca_lbl.setText(f"IKEv2 certificate: {'set' if IKE_CA.exists() else 'not set (system CAs will be tried)'}")
            self.helper_lbl.setText("Root helper: " + ("installed" if helper_installed() else
                                    "not installed (needed for kill switch, Invisible on LAN, app bypass)"))

        def save_settings_page(self):
            st = settings()
            for k, c in self.w.items():
                if isinstance(c, QCheckBox): st[k] = c.isChecked()
            st["protocol"] = self.w["protocol"].currentData()
            st["multihop_entry"] = self.w["multihop_entry"].currentData() or ""
            st["rotate_minutes"] = self.w["rotate_minutes"].value()
            st["custom_dns"] = [x.strip() for x in self.w["custom_dns"].text().replace(";", ",").split(",") if is_ip(x.strip())]
            st["bypass_mode"] = self.w["bypass_mode"].currentData()
            for k in ("bypass_sites", "bypass_apps", "trusted_ssids", "shortcuts"):
                st[k] = [x.strip() for x in self.w[k].toPlainText().splitlines() if x.strip()]
            st["exclude_countries"] = [x.strip().upper() for x in self.w["exclude_countries"].text().split(",") if x.strip()]
            needs = [n for k, n in (("killswitch", "Kill switch"), ("invisible_lan", "Invisible on LAN")) if st[k]]
            if st["bypass_apps"]: needs.append("app bypass")
            if needs and not helper_installed():
                QMessageBox.information(self, "Tidewire", f"{', '.join(needs)} need the root helper. Install it below.")
            save_settings(st); set_autostart(st["launch_at_login"])
            if self.cu.text().strip() and (self.cp.text() or creds()[1]):
                _write_private(CREDS, json.dumps({"user": self.cu.text().strip(), "pass": self.cp.text() or creds()[1]}))
                self.load_settings_page()
            if not self.connected:
                self.bg("fwidle", lambda: None if blocked() else fw_apply(connected=False))
            self.refresh_home(); self.stack.setCurrentIndex(0)
            if self.connected:
                if QMessageBox.question(self, "Tidewire", tr("Reconnect now to apply the changes?")) == QMessageBox.Yes:
                    s = session(); l = find(self.locs, s["id"]) if s else None
                    if l: self.go(l)

        def pick_ca(self):
            p, _ = QFileDialog.getOpenFileName(self, "Surfshark IKEv2 certificate", str(Path.home()), "Certificates (*.crt *.pem *.cer *.der)")
            if p:
                IKE_CA.write_bytes(Path(p).read_bytes()); self.load_settings_page()

        def trust_current(self):
            ssid = wifi_ssid()
            if not ssid:
                QMessageBox.information(self, "Tidewire", tr("Not connected to Wi-Fi.")); return
            cur = self.w["trusted_ssids"].toPlainText().splitlines()
            if ssid not in cur: self.w["trusted_ssids"].setPlainText("\n".join(cur + [ssid]))

        def install_helper(self):
            cmd = install_command()
            if not all(Path(f).is_file() for f in cmd[5:7]):
                QMessageBox.warning(self, "Tidewire", f"Helper files not found next to {Path(__file__).name}."); return
            if QMessageBox.question(self, "Tidewire", "This installs the root helper. You will be asked for an "
                    "administrator password.\n\nOnly files with exactly these fingerprints (SHA-256) are accepted. "
                    "You can compare them with the release notes:\n\n"
                    f"helper: {HELPER_SHA256}\npolicy: {POLICY_SHA256}\n\nContinue?") != QMessageBox.Yes:
                return
            def job():
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode:
                    raise RuntimeError("The root helper was not installed. Either the password was cancelled or a "
                                       f"file doesn't match its fingerprint.\n{r.stderr.strip()}")
                return "Root helper installed."
            self.bg("msg", job)

        # ---- map page
        def build_map(self):
            w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(12, 12, 12, 12)
            h = QHBoxLayout(); back = QPushButton("‹", objectName="flat")
            back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
            fit = QPushButton("Fit", objectName="chip"); fit.clicked.connect(lambda: self.map.fit())
            h.addWidget(back); h.addWidget(QLabel("<b>Map</b>")); h.addStretch(); h.addWidget(fit); v.addLayout(h)
            self.map = MapView(self); v.addWidget(self.map, 1)
            v.addWidget(sub("Dot color = load: green under 40%, yellow under 70%, red above. "
                            "Hover for ping/load, click to connect. Scroll to zoom, drag to pan."))
            self.stack.addWidget(w)

        def redraw_maps(self):
            s = session() if self.connected else None
            maps = [self.homemap] + ([self.map] if self.stack.currentIndex() == 4 else [])
            for mp in maps:
                try: mp.draw(self.locs, self.pings, s and s["id"])
                except Exception: pass

        def open_map(self):
            s = session() if self.connected else None
            self.stack.setCurrentIndex(4)
            try: self.map.draw(self.locs, self.pings, s and s["id"])
            except Exception as e: QMessageBox.warning(self, "Tidewire", f"Map failed: {e}")

        # ---- stats page
        def build_stats(self):
            w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(12, 12, 12, 12)
            h = QHBoxLayout(); back = QPushButton("‹", objectName="flat")
            back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
            h.addWidget(back); h.addWidget(QLabel("<b>Statistics</b>")); h.addStretch(); v.addLayout(h)
            self.stats_lbl = QLabel(); self.stats_lbl.setWordWrap(True); self.stats_lbl.setTextFormat(Qt.RichText)
            self.stats_lbl.setAlignment(Qt.AlignTop); v.addWidget(self.stats_lbl); v.addStretch()
            self.stack.addWidget(self.scrolled(w))

        def fill_stats(self):
            s = stats_summary()
            rows = "".join(f"<tr><td>{n}</td><td>&nbsp;{hms(t)}</td><td>&nbsp;↓ {human(rx)}</td><td>&nbsp;↑ {human(tx)}</td>"
                           f"<td>&nbsp;{c} sessions</td></tr>"
                           for n, (t, rx, tx, c) in (("Today", s["today"]), ("7 days", s["week"]), ("All time", s["all"])))
            top = "".join(f"<tr><td>{hms(t)}</td><td>&nbsp;{n}</td></tr>" for n, t in s["top"])
            esc = __import__("html").escape
            drops = "".join(f"<tr><td>{time.strftime('%d %b %H:%M', time.localtime(x['end']))}</td><td>&nbsp;{esc(x['label'])}"
                            f"<br>&nbsp;<span style='color:{PAL['muted'] if x.get('kind') == 'user' else '#d9a400'}'>"
                            f"{esc(x['reason'])} · after {hms(x['end'] - x['start'])}</span></td></tr>"
                            for x in disconnects(12)) or "<tr><td>None yet</td></tr>"
            cur = ""
            ss = session()
            if ss and self.connected:
                t = traffic()
                cur = (f"<p><b>Current session</b><br>{ss['label']} · {PROTOCOLS[ss['proto']]} · {hms(time.time() - ss['start'])}"
                       + (f" · ↓ {human(t[0])} ↑ {human(t[1])}" if t else "") + "</p>")
            self.stats_lbl.setText(f"{cur}<p><b>Usage</b></p><table>{rows}</table><p><b>Most used locations</b></p><table>{top}</table>"
                                   f"<p><b>Last disconnects</b></p><table>{drops}</table>")

        # ---- tray
        def build_tray(self):
            self.tray = QSystemTrayIcon(tray_icon(on=False), self)
            m = QMenu(); self.tray_toggle = QAction("Connect", self, triggered=self.toggle)
            m.addAction(self.tray_toggle); self.recent_menu = m.addMenu("Recent servers")
            pm = m.addMenu("Pause")
            for mins in (5, 15, 30, 60): pm.addAction(f"{mins} minutes", lambda m=mins: self.pause(m))
            m.addAction("Show", self.showNormal); m.addSeparator()
            m.addAction("Restart", self.restart); m.addAction("Quit", self.quit)
            self.tray.setContextMenu(m)
            self.tray.activated.connect(lambda r: self.setVisible(not self.isVisible()) if r == QSystemTrayIcon.Trigger else None)
            self.tray.show()

        def update_tray(self):
            """Icon, tooltip and the recent-servers menu. Only touches the tray when something changed:
            every update is a D-Bus round trip to plasmashell."""
            cur = self.current()
            recent = tuple(self.state.get("recent", []))
            d = self.exit_info(); place = f"{d.get('city')}, {d.get('country')}" if d else ""
            sig = (self.connected, self.flowing, cur and cur["id"], recent, len(self.locs), place, ACCENT)
            if getattr(self, "_tray_sig", None) == sig: return
            self._tray_sig = sig
            self.tray.setIcon(tray_icon(initials(cur) if self.connected and cur else "", not self.flowing, self.connected))
            self.tray.setToolTip("Tidewire – " + (tr("no traffic getting through") if self.connected and not self.flowing
                                                 else tr("connected to {server}").replace("{server}", label(cur)) if self.connected and cur
                                                 else tr("connected") if self.connected else tr("not connected"))
                                 + (f"\n{'⚠ ' if self.exit_mismatch() else ''}" + tr("exits in {place}").replace("{place}", place)
                                    if place and self.flowing else ""))
            self.tray_toggle.setText(tr("Disconnect" if self.connected else "Connect"))
            self.recent_menu.clear()
            for rid in recent:
                l = find(self.locs, rid)
                if not l or l.get("id") != rid: continue
                a = self.recent_menu.addAction(self.icon_for(l), label(l), lambda l=l: self.go(l))
                if self.connected and cur and cur["id"] == rid:
                    a.setCheckable(True); a.setChecked(True)
            if self.recent_menu.isEmpty():
                self.recent_menu.addAction(tr("No recent servers yet")).setEnabled(False)

        def set_accent(self, color):
            global ACCENT
            c = QColor(color)
            if not c.isValid(): return False
            ACCENT = c.name()
            st = settings(); st["accent"] = ACCENT; save_settings(st)
            self.apply_look(); return True

        def set_theme(self, mode):
            st = settings(); st["theme"] = mode; save_settings(st); self.apply_look()

        def apply_look(self):
            """Re-colour everything for the current theme + accent: stylesheet, icons, power button, lists, map."""
            resolve_pal()
            self.setStyleSheet(make_css()); self.setWindowIcon(app_icon())
            for a in ("_tray_sig", "_power_color", "_home_sig", "_dip_sig"): setattr(self, a, None)
            self.status.setStyleSheet(f"color:{ACCENT}" if self.flowing else "color:#d9a400" if self.connected else "")
            if hasattr(self, "title_lbl"): self.title_lbl.setText(self.title_html())
            if hasattr(self, "cred_lbl"): self.load_cred_lbl()
            if hasattr(self, "accent_edit"): self.show_accent()
            self.update_tray(); self.refresh_home(); self.fill_tree()
            if hasattr(self, "redraw_maps"): self.redraw_maps()

        def set_language(self, code):
            st = settings()
            if st.get("language") == code: return
            st["language"] = code; save_settings(st)
            if QMessageBox.question(self, "Tidewire", tr("Restart Tidewire now to change the language?")) == QMessageBox.Yes:
                self.restart()

        def restart(self):
            """Start the app afresh; the VPN isn't touched. It replaces its own process, because a new one would be
            closed together with this one when systemd runs the app."""
            if self.busy: QTimer.singleShot(500, self.restart); return      # let a connect or disconnect finish
            from PySide6.QtNetwork import QLocalServer
            for srv in QApplication.instance().findChildren(QLocalServer): srv.close()
            self.tray.hide(); QApplication.processEvents()
            os.execv(sys.executable, [sys.executable, os.path.abspath(sys.argv[0])] + ([] if self.isVisible() else ["--minimized"]))

        def load_cred_lbl(self):
            u, p = creds(); ok = bool(u and p)
            self.cred_lbl.setText(tr("✓ Credentials saved for {user}. You're all set: OpenVPN, IKEv2 and NoBorders will use them.")
                                  .replace("{user}", f"<b>{__import__('html').escape(u)}</b>") if ok
                                  else tr("No credentials saved yet. Use the button below to find them."))
            self.cred_lbl.setStyleSheet(f"color:{ACCENT}" if ok else f"color:{PAL['muted']}")

        def pick_accent(self):
            from PySide6.QtWidgets import QColorDialog
            old = ACCENT
            d = QColorDialog(QColor(ACCENT), self); d.setWindowTitle("Accent color")
            d.setOption(QColorDialog.DontUseNativeDialog)          # has RGB, HSV and HTML (hex) fields
            d.currentColorChanged.connect(lambda c: self.set_accent(c.name()))   # live preview
            if not d.exec(): self.set_accent(old)

        def closeEvent(self, e):
            e.ignore(); self.hide()

        def showEvent(self, e):
            super().showEvent(e)
            if getattr(self, "_stale", False):
                self._stale = False; self._home_sig = None
                QTimer.singleShot(0, lambda: (self.refresh_home(), self.redraw_maps()))

        def quit(self):
            self.tray.hide(); QApplication.quit()

        # ---- actions
        def toggle(self):
            if self.busy:
                self.pulse(flash=True)                  # a click while connecting never silently cancels it
                if getattr(self, "connecting", False) and (self.next_loc or not self.cancel_req) and QMessageBox.question(
                        self, "Tidewire", tr("Still connecting. Stop trying?")) == QMessageBox.Yes:
                    self.cancel_req = True; self.next_loc = None; self.sub.setText(tr("Cancelling…"))
                return
            if self.connected or self.paused_until > time.time():
                self.paused_until = 0; self.user_down = True
                self.set_busy("Disconnecting…"); self.bg("down", disconnect)
            else:
                self.go(self.selected() or smart(self.locs, self.pings))

        def go(self, loc, avoid_ip=None, quiet=False, hold=None):
            """Connect. While another connect is running, a different server replaces it."""
            if self.busy:
                self.pulse(flash=True)
                if loc and not quiet and getattr(self, "connecting", False) and loc["id"] != (self.next_loc or self.target)["id"]:
                    self.next_loc = loc; self.cancel_req = True
                    self.status.setText(tr("Switching")); self.sub.setText(label(loc))
                return
            if not loc: return
            before = lambda: None
            if official_app_up():
                if quiet: return
                before = self.ask_take_over()
                if before is None: return
            why, self.drop_why = self.drop_why, None
            self.user_down = False; self.paused_until = 0
            self.quiet_fail = quiet; self.pending = loc if quiet else None
            self.set_busy(f"Connecting to {label(loc)}…"); self.connecting = True; self.cancel_req = False
            self.target = loc; self.next_loc = None
            def job():
                if why: note_drop(*why)
                self._hold = (quiet or blocked()) if hold is None else hold
                before()
                return connect_fallback(loc, avoid_ip, report=lambda m: self.bus.done.emit("progress", m),
                                        cancelled=lambda: "swap" if self.next_loc else self.cancel_req, hold=self._hold)
            self.bg("up", job)

        def ask_take_over(self):
            """The official app is connected: ask before touching it. Returns what to run first, None = don't."""
            q = QMessageBox(QMessageBox.Question, "Tidewire", "The official Surfshark app is connected, and only one "
                            "VPN can run at a time.\n\nClose it and connect with Tidewire instead? Your internet drops "
                            "for a few seconds and isn't protected during the switch.", QMessageBox.Yes | QMessageBox.No, self)
            q.setDefaultButton(QMessageBox.No); box = None
            if official_autostart():
                box = QCheckBox("Also stop it from starting at login"); q.setCheckBox(box)
            if q.exec() != QMessageBox.Yes: return None
            stop = bool(box and box.isChecked())
            return lambda: take_over(stop)

        def unblock(self):
            if self.busy: return
            self.user_down = True; self.pending = None; self.paused_until = 0
            self.set_busy("Unblocking…"); self.bg("down", unblock)

        def pause(self, mins):
            if not self.connected or self.busy: return
            self.paused_until = time.time() + mins * 60; self.user_down = True
            self.set_busy("Pausing…"); self.bg("down", lambda: disconnect(f"Paused for {mins} minutes"))

        def pulse(self, flash=False):
            """Animate the power button while busy so every click visibly does something."""
            if not hasattr(self, "_spin"):
                self._spin = QTimer(self); self._spin_i = 0
                self._spin.timeout.connect(self._spin_tick)
            if self.busy and not self._spin.isActive():
                self._spin_i = 0; self._spin.start(350)
            if flash: self.power.setDown(True); QTimer.singleShot(120, lambda: self.power.setDown(False))

        def _spin_tick(self):
            if not self.busy:
                self._spin.stop(); self.power.setText("⏻"); return
            self._spin_i += 1
            self.power.setText(("◐", "◓", "◑", "◒")[self._spin_i % 4])

        def flash_row(self, item):
            """Fade an accent highlight out of a clicked list row so the click visibly registers."""
            a = QVariantAnimation(self); a.setDuration(500); a.setStartValue(0.6); a.setEndValue(0.0)
            def step(v):
                try:
                    c = QColor(ACCENT); c.setAlphaF(v)
                    for i in range(item.columnCount()): item.setBackground(i, QBrush(c) if v > 0.01 else QBrush())
                except RuntimeError:
                    a.stop()                                 # the list was rebuilt
            a.valueChanged.connect(step); a.start(QAbstractAnimation.DeleteWhenStopped)

        def power_glow(self):
            """Resting glow on the power button that tells the state at a glance:
            pulsing = connecting, accent = connected, amber = no traffic, none = off."""
            if self.busy:
                if getattr(self, "_pg", None) == "busy": return
                self._pg = "busy"; glow(self.power, flash=False, base=0)
                a = QVariantAnimation(self.power); a.setDuration(1100); a.setLoopCount(-1)
                a.setStartValue(6.0); a.setKeyValueAt(0.5, 34.0); a.setEndValue(6.0)
                eff = QGraphicsDropShadowEffect(self.power); eff.setOffset(0, 0); eff.setColor(QColor(ACCENT))
                self.power.setGraphicsEffect(eff)
                a.valueChanged.connect(lambda v, e=eff: e.setBlurRadius(v))
                self.power._glow_anim = a; a.start(QAbstractAnimation.DeleteWhenStopped); return
            state = "on" if self.flowing else "amber" if self.connected else "off"
            if getattr(self, "_pg", None) == state: return
            self._pg = state
            if state == "on": glow(self.power, flash=False, color=ACCENT, base=28)
            elif state == "amber": glow(self.power, flash=False, color="#d9a400", base=28)
            else: glow(self.power, flash=False, base=0)

        def set_busy(self, text):
            self.busy = True; self.pulse(); self.power_glow()
            if " to " in text:
                a, b = text.split(" to ", 1); self.status.setText(a); self.sub.setText(b.rstrip("…"))
            else:
                self.status.setText(text); self.sub.setText("")
            self.refresh_home()

        def run_speed(self):
            self.speedbtn.setEnabled(False); self.speedlbl.setText(tr("Testing… (about 20 s)"))
            self.bg("speed", speedtest)

        @property
        def flowing(self):
            return self.connected and getattr(self, "traffic", False)

        def watch_dns(self, start, now):
            """Every minute, check that the DNS server still answers."""
            if self._dns["start"] != start:
                self._dns = {"start": start, "next": now + 60, "misses": 0, "warned": False}
            elif start and now >= self._dns["next"]:
                self._dns["next"] = now + 60
                self.bg("dns", lambda: (start, dns_alive()))

        def dns_result(self, start, ok):
            """Two misses in a row while traffic flows: use the next ad-blocking DNS, or warn if there is none."""
            d = self._dns; s = session(); st = settings()
            if self.busy or not self.flowing or not s or s["start"] != start or d["start"] != start: return
            if st["bypass_mode"] == "only" and st["bypass_sites"]: return      # names don't use the tunnel's DNS
            if ok: d.update(misses=0, warned=False); return
            d["misses"] += 1
            if d["misses"] < 2: d["next"] = time.time() + 10; return
            l = find(self.locs, s["id"])
            if clean_dns(st) and l and not official_app_up():
                old, to = next_clean_dns()
                notify("CleanWeb DNS changed", f"{old}'s server stopped answering. Reconnecting with {to}.")
                self.drop_why = (f"{old}'s ad-blocking DNS stopped answering", time.time())
                self.go(l, quiet=True)
            elif not d["warned"]:
                d["warned"] = True
                notify("DNS isn't answering", ("Your custom" if st["custom_dns"] else "The") +
                       " DNS server stopped answering, so websites may not open.")

        def show_exit(self):
            d = self.exit[1]; self.sub.setText(f"{d.get('city')}, {d.get('country')} · {d.get('ip')}")

        def poll(self):
            if self.busy or getattr(self, "_polling", False): return   # a slow check never stacks up
            self._polling = True; self.bg("poll", poll_state)

        def why_off(self, link, rtt):
            """One line saying why the VPN is off right now."""
            if official_app_up(): return tr("The official Surfshark app is connected")
            if not link: return tr("No network: your Wi-Fi or cable is disconnected")
            err = getattr(self, "last_error", "")
            if not self.user_down and (session() or getattr(self, "pending", None)):
                if self.retries > 5: return tr("Couldn't reconnect after 5 tries. Click the button to retry") + (f" · {err}" if err else "")
                return (tr("Connection lost at") + " " + time.strftime("%H:%M", time.localtime(getattr(self, "drop_at", 0) or time.time()))
                        + f" · {tr('reconnecting')} ({max(1, self.retries)}/5)")
            if err: return tr("Last attempt failed") + f": {err}"
            if rtt is None and blocked(): return tr("Kill switch is blocking traffic until you connect")
            if rtt is None: return tr("No internet even without the VPN")
            return tr("You're disconnected. Click the button to connect")

        def watchdog(self):
            """Auto-connect, pause resume, IP rotation, unexpected-drop and dead-tunnel recovery."""
            st = settings(); now = time.time()
            if self.busy or official_app_up() or TESTING: return
            if (self.connected and not self.flowing and not self.user_down and getattr(self, "link", True)
                    and getattr(self, "dead_since", 0) and now - self.dead_since >= 20):
                self.drop_why = ("The server stopped passing traffic", self.dead_since)
                self.dead_since = 0; s = session()
                l = self.selected() or (s and find(self.locs, s["id"]))
                if l:
                    notify(tr("No traffic through the VPN"), tr("Reconnecting…"))
                    self.go(l, quiet=True); return
            if self.paused_until and now >= self.paused_until:
                self.paused_until = 0; self.go(self.selected() or smart(self.locs, self.pings)); return
            if self.paused_until: return
            if not self.connected and (session() or getattr(self, "pending", None)) and not self.user_down:
                self.retries += 1
                if self.retries <= 5:
                    s = session(); l = self.selected() or (s and find(self.locs, s["id"])) or self.pending
                    if self.retries == 1:
                        notify("VPN connection lost", "Reconnecting…" + (" Kill switch is blocking traffic." if st["killswitch"] else ""))
                    self.go(l, quiet=True); return
                if self.retries == 6:
                    notify("Couldn't reconnect the VPN", "Gave up after 5 tries. Click connect to try again.")
            if not self.connected and st["untrusted_wifi"]:
                ssid = wifi_ssid()
                if ssid and ssid != self.last_ssid and ssid not in st["trusted_ssids"]:
                    self.last_ssid = ssid; notify("Untrusted Wi-Fi", f"Connecting the VPN on {ssid}")
                    self.go(self.selected() or smart(self.locs, self.pings)); return
                self.last_ssid = ssid
            if self.connected and st["rotating_ip"] and now - self.last_rotate > st["rotate_minutes"] * 60:
                s = session()
                if s and s["proto"] == "wireguard" and not s.get("hop"):
                    self.last_rotate = now; l = find(self.locs, s["id"])
                    if l: self.go(l, avoid_ip=s["ip"])

        def on_done(self, tag, res):
            if tag == "flags" and isinstance(res, dict):
                self.icons = {cc: QIcon(p) for cc, p in res.items()}; self.refresh_home(); return
            if tag == "refresh" and isinstance(res, list) and res:
                self.locs = res; self.refresh_home(); self.redraw_maps(); return
            if tag == "msg":
                QMessageBox.information(self, "Tidewire", str(res)); self.load_settings_page()
                self.mine_at = 0; self.refresh_home(); return
            if tag == "tested":
                (QMessageBox.information if isinstance(res, tuple) and res[0] else QMessageBox.warning)(
                    self, "Tidewire", res[1] if isinstance(res, tuple) else str(res)); return
            if tag == "browser":
                if isinstance(res, tuple): self.mine = res[0]; self.matchbtn.setText("🌐  " + res[1])
                return
            if tag == "fwcheck":
                if isinstance(res, Exception):
                    QMessageBox.warning(self, "Tidewire", f"{res}\n\nIf you have no internet, run: tidewire unblock")
                elif res == "released":
                    notify("Internet unblocked", "Removed kill switch rules left over from an earlier session.")
                return
            if tag in ("bypass", "fwidle"):
                if isinstance(res, Exception): QMessageBox.warning(self, "Tidewire", str(res))
                return
            if tag == "ping":
                self.pingbtn.setEnabled(True)
                if isinstance(res, dict): self.pings = res; self.fill_tree(); self.refresh_home(); self.show_ping_age(); self.redraw_maps()
                else: self.pinginfo.setText(f"Ping failed: {res}")
                return
            if tag == "speed":
                self.speedbtn.setEnabled(True)
                self.speedlbl.setText(f"Ping {res[0]} ms · ↓ {res[1]} Mbps · ↑ {res[2]} Mbps" + ("" if self.connected else "  (VPN off)")
                                      if isinstance(res, tuple) else f"Speed test failed: {res}")
                return
            if tag == "leak":
                if isinstance(res, Exception): QMessageBox.warning(self, "Tidewire", str(res)); return
                QMessageBox.information(self, "IP / DNS check",
                    f"Public IP: {res['ip']}\n{res['where']} · {res['isp']}\nSurfshark says: "
                    f"{'protected' if res['secured'] else 'NOT protected'}\n\nDNS resolver websites see: "
                    f"{res['dns']} ({res['dns_org'] or '?'})\n\n"
                    + ("⚠ Possible DNS leak: this is the same resolver as without the VPN." if res["leak"]
                       else "No DNS leak detected." if self.connected else
                       "VPN is off; this result is saved as your baseline for leak checks."))
                return
            if tag == "ip":
                s = session() if self.connected else None
                if s and isinstance(res, tuple) and res[0] == s["start"] and isinstance(res[1], dict):
                    before = self.exit_mismatch()
                    self.exit = res; self.show_exit(); self.update_tray(); self.refresh_home()
                    if self.exit_mismatch() not in ("", before): notify("Different exit country", self.exit_mismatch())
                return
            if tag == "dns":
                if isinstance(res, tuple): self.dns_result(*res)
                return
            if tag == "progress":
                if self.busy and not self.cancel_req: self.sub.setText(str(res))
                return
            if tag in ("up", "down"):
                self.busy = False; self.connecting = False; self.state = load_state(); self.power.setText("⏻")
                self.power_glow()
                quiet = tag == "up" and getattr(self, "quiet_fail", False); self.quiet_fail = False
                nxt, self.next_loc = self.next_loc, None
                if tag == "up" and nxt:
                    self.go(nxt, hold=self._hold)
                    if self.busy: return
                if isinstance(res, Cancelled) and res.args:          # stopped for a swap that isn't happening
                    self.user_down = True; self.pending = None
                    self.set_busy("Disconnecting…"); self.bg("down", disconnect); return
                if isinstance(res, Cancelled):
                    self.user_down = True; self.pending = None
                elif isinstance(res, Exception):
                    self.last_error = str(res).split("\n\n")[-1].split("\n")[0][:120]
                    if tag == "down":                        # nothing was switched off: keep looking after it
                        self.paused_until = 0; self.user_down = session() is None
                    if quiet and self.pending:               # auto-reconnect: the watchdog tries again
                        pass
                    else:
                        if tag == "up" and not session(): self.user_down = True
                        self.pending = None
                        QMessageBox.warning(self, "Tidewire", str(res))
                elif tag == "up":
                    self.retries = 0; self.last_rotate = time.time(); self.pending = None; self.last_error = ""
                    s = session(); notify("VPN connected", (s["label"] if s else "") + (f" · {res}" if res else ""))
                self.bg("poll", poll_state); return
            if tag == "poll": self._polling = False
            if tag == "poll" and not isinstance(res, Exception):
                if isinstance(res, dict):
                    up, ok, rtt, link = res["up"], res["ok"], res.get("rtt"), res.get("link", True)
                else:
                    up, ok, rtt, link = bool(res), getattr(self, "traffic", False), None, True
                was = self.connected; self.connected = up; now = time.time(); self.link = link
                # traffic: one success shows Connected; two misses in a row (~4 s) show No traffic
                self.misses = 0 if ok else getattr(self, "misses", 0) + 1
                if not up or not was: self.traffic = ok
                elif ok: self.traffic = True
                elif self.misses >= 2: self.traffic = False
                if self.flowing or not up: self.dead_since = 0
                elif not getattr(self, "dead_since", 0): self.dead_since = now
                if was and not up and not self.user_down:
                    if session() is None: self.user_down = True          # disconnected from the terminal
                    else:
                        self.drop_at = now
                        self.drop_why = ("Your Wi-Fi or cable was disconnected" if not link else
                                         "The official Surfshark app connected" if official_app_up() else
                                         "The tunnel went down by itself", now)
                if self.connected and self.flowing:
                    self.status.setText(tr("Connected")); self.status.setStyleSheet(f"color:{ACCENT}")
                    s = session(); start = s and s["start"]
                    known = bool(self.exit and self.exit[0] == start)
                    if known: self.show_exit()
                    else: self.sub.setText(tr("Traffic is getting through · checking your new IP…"))
                    # the exit can change during a session: look again every 5 minutes (15 s while unknown)
                    if self._ip_asked[0] != start or now - self._ip_asked[1] >= (300 if known else 15):
                        self._ip_asked = (start, now); self.bg("ip", lambda: (start, public_ip()))
                    self.watch_dns(start, now)
                    t = traffic(); rate = ""
                    last = getattr(self, "_last_t", None)
                    if t and last and now > last[0]:
                        dt = now - last[0]; rate = f" · ↓ {human(max(0, t[0] - last[1]) / dt)}/s ↑ {human(max(0, t[1] - last[2]) / dt)}/s"
                    self._last_t = (now, *t) if t else None
                    q = ("" if rtt is None else f" · {tr('Good') if rtt < 120 else tr('OK') if rtt < 250 else tr('Slow')} ({rtt} ms)")
                    if s:
                        hop = f" · via {s['hop']}" if s.get("hop") else ""
                        self.live.setText(f"{hms(now - s['start'])}{hop}{q}{rate}")
                elif self.connected:
                    self.status.setText(tr("No traffic")); self.status.setStyleSheet("color:#d9a400")
                    left = max(0, 20 - int(now - (self.dead_since or now)))
                    self.sub.setText(tr("Your Wi-Fi or cable is disconnected") if not link else
                                     tr("The VPN server stopped passing traffic") +
                                     (f" · {tr('reconnecting in')} {left} s" if left and not self.user_down else ""))
                    self.live.setText("")
                else:
                    self.live.setText(""); self._last_t = None
                    if self.paused_until > now:
                        self.status.setText(tr("Paused")); self.status.setStyleSheet("color:#d9a400")
                        self.sub.setText("Resumes at " + time.strftime("%H:%M", time.localtime(self.paused_until)))
                    else:
                        self.status.setText(tr("Not connected")); self.status.setStyleSheet("")
                        self.sub.setText(self.why_off(link, rtt))
                    if was and not self.user_down:
                        notify(tr("VPN disconnected"), tr("The connection dropped.") +
                               ("" if link else " " + tr("Your Wi-Fi or cable is disconnected")))
                self.power_glow()
                self.update_tray()
                if self.isVisible():
                    self.refresh_home()
                    if was != self.connected: self.redraw_maps()
                else:
                    self._stale = True
                self.watchdog()
                if self.drop_why:                        # nothing is reconnecting, so note it here
                    why, self.drop_why = self.drop_why, None
                    self.bg("note", lambda: note_drop(*why))

    app = QApplication(sys.argv); app.setApplicationName(APP); app.setDesktopFileName(APP)
    app.setQuitOnLastWindowClosed(False)
    srv = single_instance(app, "plus")
    if srv is None: return
    app._click_glow = ClickGlow(); app.installEventFilter(app._click_glow)
    w = Win(); serve_instance(srv, "plus", w)
    if not minimized: w.show()
    sys.exit(app.exec())


# UI translations: {language: {English text: translated text}}.
TRANSLATIONS = {
    "de": {
        "(add apps in Settings → Bypasser)": "(Apps unter Einstellungen → Bypasser hinzufügen)",
        "Accent": "Akzent",
        "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.": "Akzentfarbe für Schaltflächen, Hervorhebungen, die Karte und das Tray-Symbol. Wird sofort angewendet.",
        "Account dashboard": "Kontoübersicht",
        "Account dashboard ↗": "Kontoübersicht ↗",
        "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.": "Genauer Ping pro Standort; während der Verbindung gesendete Pings verraten dem angepingten Server deine echte IP.",
        "Add dedicated IP": "Dedizierte IP hinzufügen",
        "Add dedicated IP…": "Dedizierte IP hinzufügen…",
        "Alert (breach alerts)": "Alert (Datenleck-Warnungen)",
        "Allow LAN while the kill switch blocks": "LAN erlauben, während der Kill Switch blockiert",
        "Alternative ID": "Alternative ID",
        "Appearance": "Darstellung",
        "Apps (reverse mode: experimental)": "Apps (Umkehrmodus: experimentell)",
        "Auto-connect": "Automatisch verbinden",
        "Back to the default green (#02bd88)": "Zurück zum Standardgrün (#02bd88)",
        "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).": "Blockiert Werbung, Tracker und Malware-Domains (Mullvad-Blocking-DNS, verschlüsselt).",
        "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.": "Blockiert den gesamten Internetverkehr, wenn das VPN unerwartet abbricht. Benötigt den Root-Helfer.",
        "Buttons shown on the home screen while connected. One per line: Name = command or URL": "Schaltflächen auf dem Startbildschirm während der Verbindung. Eine pro Zeile: Name = Befehl oder URL",
        "Bypass: listed sites/apps skip the VPN": "Bypass: Aufgelistete Websites/Apps umgehen das VPN",
        "Bypasser": "Bypasser",
        "Check IP / DNS leaks": "IP-/DNS-Lecks prüfen",
        "Choose IKEv2 certificate…": "IKEv2-Zertifikat auswählen…",
        "CleanWeb / Threat protection": "CleanWeb / Bedrohungsschutz",
        "Click Ping or Load to sort (again to flip); click Location for the grouped view": "Auf Ping oder Last klicken zum Sortieren (nochmals zum Umkehren); auf Standort klicken für die gruppierte Ansicht",
        "Click a location to connect · ☆ to favorite · Load = how busy the server is": "Standort anklicken zum Verbinden · ☆ für Favoriten · Last = Auslastung des Servers",
        "Connect automatically on untrusted Wi-Fi": "Automatisch mit nicht vertrauenswürdigem WLAN verbinden",
        "Connect to your dedicated IP": "Mit deiner dedizierten IP verbinden",
        "Connect when the app starts": "Beim Start der App verbinden",
        "Connected": "Verbunden",
        "Connection": "Verbindung",
        "Custom DNS": "Eigener DNS",
        "Dark": "Dunkel",
        "Dedicated IP": "Dedizierte IP",
        "Desktop notifications": "Desktop-Benachrichtigungen",
        "Disconnect": "Trennen",
        "Dot color = load: green under 40%, yellow under 70%, red above. Hover for ping/load, click to connect. Scroll to zoom, drag to pan.": "Punktfarbe = Last: grün unter 40 %, gelb unter 70 %, rot darüber. Für Ping/Last darüberfahren, zum Verbinden klicken. Mit dem Mausrad zoomen, ziehen zum Verschieben.",
        "Enter login code ↗": "Anmeldecode eingeben ↗",
        "Fast, and reconnects instantly when you switch networks. Mainly for phones moving between networks; it brings little benefit on a desktop. Easy for networks to block.": "Schnell und verbindet sich beim Netzwerkwechsel sofort neu. Vor allem für Smartphones, die zwischen Netzwerken wechseln; auf einem Desktop bringt es wenig. Von Netzwerken leicht zu blockieren.",
        "Fastest and lightest. Best for everyday use, calls and screenshare.": "Am schnellsten und leichtesten. Ideal für den Alltag, Anrufe und Bildschirmfreigabe.",
        "Fit": "Anpassen",
        "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).": "Für OpenVPN, IKEv2 und NoBorders. Zu finden unter my.surfshark.com → Manual setup → Credentials. Nur auf diesem PC gespeichert (Modus 600).",
        "Get help ↗": "Hilfe erhalten ↗",
        "Get my credentials ↗": "Meine Zugangsdaten abrufen ↗",
        "Hardest to block: looks like normal HTTPS. Use it when a network blocks VPNs: hotel, work or public Wi-Fi, or a country with VPN filtering. Can lag on calls.": "Am schwersten zu blockieren: sieht aus wie normales HTTPS. Verwende es, wenn ein Netzwerk VPNs blockiert: Hotel, Arbeit oder öffentliches WLAN, oder ein Land mit VPN-Filterung. Kann bei Anrufen ruckeln.",
        "Help & legal": "Hilfe & Rechtliches",
        "How busy the server is right now (lower = more free bandwidth)": "Aktuelle Auslastung des Servers (niedriger = mehr freie Bandbreite)",
        "ISO codes, e.g. US, GB": "ISO-Codes, z. B. US, GB",
        "Install / update root helper": "Root-Helfer installieren / aktualisieren",
        "Install IKEv2 support": "IKEv2-Unterstützung installieren",
        "Installs a small root helper (asks for your password once). It's needed for the kill switch,\nInvisible on LAN and per-app bypass, so Tidewire doesn't have to ask for your password every time.\nRun it again after updating tidewire.": "Installiert einen kleinen Root-Helfer (fragt einmalig nach deinem Passwort). Er wird für den Kill Switch,\nUnsichtbar im LAN und den App-Bypass benötigt, damit Tidewire nicht jedes Mal nach deinem Passwort fragen muss.\nFühre ihn nach einem Update von Tidewire erneut aus.",
        "Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n(asks for your password). Only needed if you use the IKEv2 protocol.": "Installiert strongSwan, die Systemkomponente, die NetworkManager für IKEv2-Verbindungen verwendet\n(fragt nach deinem Passwort). Nur nötig, wenn du das IKEv2-Protokoll nutzt.",
        "Invisible on LAN": "Unsichtbar im LAN",
        "Kill switch": "Kill Switch",
        "Language": "Sprache",
        "Language of the app. Changing it restarts Tidewire (the VPN stays connected).": "Sprache der App. Eine Änderung startet Tidewire neu (das VPN bleibt verbunden).",
        "Launch app (Bypasser)": "App starten (Bypasser)",
        "Launch at login (in the tray)": "Beim Anmelden starten (im Tray)",
        "Light": "Hell",
        "Load": "Last",
        "Location": "Standort",
        "Locations": "Standorte",
        "Map": "Karte",
        "Match device": "Wie Gerät",
        "Match device follows your system's light/dark setting and switches with it.": "„Wie Gerät“ folgt der Hell-/Dunkel-Einstellung deines Systems und wechselt mit ihr.",
        "MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick.": "MultiHop (WireGuard): Dein Datenverkehr läuft zuerst über den Eingangsserver und dann über den gewählten Standort.",
        "MultiHop entry": "MultiHop-Eingang",
        "My account": "Mein Konto",
        "No credentials saved yet. Use the button below to find them.": "Noch keine Zugangsdaten gespeichert. Mit der Schaltfläche unten findest du sie.",
        "No recent servers yet": "Noch keine letzten Server",
        "NoBorders / Camouflage": "NoBorders / Camouflage",
        "Not connected": "Nicht verbunden",
        "Not connected to Wi-Fi.": "Nicht mit WLAN verbunden.",
        "Open configs folder": "Konfigurationsordner öffnen",
        "Open the color picker (RGB, HSV or hex)": "Farbwähler öffnen (RGB, HSV oder Hex)",
        "OpenVPN TCP or NoBorders: a network blocks VPNs, like hotel, work or public Wi-Fi, or a country with VPN filtering.\nIKEv2: mainly for phones moving between networks; it brings little benefit on a desktop.": "OpenVPN TCP oder NoBorders: Ein Netzwerk blockiert VPNs, etwa im Hotel, bei der Arbeit oder im öffentlichen WLAN, oder ein Land filtert VPNs.\nIKEv2: vor allem für Smartphones, die zwischen Netzwerken wechseln; auf einem Desktop bringt es wenig.",
        "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.": "OpenVPN TCP über die verschleierten Server von Surfshark, für Netzwerke, die VPNs blockieren. Benötigt Dienst-Zugangsdaten.",
        "Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\nthen open the Credentials tab to copy your service username and password.\nThese are NOT your Surfshark e-mail and password.": "Öffnet my.surfshark.com → VPN → Manual setup. Melde dich an, wähle ein beliebiges Protokoll\nund öffne dann den Tab „Credentials“, um deinen Dienst-Benutzernamen und dein Passwort zu kopieren.\nDas sind NICHT deine Surfshark-E-Mail-Adresse und dein Passwort.",
        "Opens your account on my.surfshark.com in the browser (sign in there). Tidewire itself never signs in.": "Öffnet dein Konto auf my.surfshark.com im Browser (dort anmelden). Tidewire selbst meldet sich nie an.",
        "Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\nmy.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\ncertificate authorities are tried, which usually works.": "Optional. Wähle das IKEv2-Stammzertifikat von Surfshark (.crt/.pem), herunterladbar unter\nmy.surfshark.com → Manual setup → IKEv2. Ohne es werden die integrierten\nZertifizierungsstellen des Systems versucht, was meist funktioniert.",
        "Other devices on your local network can't reach this PC. Needs the root helper.": "Andere Geräte in deinem lokalen Netzwerk können diesen PC nicht erreichen. Benötigt den Root-Helfer.",
        "Password": "Passwort",
        "Pause": "Pause",
        "Paused": "Pausiert",
        "Ping": "Ping",
        "Ping all": "Alle pingen",
        "Ping outside the VPN": "Ping außerhalb des VPN",
        "Pinging all locations…": "Alle Standorte werden angepingt…",
        "Privacy and security": "Datenschutz und Sicherheit",
        "Privacy policy ↗": "Datenschutzrichtlinie ↗",
        "Problems with this app itself.": "Probleme mit der App selbst.",
        "Protocol": "Protokoll",
        "Quit": "Beenden",
        "Restart": "Neu starten",
        "Recent": "Zuletzt",
        "Recent servers": "Letzte Server",
        "Reconnect now to apply the changes?": "Jetzt neu verbinden, um die Änderungen anzuwenden?",
        "Refresh locations": "Standorte aktualisieren",
        "Report a Tidewire bug ↗": "Tidewire-Fehler melden ↗",
        "Reset": "Zurücksetzen",
        "Restart Tidewire now to change the language?": "Tidewire jetzt neu starten, um die Sprache zu ändern?",
        "Rotate every": "Wechseln alle",
        "Rotating IP": "Wechselnde IP",
        "Round-trip time from your PC to the server (lower = snappier)": "Laufzeit von deinem PC zum Server (niedriger = reaktionsschneller)",
        "Route via VPN: only listed sites/apps use the VPN": "Über VPN leiten: Nur aufgelistete Websites/Apps nutzen das VPN",
        "Save": "Speichern",
        "Search (private search)": "Search (private Suche)",
        "Search for a country or city": "Land oder Stadt suchen",
        "See your plan, renewal date and payment method; upgrade, or cancel auto-renewal.": "Sieh dir deinen Tarif, das Verlängerungsdatum und die Zahlungsmethode an; upgrade oder kündige die automatische Verlängerung.",
        "Selected location": "Ausgewählter Standort",
        "Service credentials": "Dienst-Zugangsdaten",
        "Settings": "Einstellungen",
        "Shortcuts": "Verknüpfungen",
        "Show": "Anzeigen",
        "Sign in a new device with a code: on the new device choose 'Logged in on another device?',\nthen on this page open My account → Enter login code and type the 6-character code it shows.": "Ein neues Gerät mit einem Code anmelden: Wähle auf dem neuen Gerät „Auf anderem Gerät angemeldet?“,\nöffne dann auf dieser Seite Mein Konto → Anmeldecode eingeben und gib den angezeigten 6-stelligen Code ein.",
        "Small packets": "Kleine Pakete",
        "Smaller MTU (1280) for unstable or mobile networks.": "Kleinere MTU (1280) für instabile oder mobile Netzwerke.",
        "Smart DNS": "Smart DNS",
        "Smart location skips": "Smart-Standort überspringt",
        "Speed test": "Geschwindigkeitstest",
        "Start listed apps from ⋮ → Launch app (or `tidewire bypass <cmd>`); apps already running aren't affected. In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps.": "Starte aufgelistete Apps über ⋮ → App starten (oder `tidewire bypass <cmd>`); bereits laufende Apps sind nicht betroffen. Im Modus „Über VPN leiten“ nutzen DNS-Abfragen weiterhin deinen normalen DNS, und der Kill Switch schützt nur die aufgelisteten Apps.",
        "Statistics": "Statistik",
        "Strong and widely supported, but slower than WireGuard. Use it if WireGuard won't connect.": "Stark und weit verbreitet, aber langsamer als WireGuard. Verwende es, wenn WireGuard sich nicht verbindet.",
        "Subscription & billing ↗": "Abo & Abrechnung ↗",
        "Surfshark account features": "Surfshark-Kontofunktionen",
        "Surfshark's help center and 24/7 live chat.": "Hilfecenter und 24/7-Live-Chat von Surfshark.",
        "Surfshark's privacy policy.": "Datenschutzrichtlinie von Surfshark.",
        "Surfshark's terms of service.": "Nutzungsbedingungen von Surfshark.",
        "Switches to another server IP in the same location on a timer (brief reconnect).": "Wechselt in einem Intervall zu einer anderen Server-IP am selben Standort (kurze Neuverbindung).",
        "System": "System",
        "Terms of service ↗": "Nutzungsbedingungen ↗",
        "Testing… (about 20 s)": "Test läuft… (ca. 20 s)",
        "That file isn't a WireGuard config.": "Diese Datei ist keine WireGuard-Konfiguration.",
        "The connection dropped.": "Die Verbindung wurde unterbrochen.",
        "Theme": "Design",
        "Trust the current Wi-Fi": "Aktuellem WLAN vertrauen",
        "Trusted networks": "Vertrauenswürdige Netzwerke",
        "Type a hex color, e.g. #02bd88, and press Enter": "Hex-Farbe eingeben, z. B. #02bd88, und Enter drücken",
        "Username": "Benutzername",
        "VPN disconnected": "VPN getrennt",
        "Websites / IPs": "Websites / IPs",
        "WireGuard only.": "Nur WireGuard.",
        "Your Surfshark account: devices, add-ons, Alert, Incogni and more.": "Dein Surfshark-Konto: Geräte, Add-ons, Alert, Incogni und mehr.",
        "connected": "verbunden",
        "connected to {server}": "verbunden mit {server}",
        "e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)": "z. B. 1.1.1.1, 9.9.9.9 (leer = Surfshark-DNS)",
        "not connected": "nicht verbunden",
        "one command per line, e.g. steam": "ein Befehl pro Zeile, z. B. steam",
        "one domain or IP per line": "eine Domain oder IP pro Zeile",
        "service password": "Dienstpasswort",
        "service username": "Dienst-Benutzername",
        "Tidewire is an unofficial app and collects no data. Surfshark's policies apply to your VPN account.": "Tidewire ist eine inoffizielle App und erhebt keine Daten. Für dein VPN-Konto gelten die Richtlinien von Surfshark.",
        "trusted Wi-Fi names, one per line": "Namen vertrauenswürdiger WLANs, einer pro Zeile",
        "✓ Credentials saved for {user}. You're all set: OpenVPN, IKEv2 and NoBorders will use them.": "✓ Zugangsdaten für {user} gespeichert. Alles bereit: OpenVPN, IKEv2 und NoBorders verwenden sie.",
        "＋ Add your dedicated IP…": "＋ Dedizierte IP hinzufügen…",
    },
    "es": {
        "(add apps in Settings → Bypasser)": "(añade apps en Ajustes → Bypasser)",
        "Accent": "Acento",
        "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.": "Color de acento para botones, resaltados, el mapa y el icono de la bandeja. Se aplica al instante.",
        "Account dashboard": "Panel de la cuenta",
        "Account dashboard ↗": "Panel de la cuenta ↗",
        "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.": "Ping preciso por ubicación; los pings enviados mientras estás conectado revelan tu IP real al servidor consultado.",
        "Add dedicated IP": "Añadir IP dedicada",
        "Add dedicated IP…": "Añadir IP dedicada…",
        "Alert (breach alerts)": "Alert (alertas de filtraciones)",
        "Allow LAN while the kill switch blocks": "Permitir LAN mientras el kill switch bloquea",
        "Alternative ID": "ID alternativo",
        "Appearance": "Apariencia",
        "Apps (reverse mode: experimental)": "Apps (modo inverso: experimental)",
        "Auto-connect": "Conexión automática",
        "Back to the default green (#02bd88)": "Volver al verde predeterminado (#02bd88)",
        "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).": "Bloquea dominios de anuncios, rastreadores y malware (DNS de bloqueo de Mullvad, cifrado).",
        "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.": "Bloquea todo internet si la VPN se cae de forma inesperada. Requiere el asistente root.",
        "Buttons shown on the home screen while connected. One per line: Name = command or URL": "Botones que se muestran en la pantalla de inicio mientras estás conectado. Uno por línea: Nombre = comando o URL",
        "Bypass: listed sites/apps skip the VPN": "Bypass: los sitios/apps de la lista no usan la VPN",
        "Bypasser": "Bypasser",
        "Check IP / DNS leaks": "Comprobar fugas de IP / DNS",
        "Choose IKEv2 certificate…": "Elegir certificado IKEv2…",
        "CleanWeb / Threat protection": "CleanWeb / Protección contra amenazas",
        "Click Ping or Load to sort (again to flip); click Location for the grouped view": "Haz clic en Ping o Carga para ordenar (otra vez para invertir); haz clic en Ubicación para la vista agrupada",
        "Click a location to connect · ☆ to favorite · Load = how busy the server is": "Haz clic en una ubicación para conectar · ☆ para marcar como favorita · Carga = qué tan ocupado está el servidor",
        "Connect automatically on untrusted Wi-Fi": "Conectar automáticamente en redes Wi-Fi no confiables",
        "Connect to your dedicated IP": "Conectar a tu IP dedicada",
        "Connect when the app starts": "Conectar al iniciar la app",
        "Connected": "Conectado",
        "Connection": "Conexión",
        "Custom DNS": "DNS personalizado",
        "Dark": "Oscuro",
        "Dedicated IP": "IP dedicada",
        "Desktop notifications": "Notificaciones de escritorio",
        "Disconnect": "Desconectar",
        "Dot color = load: green under 40%, yellow under 70%, red above. Hover for ping/load, click to connect. Scroll to zoom, drag to pan.": "Color del punto = carga: verde por debajo del 40 %, amarillo por debajo del 70 %, rojo por encima. Pasa el cursor para ver ping/carga, haz clic para conectar. Desplázate para hacer zoom, arrastra para mover.",
        "Enter login code ↗": "Introducir código de inicio de sesión ↗",
        "Fast, and reconnects instantly when you switch networks. Mainly for phones moving between networks; it brings little benefit on a desktop. Easy for networks to block.": "Rápido y se reconecta al instante al cambiar de red. Pensado sobre todo para teléfonos que cambian de red; aporta poco en un escritorio. Las redes pueden bloquearlo fácilmente.",
        "Fastest and lightest. Best for everyday use, calls and screenshare.": "El más rápido y ligero. Ideal para el uso diario, llamadas y compartir pantalla.",
        "Fit": "Ajustar",
        "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).": "Para OpenVPN, IKEv2 y NoBorders. Los encontrarás en my.surfshark.com → Manual setup → Credentials. Se guardan solo en este PC (modo 600).",
        "Get help ↗": "Obtener ayuda ↗",
        "Get my credentials ↗": "Obtener mis credenciales ↗",
        "Hardest to block: looks like normal HTTPS. Use it when a network blocks VPNs: hotel, work or public Wi-Fi, or a country with VPN filtering. Can lag on calls.": "El más difícil de bloquear: parece HTTPS normal. Úsalo cuando una red bloquee las VPN: hotel, trabajo o Wi-Fi público, o un país con filtrado de VPN. Puede dar lag en las llamadas.",
        "Help & legal": "Ayuda y legal",
        "How busy the server is right now (lower = more free bandwidth)": "Qué tan ocupado está el servidor ahora mismo (menos = más ancho de banda libre)",
        "ISO codes, e.g. US, GB": "Códigos ISO, p. ej. US, GB",
        "Install / update root helper": "Instalar / actualizar el asistente root",
        "Install IKEv2 support": "Instalar compatibilidad con IKEv2",
        "Installs a small root helper (asks for your password once). It's needed for the kill switch,\nInvisible on LAN and per-app bypass, so Tidewire doesn't have to ask for your password every time.\nRun it again after updating tidewire.": "Instala un pequeño asistente root (pide tu contraseña una vez). Es necesario para el kill switch,\nInvisible en LAN y el bypass por app, así Tidewire no tiene que pedirte la contraseña cada vez.\nVuelve a ejecutarlo después de actualizar tidewire.",
        "Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n(asks for your password). Only needed if you use the IKEv2 protocol.": "Instala strongSwan, el componente del sistema que NetworkManager usa para las conexiones IKEv2\n(pide tu contraseña). Solo es necesario si usas el protocolo IKEv2.",
        "Invisible on LAN": "Invisible en LAN",
        "Kill switch": "Kill switch",
        "Language": "Idioma",
        "Language of the app. Changing it restarts Tidewire (the VPN stays connected).": "Idioma de la app. Al cambiarlo se reinicia Tidewire (la VPN sigue conectada).",
        "Launch app (Bypasser)": "Abrir app (Bypasser)",
        "Launch at login (in the tray)": "Iniciar al arrancar sesión (en la bandeja)",
        "Light": "Claro",
        "Load": "Carga",
        "Location": "Ubicación",
        "Locations": "Ubicaciones",
        "Map": "Mapa",
        "Match device": "Igual que el dispositivo",
        "Match device follows your system's light/dark setting and switches with it.": "Igual que el dispositivo sigue el ajuste claro/oscuro de tu sistema y cambia con él.",
        "MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick.": "MultiHop (WireGuard): tu tráfico pasa primero por el servidor de entrada y luego por la ubicación que elijas.",
        "MultiHop entry": "Entrada MultiHop",
        "My account": "Mi cuenta",
        "No credentials saved yet. Use the button below to find them.": "Aún no hay credenciales guardadas. Usa el botón de abajo para encontrarlas.",
        "No recent servers yet": "Aún no hay servidores recientes",
        "NoBorders / Camouflage": "NoBorders / Camuflaje",
        "Not connected": "No conectado",
        "Not connected to Wi-Fi.": "No conectado a Wi-Fi.",
        "Open configs folder": "Abrir carpeta de configuraciones",
        "Open the color picker (RGB, HSV or hex)": "Abrir el selector de color (RGB, HSV o hex)",
        "OpenVPN TCP or NoBorders: a network blocks VPNs, like hotel, work or public Wi-Fi, or a country with VPN filtering.\nIKEv2: mainly for phones moving between networks; it brings little benefit on a desktop.": "OpenVPN TCP o NoBorders: una red bloquea las VPN, como en hoteles, trabajo o Wi-Fi público, o un país con filtrado de VPN.\nIKEv2: sobre todo para teléfonos que cambian de red; aporta poco en un escritorio.",
        "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.": "OpenVPN TCP a través de los servidores ofuscados de Surfshark, para redes que bloquean las VPN. Requiere credenciales de servicio.",
        "Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\nthen open the Credentials tab to copy your service username and password.\nThese are NOT your Surfshark e-mail and password.": "Abre my.surfshark.com → VPN → Manual setup. Inicia sesión, elige cualquier protocolo\ny abre la pestaña Credentials para copiar tu usuario y contraseña de servicio.\nNO son el correo ni la contraseña de tu cuenta de Surfshark.",
        "Opens your account on my.surfshark.com in the browser (sign in there). Tidewire itself never signs in.": "Abre tu cuenta en my.surfshark.com en el navegador (inicia sesión allí). Tidewire nunca inicia sesión por sí mismo.",
        "Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\nmy.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\ncertificate authorities are tried, which usually works.": "Opcional. Elige el certificado raíz IKEv2 de Surfshark (.crt/.pem), descargable en\nmy.surfshark.com → Manual setup → IKEv2. Sin él, se prueban las autoridades\nde certificación integradas del sistema, lo que normalmente funciona.",
        "Other devices on your local network can't reach this PC. Needs the root helper.": "Otros dispositivos de tu red local no pueden acceder a este PC. Requiere el asistente root.",
        "Password": "Contraseña",
        "Pause": "Pausar",
        "Paused": "En pausa",
        "Ping": "Ping",
        "Ping all": "Ping a todos",
        "Ping outside the VPN": "Ping fuera de la VPN",
        "Pinging all locations…": "Haciendo ping a todas las ubicaciones…",
        "Privacy and security": "Privacidad y seguridad",
        "Privacy policy ↗": "Política de privacidad ↗",
        "Problems with this app itself.": "Problemas con la propia app.",
        "Protocol": "Protocolo",
        "Quit": "Salir",
        "Restart": "Reiniciar",
        "Recent": "Reciente",
        "Recent servers": "Servidores recientes",
        "Reconnect now to apply the changes?": "¿Reconectar ahora para aplicar los cambios?",
        "Refresh locations": "Actualizar ubicaciones",
        "Report a Tidewire bug ↗": "Informar de un error de Tidewire ↗",
        "Reset": "Restablecer",
        "Restart Tidewire now to change the language?": "¿Reiniciar Tidewire ahora para cambiar el idioma?",
        "Rotate every": "Rotar cada",
        "Rotating IP": "IP rotativa",
        "Round-trip time from your PC to the server (lower = snappier)": "Tiempo de ida y vuelta desde tu PC al servidor (menos = más fluido)",
        "Route via VPN: only listed sites/apps use the VPN": "Enrutar por VPN: solo los sitios/apps de la lista usan la VPN",
        "Save": "Guardar",
        "Search (private search)": "Search (búsqueda privada)",
        "Search for a country or city": "Buscar un país o ciudad",
        "See your plan, renewal date and payment method; upgrade, or cancel auto-renewal.": "Consulta tu plan, fecha de renovación y método de pago; mejora el plan o cancela la renovación automática.",
        "Selected location": "Ubicación seleccionada",
        "Service credentials": "Credenciales de servicio",
        "Settings": "Ajustes",
        "Shortcuts": "Accesos directos",
        "Show": "Mostrar",
        "Sign in a new device with a code: on the new device choose 'Logged in on another device?',\nthen on this page open My account → Enter login code and type the 6-character code it shows.": "Inicia sesión en un dispositivo nuevo con un código: en el dispositivo nuevo elige '¿Ya iniciaste sesión en otro dispositivo?',\nluego en esta página abre Mi cuenta → Introducir código de inicio de sesión y escribe el código de 6 caracteres que aparece.",
        "Small packets": "Paquetes pequeños",
        "Smaller MTU (1280) for unstable or mobile networks.": "MTU más pequeño (1280) para redes inestables o móviles.",
        "Smart DNS": "Smart DNS",
        "Smart location skips": "Saltos de ubicación inteligente",
        "Speed test": "Test de velocidad",
        "Start listed apps from ⋮ → Launch app (or `tidewire bypass <cmd>`); apps already running aren't affected. In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps.": "Inicia las apps de la lista desde ⋮ → Abrir app (o `tidewire bypass <cmd>`); las apps que ya están en ejecución no se ven afectadas. En el modo Enrutar por VPN, las consultas DNS siguen usando tu DNS normal y el kill switch solo protege las apps de la lista.",
        "Statistics": "Estadísticas",
        "Strong and widely supported, but slower than WireGuard. Use it if WireGuard won't connect.": "Sólido y ampliamente compatible, pero más lento que WireGuard. Úsalo si WireGuard no conecta.",
        "Subscription & billing ↗": "Suscripción y facturación ↗",
        "Surfshark account features": "Funciones de la cuenta de Surfshark",
        "Surfshark's help center and 24/7 live chat.": "Centro de ayuda de Surfshark y chat en vivo 24/7.",
        "Surfshark's privacy policy.": "Política de privacidad de Surfshark.",
        "Surfshark's terms of service.": "Términos de servicio de Surfshark.",
        "Switches to another server IP in the same location on a timer (brief reconnect).": "Cambia a otra IP de servidor en la misma ubicación según un temporizador (breve reconexión).",
        "System": "Sistema",
        "Terms of service ↗": "Términos de servicio ↗",
        "Testing… (about 20 s)": "Probando… (unos 20 s)",
        "That file isn't a WireGuard config.": "Ese archivo no es una configuración de WireGuard.",
        "The connection dropped.": "Se perdió la conexión.",
        "Theme": "Tema",
        "Trust the current Wi-Fi": "Confiar en el Wi-Fi actual",
        "Trusted networks": "Redes de confianza",
        "Type a hex color, e.g. #02bd88, and press Enter": "Escribe un color hex, p. ej. #02bd88, y pulsa Enter",
        "Username": "Usuario",
        "VPN disconnected": "VPN desconectada",
        "Websites / IPs": "Sitios web / IPs",
        "WireGuard only.": "Solo WireGuard.",
        "Your Surfshark account: devices, add-ons, Alert, Incogni and more.": "Tu cuenta de Surfshark: dispositivos, complementos, Alert, Incogni y más.",
        "connected": "conectado",
        "connected to {server}": "conectado a {server}",
        "e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)": "p. ej. 1.1.1.1, 9.9.9.9 (vacío = DNS de Surfshark)",
        "not connected": "no conectado",
        "one command per line, e.g. steam": "un comando por línea, p. ej. steam",
        "one domain or IP per line": "un dominio o IP por línea",
        "service password": "contraseña de servicio",
        "service username": "usuario de servicio",
        "Tidewire is an unofficial app and collects no data. Surfshark's policies apply to your VPN account.": "Tidewire es una app no oficial y no recopila datos. Las políticas de Surfshark se aplican a tu cuenta VPN.",
        "trusted Wi-Fi names, one per line": "nombres de Wi-Fi de confianza, uno por línea",
        "✓ Credentials saved for {user}. You're all set: OpenVPN, IKEv2 and NoBorders will use them.": "✓ Credenciales guardadas para {user}. Todo listo: OpenVPN, IKEv2 y NoBorders las usarán.",
        "＋ Add your dedicated IP…": "＋ Añadir tu IP dedicada…",
    },
    "fr": {
        "(add apps in Settings → Bypasser)": "(ajoutez des applis dans Paramètres → Bypasser)",
        "Accent": "Accent",
        "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.": "Couleur d'accent des boutons, surbrillances, de la carte et de l'icône de la barre d'état. S'applique immédiatement.",
        "Account dashboard": "Tableau de bord du compte",
        "Account dashboard ↗": "Tableau de bord du compte ↗",
        "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.": "Ping précis par emplacement ; les pings envoyés pendant la connexion révèlent votre vraie IP au serveur pingé.",
        "Add dedicated IP": "Ajouter une IP dédiée",
        "Add dedicated IP…": "Ajouter une IP dédiée…",
        "Alert (breach alerts)": "Alert (alertes de fuite de données)",
        "Allow LAN while the kill switch blocks": "Autoriser le LAN pendant le blocage du kill switch",
        "Alternative ID": "Alternative ID",
        "Appearance": "Apparence",
        "Apps (reverse mode: experimental)": "Applis (mode inversé : expérimental)",
        "Auto-connect": "Connexion automatique",
        "Back to the default green (#02bd88)": "Revenir au vert par défaut (#02bd88)",
        "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).": "Bloque les publicités, les traqueurs et les domaines malveillants (DNS de blocage Mullvad, chiffré).",
        "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.": "Bloque tout Internet si le VPN se coupe de façon inattendue. Nécessite l'assistant root.",
        "Buttons shown on the home screen while connected. One per line: Name = command or URL": "Boutons affichés sur l'écran d'accueil lorsque vous êtes connecté. Un par ligne : Nom = commande ou URL",
        "Bypass: listed sites/apps skip the VPN": "Bypass : les sites/applis listés contournent le VPN",
        "Bypasser": "Bypasser",
        "Check IP / DNS leaks": "Vérifier les fuites IP / DNS",
        "Choose IKEv2 certificate…": "Choisir un certificat IKEv2…",
        "CleanWeb / Threat protection": "CleanWeb / Protection contre les menaces",
        "Click Ping or Load to sort (again to flip); click Location for the grouped view": "Cliquez sur Ping ou Charge pour trier (encore pour inverser) ; cliquez sur Emplacement pour la vue groupée",
        "Click a location to connect · ☆ to favorite · Load = how busy the server is": "Cliquez sur un emplacement pour vous connecter · ☆ pour mettre en favori · Charge = occupation du serveur",
        "Connect automatically on untrusted Wi-Fi": "Se connecter automatiquement sur un Wi-Fi non approuvé",
        "Connect to your dedicated IP": "Se connecter à votre IP dédiée",
        "Connect when the app starts": "Se connecter au lancement de l'appli",
        "Connected": "Connecté",
        "Connection": "Connexion",
        "Custom DNS": "DNS personnalisé",
        "Dark": "Sombre",
        "Dedicated IP": "IP dédiée",
        "Desktop notifications": "Notifications du bureau",
        "Disconnect": "Déconnecter",
        "Dot color = load: green under 40%, yellow under 70%, red above. Hover for ping/load, click to connect. Scroll to zoom, drag to pan.": "Couleur du point = charge : vert sous 40 %, jaune sous 70 %, rouge au-delà. Survolez pour voir ping/charge, cliquez pour vous connecter. Molette pour zoomer, glissez pour déplacer.",
        "Enter login code ↗": "Saisir le code de connexion ↗",
        "Fast, and reconnects instantly when you switch networks. Mainly for phones moving between networks; it brings little benefit on a desktop. Easy for networks to block.": "Rapide, et se reconnecte instantanément quand vous changez de réseau. Surtout pour les téléphones qui passent d'un réseau à l'autre ; peu utile sur un ordinateur de bureau. Facile à bloquer pour les réseaux.",
        "Fastest and lightest. Best for everyday use, calls and screenshare.": "Le plus rapide et le plus léger. Idéal pour un usage quotidien, les appels et le partage d'écran.",
        "Fit": "Ajuster",
        "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).": "Pour OpenVPN, IKEv2 et NoBorders. À trouver sur my.surfshark.com → Manual setup → Credentials. Stockés uniquement sur ce PC (mode 600).",
        "Get help ↗": "Obtenir de l'aide ↗",
        "Get my credentials ↗": "Obtenir mes identifiants ↗",
        "Hardest to block: looks like normal HTTPS. Use it when a network blocks VPNs: hotel, work or public Wi-Fi, or a country with VPN filtering. Can lag on calls.": "Le plus difficile à bloquer : ressemble à du HTTPS normal. À utiliser quand un réseau bloque les VPN : hôtel, travail ou Wi-Fi public, ou pays qui filtre les VPN. Peut ralentir les appels.",
        "Help & legal": "Aide et mentions légales",
        "How busy the server is right now (lower = more free bandwidth)": "Occupation actuelle du serveur (plus bas = plus de bande passante libre)",
        "ISO codes, e.g. US, GB": "Codes ISO, p. ex. US, GB",
        "Install / update root helper": "Installer / mettre à jour l'assistant root",
        "Install IKEv2 support": "Installer la prise en charge d'IKEv2",
        "Installs a small root helper (asks for your password once). It's needed for the kill switch,\nInvisible on LAN and per-app bypass, so Tidewire doesn't have to ask for your password every time.\nRun it again after updating tidewire.": "Installe un petit assistant root (demande votre mot de passe une seule fois). Il est nécessaire pour le kill switch,\nl'invisibilité sur le LAN et le bypass par appli, afin que Tidewire n'ait pas à demander votre mot de passe à chaque fois.\nRelancez-le après une mise à jour de tidewire.",
        "Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n(asks for your password). Only needed if you use the IKEv2 protocol.": "Installe strongSwan, le composant système que NetworkManager utilise pour les connexions IKEv2\n(demande votre mot de passe). Nécessaire uniquement si vous utilisez le protocole IKEv2.",
        "Invisible on LAN": "Invisible sur le LAN",
        "Kill switch": "Kill switch",
        "Language": "Langue",
        "Language of the app. Changing it restarts Tidewire (the VPN stays connected).": "Langue de l'appli. Son changement redémarre Tidewire (le VPN reste connecté).",
        "Launch app (Bypasser)": "Lancer l'appli (Bypasser)",
        "Launch at login (in the tray)": "Lancer à l'ouverture de session (dans la barre d'état)",
        "Light": "Clair",
        "Load": "Charge",
        "Location": "Emplacement",
        "Locations": "Emplacements",
        "Map": "Carte",
        "Match device": "Suivre l'appareil",
        "Match device follows your system's light/dark setting and switches with it.": "« Suivre l'appareil » suit le réglage clair/sombre de votre système et change avec lui.",
        "MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick.": "MultiHop (WireGuard) : votre trafic passe d'abord par le serveur d'entrée, puis par l'emplacement choisi.",
        "MultiHop entry": "Entrée MultiHop",
        "My account": "Mon compte",
        "No credentials saved yet. Use the button below to find them.": "Aucun identifiant enregistré. Utilisez le bouton ci-dessous pour les trouver.",
        "No recent servers yet": "Aucun serveur récent",
        "NoBorders / Camouflage": "NoBorders / Camouflage",
        "Not connected": "Non connecté",
        "Not connected to Wi-Fi.": "Non connecté au Wi-Fi.",
        "Open configs folder": "Ouvrir le dossier des configurations",
        "Open the color picker (RGB, HSV or hex)": "Ouvrir le sélecteur de couleur (RVB, TSV ou hex)",
        "OpenVPN TCP or NoBorders: a network blocks VPNs, like hotel, work or public Wi-Fi, or a country with VPN filtering.\nIKEv2: mainly for phones moving between networks; it brings little benefit on a desktop.": "OpenVPN TCP ou NoBorders : un réseau bloque les VPN, comme à l'hôtel, au travail ou sur un Wi-Fi public, ou un pays filtre les VPN.\nIKEv2 : surtout pour les téléphones qui passent d'un réseau à l'autre ; peu utile sur un ordinateur de bureau.",
        "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.": "OpenVPN TCP via les serveurs obfusqués de Surfshark, pour les réseaux qui bloquent les VPN. Nécessite des identifiants de service.",
        "Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\nthen open the Credentials tab to copy your service username and password.\nThese are NOT your Surfshark e-mail and password.": "Ouvre my.surfshark.com → VPN → Manual setup. Connectez-vous, choisissez un protocole,\npuis ouvrez l'onglet Credentials pour copier votre nom d'utilisateur et mot de passe de service.\nCe ne sont PAS votre e-mail et mot de passe Surfshark.",
        "Opens your account on my.surfshark.com in the browser (sign in there). Tidewire itself never signs in.": "Ouvre votre compte sur my.surfshark.com dans le navigateur (connectez-vous là-bas). Tidewire lui-même ne se connecte jamais.",
        "Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\nmy.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\ncertificate authorities are tried, which usually works.": "Facultatif. Choisissez le certificat racine IKEv2 de Surfshark (.crt/.pem), téléchargeable sur\nmy.surfshark.com → Manual setup → IKEv2. Sans lui, les autorités de\ncertification intégrées au système sont essayées, ce qui fonctionne généralement.",
        "Other devices on your local network can't reach this PC. Needs the root helper.": "Les autres appareils de votre réseau local ne peuvent pas joindre ce PC. Nécessite l'assistant root.",
        "Password": "Mot de passe",
        "Pause": "Pause",
        "Paused": "En pause",
        "Ping": "Ping",
        "Ping all": "Tout pinger",
        "Ping outside the VPN": "Ping hors du VPN",
        "Pinging all locations…": "Ping de tous les emplacements…",
        "Privacy and security": "Confidentialité et sécurité",
        "Privacy policy ↗": "Politique de confidentialité ↗",
        "Problems with this app itself.": "Problèmes liés à l'appli elle-même.",
        "Protocol": "Protocole",
        "Quit": "Quitter",
        "Restart": "Redémarrer",
        "Recent": "Récents",
        "Recent servers": "Serveurs récents",
        "Reconnect now to apply the changes?": "Se reconnecter maintenant pour appliquer les changements ?",
        "Refresh locations": "Actualiser les emplacements",
        "Report a Tidewire bug ↗": "Signaler un bug de Tidewire ↗",
        "Reset": "Réinitialiser",
        "Restart Tidewire now to change the language?": "Redémarrer Tidewire maintenant pour changer la langue ?",
        "Rotate every": "Changer toutes les",
        "Rotating IP": "IP rotative",
        "Round-trip time from your PC to the server (lower = snappier)": "Temps d'aller-retour entre votre PC et le serveur (plus bas = plus réactif)",
        "Route via VPN: only listed sites/apps use the VPN": "Passer par le VPN : seuls les sites/applis listés utilisent le VPN",
        "Save": "Enregistrer",
        "Search (private search)": "Search (recherche privée)",
        "Search for a country or city": "Rechercher un pays ou une ville",
        "See your plan, renewal date and payment method; upgrade, or cancel auto-renewal.": "Consultez votre abonnement, la date de renouvellement et le moyen de paiement ; passez à l'offre supérieure ou annulez le renouvellement automatique.",
        "Selected location": "Emplacement sélectionné",
        "Service credentials": "Identifiants de service",
        "Settings": "Paramètres",
        "Shortcuts": "Raccourcis",
        "Show": "Afficher",
        "Sign in a new device with a code: on the new device choose 'Logged in on another device?',\nthen on this page open My account → Enter login code and type the 6-character code it shows.": "Connecter un nouvel appareil avec un code : sur le nouvel appareil, choisissez « Connecté sur un autre appareil ? »,\npuis sur cette page ouvrez Mon compte → Saisir le code de connexion et tapez le code à 6 caractères affiché.",
        "Small packets": "Petits paquets",
        "Smaller MTU (1280) for unstable or mobile networks.": "MTU réduit (1280) pour les réseaux instables ou mobiles.",
        "Smart DNS": "Smart DNS",
        "Smart location skips": "Emplacements ignorés par la sélection intelligente",
        "Speed test": "Test de vitesse",
        "Start listed apps from ⋮ → Launch app (or `tidewire bypass <cmd>`); apps already running aren't affected. In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps.": "Lancez les applis listées via ⋮ → Lancer l'appli (ou `tidewire bypass <cmd>`) ; les applis déjà ouvertes ne sont pas concernées. En mode Passer par le VPN, les requêtes DNS utilisent toujours votre DNS habituel et le kill switch ne protège que les applis listées.",
        "Statistics": "Statistiques",
        "Strong and widely supported, but slower than WireGuard. Use it if WireGuard won't connect.": "Robuste et très répandu, mais plus lent que WireGuard. À utiliser si WireGuard ne se connecte pas.",
        "Subscription & billing ↗": "Abonnement et facturation ↗",
        "Surfshark account features": "Fonctionnalités du compte Surfshark",
        "Surfshark's help center and 24/7 live chat.": "Centre d'aide Surfshark et chat en direct 24h/24, 7j/7.",
        "Surfshark's privacy policy.": "Politique de confidentialité de Surfshark.",
        "Surfshark's terms of service.": "Conditions d'utilisation de Surfshark.",
        "Switches to another server IP in the same location on a timer (brief reconnect).": "Passe à une autre IP de serveur du même emplacement selon un minuteur (brève reconnexion).",
        "System": "Système",
        "Terms of service ↗": "Conditions d'utilisation ↗",
        "Testing… (about 20 s)": "Test en cours… (environ 20 s)",
        "That file isn't a WireGuard config.": "Ce fichier n'est pas une configuration WireGuard.",
        "The connection dropped.": "La connexion a été interrompue.",
        "Theme": "Thème",
        "Trust the current Wi-Fi": "Approuver le Wi-Fi actuel",
        "Trusted networks": "Réseaux approuvés",
        "Type a hex color, e.g. #02bd88, and press Enter": "Saisissez une couleur hex, p. ex. #02bd88, puis appuyez sur Entrée",
        "Username": "Nom d'utilisateur",
        "VPN disconnected": "VPN déconnecté",
        "Websites / IPs": "Sites web / IP",
        "WireGuard only.": "WireGuard uniquement.",
        "Your Surfshark account: devices, add-ons, Alert, Incogni and more.": "Votre compte Surfshark : appareils, modules complémentaires, Alert, Incogni et plus.",
        "connected": "connecté",
        "connected to {server}": "connecté à {server}",
        "e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)": "p. ex. 1.1.1.1, 9.9.9.9 (vide = DNS Surfshark)",
        "not connected": "non connecté",
        "one command per line, e.g. steam": "une commande par ligne, p. ex. steam",
        "one domain or IP per line": "un domaine ou une IP par ligne",
        "service password": "mot de passe de service",
        "service username": "nom d'utilisateur de service",
        "Tidewire is an unofficial app and collects no data. Surfshark's policies apply to your VPN account.": "Tidewire est une appli non officielle et ne collecte aucune donnée. Les politiques de Surfshark s'appliquent à votre compte VPN.",
        "trusted Wi-Fi names, one per line": "noms des Wi-Fi approuvés, un par ligne",
        "✓ Credentials saved for {user}. You're all set: OpenVPN, IKEv2 and NoBorders will use them.": "✓ Identifiants enregistrés pour {user}. Tout est prêt : OpenVPN, IKEv2 et NoBorders les utiliseront.",
        "＋ Add your dedicated IP…": "＋ Ajouter votre IP dédiée…",
    },
    "ja": {
        "(add apps in Settings → Bypasser)": "（設定 → Bypasser でアプリを追加）",
        "Accent": "アクセント",
        "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.": "ボタン、ハイライト、マップ、トレイアイコンのアクセントカラー。すぐに反映されます。",
        "Account dashboard": "アカウントダッシュボード",
        "Account dashboard ↗": "アカウントダッシュボード ↗",
        "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.": "ロケーションごとの正確なPing。接続中に送信したPingでは、Ping先のサーバーに実際のIPが知られます。",
        "Add dedicated IP": "専用IPを追加",
        "Add dedicated IP…": "専用IPを追加…",
        "Alert (breach alerts)": "Alert（情報漏えいアラート）",
        "Allow LAN while the kill switch blocks": "キルスイッチのブロック中もLANを許可",
        "Alternative ID": "代替ID",
        "Appearance": "外観",
        "Apps (reverse mode: experimental)": "アプリ（リバースモード：試験的）",
        "Auto-connect": "自動接続",
        "Back to the default green (#02bd88)": "デフォルトの緑（#02bd88）に戻す",
        "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).": "広告、トラッカー、マルウェアのドメインをブロックします（Mullvadのブロック用DNS、暗号化）。",
        "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.": "VPNが予期せず切断された場合、すべてのインターネット接続をブロックします。root ヘルパーが必要です。",
        "Buttons shown on the home screen while connected. One per line: Name = command or URL": "接続中にホーム画面に表示されるボタン。1行に1つ：名前 = コマンドまたはURL",
        "Bypass: listed sites/apps skip the VPN": "Bypass：リストのサイト/アプリはVPNを経由しません",
        "Bypasser": "Bypasser",
        "Check IP / DNS leaks": "IP / DNS リークをチェック",
        "Choose IKEv2 certificate…": "IKEv2 証明書を選択…",
        "CleanWeb / Threat protection": "CleanWeb / 脅威からの保護",
        "Click Ping or Load to sort (again to flip); click Location for the grouped view": "PingまたはLoadをクリックで並べ替え（もう一度で逆順）、Locationをクリックでグループ表示",
        "Click a location to connect · ☆ to favorite · Load = how busy the server is": "ロケーションをクリックして接続 · ☆ でお気に入り · Load = サーバーの混雑度",
        "Connect automatically on untrusted Wi-Fi": "信頼できないWi-Fiで自動的に接続",
        "Connect to your dedicated IP": "専用IPに接続",
        "Connect when the app starts": "アプリの起動時に接続",
        "Connected": "接続済み",
        "Connection": "接続",
        "Custom DNS": "カスタムDNS",
        "Dark": "ダーク",
        "Dedicated IP": "専用IP",
        "Desktop notifications": "デスクトップ通知",
        "Disconnect": "切断",
        "Dot color = load: green under 40%, yellow under 70%, red above. Hover for ping/load, click to connect. Scroll to zoom, drag to pan.": "ドットの色 = 負荷：40%未満は緑、70%未満は黄、それ以上は赤。ホバーでPing/負荷を表示、クリックで接続。スクロールでズーム、ドラッグで移動。",
        "Enter login code ↗": "ログインコードを入力 ↗",
        "Fast, and reconnects instantly when you switch networks. Mainly for phones moving between networks; it brings little benefit on a desktop. Easy for networks to block.": "高速で、ネットワークを切り替えても即座に再接続します。主にネットワーク間を移動するスマートフォン向けで、デスクトップではほとんど効果がありません。ネットワークにブロックされやすいです。",
        "Fastest and lightest. Best for everyday use, calls and screenshare.": "最速で最軽量。日常使用、通話、画面共有に最適です。",
        "Fit": "全体表示",
        "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).": "OpenVPN、IKEv2、NoBorders用。my.surfshark.com → 手動セットアップ → 認証情報 にあります。このPCにのみ保存されます（モード600）。",
        "Get help ↗": "ヘルプを見る ↗",
        "Get my credentials ↗": "認証情報を取得 ↗",
        "Hardest to block: looks like normal HTTPS. Use it when a network blocks VPNs: hotel, work or public Wi-Fi, or a country with VPN filtering. Can lag on calls.": "最もブロックされにくく、通常のHTTPSに見えます。ホテル、職場、公共Wi-Fi、VPNをフィルタリングする国など、ネットワークがVPNをブロックする場合に使用してください。通話では遅延が出ることがあります。",
        "Help & legal": "ヘルプと法的情報",
        "How busy the server is right now (lower = more free bandwidth)": "サーバーの現在の混雑度（低い = 空き帯域が多い）",
        "ISO codes, e.g. US, GB": "ISOコード（例：US、GB）",
        "Install / update root helper": "root ヘルパーをインストール / 更新",
        "Install IKEv2 support": "IKEv2 サポートをインストール",
        "Installs a small root helper (asks for your password once). It's needed for the kill switch,\nInvisible on LAN and per-app bypass, so Tidewire doesn't have to ask for your password every time.\nRun it again after updating tidewire.": "小さな root ヘルパーをインストールします（パスワードを一度だけ求められます）。キルスイッチ、\nLANで非表示、アプリごとのBypassに必要で、Tidewire が毎回パスワードを求めずに済みます。\ntidewire の更新後は再度実行してください。",
        "Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n(asks for your password). Only needed if you use the IKEv2 protocol.": "NetworkManager が IKEv2 接続に使用するシステムコンポーネント strongSwan をインストールします\n（パスワードを求められます）。IKEv2 プロトコルを使う場合にのみ必要です。",
        "Invisible on LAN": "LANで非表示",
        "Kill switch": "キルスイッチ",
        "Language": "言語",
        "Language of the app. Changing it restarts Tidewire (the VPN stays connected).": "アプリの言語。変更すると Tidewire が再起動します（VPNは接続されたままです）。",
        "Launch app (Bypasser)": "アプリを起動（Bypasser）",
        "Launch at login (in the tray)": "ログイン時に起動（トレイ）",
        "Light": "ライト",
        "Load": "Load",
        "Location": "Location",
        "Locations": "ロケーション",
        "Map": "マップ",
        "Match device": "デバイスに合わせる",
        "Match device follows your system's light/dark setting and switches with it.": "「デバイスに合わせる」はシステムのライト/ダーク設定に従い、連動して切り替わります。",
        "MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick.": "MultiHop（WireGuard）：通信はまずエントリーサーバーを経由し、次に選択したロケーションを経由します。",
        "MultiHop entry": "MultiHop エントリー",
        "My account": "マイアカウント",
        "No credentials saved yet. Use the button below to find them.": "認証情報がまだ保存されていません。下のボタンから確認してください。",
        "No recent servers yet": "最近のサーバーはまだありません",
        "NoBorders / Camouflage": "NoBorders / Camouflage",
        "Not connected": "未接続",
        "Not connected to Wi-Fi.": "Wi-Fiに接続されていません。",
        "Open configs folder": "設定フォルダを開く",
        "Open the color picker (RGB, HSV or hex)": "カラーピッカーを開く（RGB、HSV、または16進）",
        "OpenVPN TCP or NoBorders: a network blocks VPNs, like hotel, work or public Wi-Fi, or a country with VPN filtering.\nIKEv2: mainly for phones moving between networks; it brings little benefit on a desktop.": "OpenVPN TCP または NoBorders：ホテル、職場、公共Wi-Fi、VPNをフィルタリングする国など、ネットワークがVPNをブロックする場合。\nIKEv2：主にネットワーク間を移動するスマートフォン向けで、デスクトップではほとんど効果がありません。",
        "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.": "ネットワークでVPNがブロックされる場合のために、Surfshark の難読化サーバー経由の OpenVPN TCP。サービス認証情報が必要です。",
        "Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\nthen open the Credentials tab to copy your service username and password.\nThese are NOT your Surfshark e-mail and password.": "my.surfshark.com → VPN → 手動セットアップ を開きます。サインインして任意のプロトコルを選び、\n認証情報タブでサービスのユーザー名とパスワードをコピーしてください。\nこれらは Surfshark のメールアドレスとパスワードではありません。",
        "Opens your account on my.surfshark.com in the browser (sign in there). Tidewire itself never signs in.": "ブラウザで my.surfshark.com のアカウントを開きます（そこでサインイン）。Tidewire 自体はサインインしません。",
        "Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\nmy.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\ncertificate authorities are tried, which usually works.": "任意。Surfshark の IKEv2 ルート証明書（.crt/.pem）を選択します。\nmy.surfshark.com → 手動セットアップ → IKEv2 からダウンロードできます。未指定の場合は、システム標準の\n認証局が試行され、通常はそれで動作します。",
        "Other devices on your local network can't reach this PC. Needs the root helper.": "ローカルネットワーク上の他のデバイスは、このPCにアクセスできません。root ヘルパーが必要です。",
        "Password": "パスワード",
        "Pause": "一時停止",
        "Paused": "一時停止中",
        "Ping": "Ping",
        "Ping all": "すべてPing",
        "Ping outside the VPN": "VPN外でPing",
        "Pinging all locations…": "すべてのロケーションにPing中…",
        "Privacy and security": "プライバシーとセキュリティ",
        "Privacy policy ↗": "プライバシーポリシー ↗",
        "Problems with this app itself.": "このアプリ自体の問題。",
        "Protocol": "プロトコル",
        "Quit": "終了",
        "Restart": "再起動",
        "Recent": "最近",
        "Recent servers": "最近のサーバー",
        "Reconnect now to apply the changes?": "変更を適用するために今すぐ再接続しますか？",
        "Refresh locations": "ロケーションを更新",
        "Report a Tidewire bug ↗": "Tidewire の不具合を報告 ↗",
        "Reset": "リセット",
        "Restart Tidewire now to change the language?": "言語を変更するために今すぐ Tidewire を再起動しますか？",
        "Rotate every": "ローテーション間隔",
        "Rotating IP": "ローテーションIP",
        "Round-trip time from your PC to the server (lower = snappier)": "お使いのPCからサーバーまでの往復時間（低い = 快適）",
        "Route via VPN: only listed sites/apps use the VPN": "VPN経由：リストのサイト/アプリのみVPNを使用します",
        "Save": "保存",
        "Search (private search)": "Search（プライベート検索）",
        "Search for a country or city": "国または都市を検索",
        "See your plan, renewal date and payment method; upgrade, or cancel auto-renewal.": "プラン、更新日、支払い方法の確認、アップグレード、自動更新のキャンセルができます。",
        "Selected location": "選択中のロケーション",
        "Service credentials": "サービス認証情報",
        "Settings": "設定",
        "Shortcuts": "ショートカット",
        "Show": "表示",
        "Sign in a new device with a code: on the new device choose 'Logged in on another device?',\nthen on this page open My account → Enter login code and type the 6-character code it shows.": "コードで新しいデバイスにサインイン：新しいデバイスで「別のデバイスでログイン済みですか？」を選び、\nこのページでマイアカウント → ログインコードを入力 を開き、表示された6文字のコードを入力します。",
        "Small packets": "小さなパケット",
        "Smaller MTU (1280) for unstable or mobile networks.": "不安定なネットワークやモバイルネットワーク向けの小さいMTU（1280）。",
        "Smart DNS": "Smart DNS",
        "Smart location skips": "スマートロケーションのスキップ",
        "Speed test": "速度テスト",
        "Start listed apps from ⋮ → Launch app (or `tidewire bypass <cmd>`); apps already running aren't affected. In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps.": "リストのアプリは ⋮ → アプリを起動（または `tidewire bypass <cmd>`）から起動してください。すでに実行中のアプリには影響しません。「VPN経由」モードでは、DNS検索は引き続き通常のDNSを使用し、キルスイッチはリストのアプリのみ保護します。",
        "Statistics": "統計",
        "Strong and widely supported, but slower than WireGuard. Use it if WireGuard won't connect.": "堅牢で広くサポートされていますが、WireGuardより低速です。WireGuardで接続できない場合に使用してください。",
        "Subscription & billing ↗": "サブスクリプションと請求 ↗",
        "Surfshark account features": "Surfshark アカウント機能",
        "Surfshark's help center and 24/7 live chat.": "Surfshark のヘルプセンターと24時間年中無休のライブチャット。",
        "Surfshark's privacy policy.": "Surfshark のプライバシーポリシー。",
        "Surfshark's terms of service.": "Surfshark の利用規約。",
        "Switches to another server IP in the same location on a timer (brief reconnect).": "タイマーで同じロケーション内の別のサーバーIPに切り替えます（短時間再接続されます）。",
        "System": "システム",
        "Terms of service ↗": "利用規約 ↗",
        "Testing… (about 20 s)": "テスト中…（約20秒）",
        "That file isn't a WireGuard config.": "そのファイルは WireGuard 設定ではありません。",
        "The connection dropped.": "接続が切断されました。",
        "Theme": "テーマ",
        "Trust the current Wi-Fi": "現在のWi-Fiを信頼する",
        "Trusted networks": "信頼するネットワーク",
        "Type a hex color, e.g. #02bd88, and press Enter": "16進カラーを入力（例：#02bd88）して Enter を押してください",
        "Username": "ユーザー名",
        "VPN disconnected": "VPN切断",
        "Websites / IPs": "ウェブサイト / IP",
        "WireGuard only.": "WireGuard のみ。",
        "Your Surfshark account: devices, add-ons, Alert, Incogni and more.": "Surfshark アカウント：デバイス、アドオン、Alert、Incogni など。",
        "connected": "接続済み",
        "connected to {server}": "{server} に接続しました",
        "e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)": "例：1.1.1.1、9.9.9.9（空 = Surfshark DNS）",
        "not connected": "未接続",
        "one command per line, e.g. steam": "1行に1コマンド（例：steam）",
        "one domain or IP per line": "1行に1ドメインまたはIP",
        "service password": "サービスパスワード",
        "service username": "サービスユーザー名",
        "Tidewire is an unofficial app and collects no data. Surfshark's policies apply to your VPN account.": "Tidewire は非公式アプリで、データを収集しません。VPNアカウントには Surfshark のポリシーが適用されます。",
        "trusted Wi-Fi names, one per line": "信頼するWi-Fi名（1行に1つ）",
        "✓ Credentials saved for {user}. You're all set: OpenVPN, IKEv2 and NoBorders will use them.": "✓ {user} の認証情報を保存しました。準備完了です：OpenVPN、IKEv2、NoBorders で使用されます。",
        "＋ Add your dedicated IP…": "＋ 専用IPを追加…",
    },
    "ko": {
        "(add apps in Settings → Bypasser)": "(설정 → Bypasser에서 앱을 추가하세요)",
        "Accent": "강조색",
        "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.": "버튼, 강조 표시, 지도, 트레이 아이콘의 강조색입니다. 즉시 적용됩니다.",
        "Account dashboard": "계정 대시보드",
        "Account dashboard ↗": "계정 대시보드 ↗",
        "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.": "위치별 정확한 핑입니다. 연결 중에 보낸 핑은 핑을 받는 서버에 실제 IP를 노출합니다.",
        "Add dedicated IP": "전용 IP 추가",
        "Add dedicated IP…": "전용 IP 추가…",
        "Alert (breach alerts)": "Alert (유출 알림)",
        "Allow LAN while the kill switch blocks": "킬 스위치가 차단 중에도 LAN 허용",
        "Alternative ID": "Alternative ID",
        "Appearance": "화면 설정",
        "Apps (reverse mode: experimental)": "앱 (역방향 모드: 실험적)",
        "Auto-connect": "자동 연결",
        "Back to the default green (#02bd88)": "기본 녹색으로 되돌리기 (#02bd88)",
        "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).": "광고, 트래커, 악성 도메인을 차단합니다 (Mullvad 차단 DNS, 암호화).",
        "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.": "VPN이 예기치 않게 끊기면 모든 인터넷을 차단합니다. 루트 도우미가 필요합니다.",
        "Buttons shown on the home screen while connected. One per line: Name = command or URL": "연결된 동안 홈 화면에 표시되는 버튼입니다. 한 줄에 하나씩: 이름 = 명령 또는 URL",
        "Bypass: listed sites/apps skip the VPN": "Bypass: 목록의 사이트/앱은 VPN을 거치지 않음",
        "Bypasser": "Bypasser",
        "Check IP / DNS leaks": "IP / DNS 누출 확인",
        "Choose IKEv2 certificate…": "IKEv2 인증서 선택…",
        "CleanWeb / Threat protection": "CleanWeb / 위협 차단",
        "Click Ping or Load to sort (again to flip); click Location for the grouped view": "핑 또는 부하를 클릭하면 정렬됩니다 (다시 클릭하면 반전). 위치를 클릭하면 그룹 보기로 전환됩니다",
        "Click a location to connect · ☆ to favorite · Load = how busy the server is": "위치를 클릭해 연결 · ☆ 즐겨찾기 · 부하 = 서버 혼잡도",
        "Connect automatically on untrusted Wi-Fi": "신뢰할 수 없는 Wi-Fi에서 자동으로 연결",
        "Connect to your dedicated IP": "전용 IP에 연결",
        "Connect when the app starts": "앱 시작 시 연결",
        "Connected": "연결됨",
        "Connection": "연결",
        "Custom DNS": "사용자 지정 DNS",
        "Dark": "다크",
        "Dedicated IP": "전용 IP",
        "Desktop notifications": "데스크톱 알림",
        "Disconnect": "연결 해제",
        "Dot color = load: green under 40%, yellow under 70%, red above. Hover for ping/load, click to connect. Scroll to zoom, drag to pan.": "점 색상 = 부하: 40% 미만 녹색, 70% 미만 노란색, 그 이상 빨간색. 마우스를 올리면 핑/부하가 표시되고, 클릭하면 연결됩니다. 스크롤로 확대/축소, 드래그로 이동합니다.",
        "Enter login code ↗": "로그인 코드 입력 ↗",
        "Fast, and reconnects instantly when you switch networks. Mainly for phones moving between networks; it brings little benefit on a desktop. Easy for networks to block.": "빠르고, 네트워크를 전환해도 즉시 다시 연결됩니다. 네트워크를 옮겨 다니는 휴대폰용이며, 데스크톱에서는 이점이 거의 없습니다. 네트워크에서 차단되기 쉽습니다.",
        "Fastest and lightest. Best for everyday use, calls and screenshare.": "가장 빠르고 가볍습니다. 일상 사용, 통화, 화면 공유에 적합합니다.",
        "Fit": "맞춤",
        "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).": "OpenVPN, IKEv2, NoBorders용입니다. my.surfshark.com → Manual setup → Credentials에서 확인하세요. 이 PC에만 저장됩니다 (모드 600).",
        "Get help ↗": "도움말 보기 ↗",
        "Get my credentials ↗": "내 자격 증명 가져오기 ↗",
        "Hardest to block: looks like normal HTTPS. Use it when a network blocks VPNs: hotel, work or public Wi-Fi, or a country with VPN filtering. Can lag on calls.": "가장 차단하기 어렵습니다. 일반 HTTPS처럼 보입니다. 호텔, 직장, 공공 Wi-Fi 또는 VPN을 필터링하는 국가처럼 네트워크가 VPN을 차단할 때 사용하세요. 통화 시 지연될 수 있습니다.",
        "Help & legal": "도움말 및 법적 고지",
        "How busy the server is right now (lower = more free bandwidth)": "현재 서버 혼잡도 (낮을수록 여유 대역폭 많음)",
        "ISO codes, e.g. US, GB": "ISO 코드, 예: US, GB",
        "Install / update root helper": "루트 도우미 설치 / 업데이트",
        "Install IKEv2 support": "IKEv2 지원 설치",
        "Installs a small root helper (asks for your password once). It's needed for the kill switch,\nInvisible on LAN and per-app bypass, so Tidewire doesn't have to ask for your password every time.\nRun it again after updating tidewire.": "작은 루트 도우미를 설치합니다 (비밀번호를 한 번 묻습니다). 킬 스위치,\nLAN에서 숨김, 앱별 바이패스에 필요하며, 덕분에 Tidewire가 매번 비밀번호를 묻지 않아도 됩니다.\ntidewire를 업데이트한 후 다시 실행하세요.",
        "Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n(asks for your password). Only needed if you use the IKEv2 protocol.": "NetworkManager가 IKEv2 연결에 사용하는 시스템 구성 요소인 strongSwan을 설치합니다\n(비밀번호를 묻습니다). IKEv2 프로토콜을 사용할 때만 필요합니다.",
        "Invisible on LAN": "LAN에서 숨김",
        "Kill switch": "킬 스위치",
        "Language": "언어",
        "Language of the app. Changing it restarts Tidewire (the VPN stays connected).": "앱 언어입니다. 변경하면 Tidewire가 다시 시작됩니다 (VPN은 연결된 상태로 유지).",
        "Launch app (Bypasser)": "앱 실행 (Bypasser)",
        "Launch at login (in the tray)": "로그인 시 실행 (트레이에서)",
        "Light": "라이트",
        "Load": "부하",
        "Location": "위치",
        "Locations": "위치",
        "Map": "지도",
        "Match device": "기기 설정 따르기",
        "Match device follows your system's light/dark setting and switches with it.": "기기 설정 따르기는 시스템의 라이트/다크 설정을 따라 함께 전환됩니다.",
        "MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick.": "MultiHop (WireGuard): 트래픽이 먼저 진입 서버를 거친 다음 선택한 위치로 전달됩니다.",
        "MultiHop entry": "MultiHop 진입",
        "My account": "내 계정",
        "No credentials saved yet. Use the button below to find them.": "저장된 자격 증명이 아직 없습니다. 아래 버튼으로 찾아보세요.",
        "No recent servers yet": "최근 서버 없음",
        "NoBorders / Camouflage": "NoBorders / Camouflage",
        "Not connected": "연결 안 됨",
        "Not connected to Wi-Fi.": "Wi-Fi에 연결되어 있지 않습니다.",
        "Open configs folder": "구성 폴더 열기",
        "Open the color picker (RGB, HSV or hex)": "색상 선택기 열기 (RGB, HSV 또는 hex)",
        "OpenVPN TCP or NoBorders: a network blocks VPNs, like hotel, work or public Wi-Fi, or a country with VPN filtering.\nIKEv2: mainly for phones moving between networks; it brings little benefit on a desktop.": "OpenVPN TCP 또는 NoBorders: 호텔, 직장, 공공 Wi-Fi처럼 네트워크가 VPN을 차단하거나 국가가 VPN을 필터링하는 경우.\nIKEv2: 네트워크를 옮겨 다니는 휴대폰용이며, 데스크톱에서는 이점이 거의 없습니다.",
        "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.": "VPN을 차단하는 네트워크를 위해 Surfshark의 난독화 서버를 통한 OpenVPN TCP입니다. 서비스 자격 증명이 필요합니다.",
        "Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\nthen open the Credentials tab to copy your service username and password.\nThese are NOT your Surfshark e-mail and password.": "my.surfshark.com → VPN → Manual setup을 엽니다. 로그인하고 아무 프로토콜이나 선택한 다음,\nCredentials 탭을 열어 서비스 사용자 이름과 비밀번호를 복사하세요.\n이것은 Surfshark 이메일과 비밀번호가 아닙니다.",
        "Opens your account on my.surfshark.com in the browser (sign in there). Tidewire itself never signs in.": "브라우저에서 my.surfshark.com의 계정을 엽니다 (거기서 로그인). Tidewire 자체는 로그인하지 않습니다.",
        "Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\nmy.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\ncertificate authorities are tried, which usually works.": "선택 사항. my.surfshark.com → Manual setup → IKEv2에서 내려받을 수 있는\nSurfshark의 IKEv2 루트 인증서(.crt/.pem)를 선택하세요. 선택하지 않으면 시스템에\n내장된 인증 기관을 시도하며, 보통 문제없이 작동합니다.",
        "Other devices on your local network can't reach this PC. Needs the root helper.": "로컬 네트워크의 다른 기기가 이 PC에 접근할 수 없습니다. 루트 도우미가 필요합니다.",
        "Password": "비밀번호",
        "Pause": "일시정지",
        "Paused": "일시정지됨",
        "Ping": "핑",
        "Ping all": "전체 핑",
        "Ping outside the VPN": "VPN 외부에서 핑",
        "Pinging all locations…": "모든 위치에 핑 전송 중…",
        "Privacy and security": "개인정보 보호 및 보안",
        "Privacy policy ↗": "개인정보 처리방침 ↗",
        "Problems with this app itself.": "앱 자체의 문제입니다.",
        "Protocol": "프로토콜",
        "Quit": "종료",
        "Restart": "다시 시작",
        "Recent": "최근",
        "Recent servers": "최근 서버",
        "Reconnect now to apply the changes?": "변경 사항을 적용하려면 지금 다시 연결할까요?",
        "Refresh locations": "위치 새로고침",
        "Report a Tidewire bug ↗": "Tidewire 버그 신고 ↗",
        "Reset": "초기화",
        "Restart Tidewire now to change the language?": "언어를 바꾸려면 지금 Tidewire를 다시 시작할까요?",
        "Rotate every": "교체 주기",
        "Rotating IP": "로테이팅 IP",
        "Round-trip time from your PC to the server (lower = snappier)": "내 PC에서 서버까지의 왕복 시간 (낮을수록 빠름)",
        "Route via VPN: only listed sites/apps use the VPN": "VPN 경유: 목록의 사이트/앱만 VPN 사용",
        "Save": "저장",
        "Search (private search)": "Search (비공개 검색)",
        "Search for a country or city": "국가 또는 도시 검색",
        "See your plan, renewal date and payment method; upgrade, or cancel auto-renewal.": "요금제, 갱신일, 결제 수단을 확인하고 업그레이드하거나 자동 갱신을 취소하세요.",
        "Selected location": "선택한 위치",
        "Service credentials": "서비스 자격 증명",
        "Settings": "설정",
        "Shortcuts": "바로 가기",
        "Show": "표시",
        "Sign in a new device with a code: on the new device choose 'Logged in on another device?',\nthen on this page open My account → Enter login code and type the 6-character code it shows.": "코드로 새 기기 로그인: 새 기기에서 '다른 기기에서 로그인했나요?'를 선택한 다음,\n이 페이지에서 내 계정 → 로그인 코드 입력을 열고 표시된 6자리 코드를 입력하세요.",
        "Small packets": "작은 패킷",
        "Smaller MTU (1280) for unstable or mobile networks.": "불안정하거나 모바일 네트워크를 위한 더 작은 MTU (1280)입니다.",
        "Smart DNS": "Smart DNS",
        "Smart location skips": "스마트 위치 제외",
        "Speed test": "속도 테스트",
        "Start listed apps from ⋮ → Launch app (or `tidewire bypass <cmd>`); apps already running aren't affected. In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps.": "목록의 앱은 ⋮ → 앱 실행 (또는 `tidewire bypass <cmd>`)으로 시작하세요. 이미 실행 중인 앱은 영향을 받지 않습니다. VPN 경유 모드에서도 DNS 조회는 일반 DNS를 사용하며, 킬 스위치는 목록의 앱만 보호합니다.",
        "Statistics": "통계",
        "Strong and widely supported, but slower than WireGuard. Use it if WireGuard won't connect.": "강력하고 널리 지원되지만 WireGuard보다 느립니다. WireGuard가 연결되지 않을 때 사용하세요.",
        "Subscription & billing ↗": "구독 및 결제 ↗",
        "Surfshark account features": "Surfshark 계정 기능",
        "Surfshark's help center and 24/7 live chat.": "Surfshark 고객센터 및 24/7 실시간 채팅.",
        "Surfshark's privacy policy.": "Surfshark 개인정보 처리방침.",
        "Surfshark's terms of service.": "Surfshark 서비스 약관.",
        "Switches to another server IP in the same location on a timer (brief reconnect).": "타이머에 따라 같은 위치의 다른 서버 IP로 전환합니다 (잠시 재연결).",
        "System": "시스템",
        "Terms of service ↗": "서비스 약관 ↗",
        "Testing… (about 20 s)": "테스트 중… (약 20초)",
        "That file isn't a WireGuard config.": "이 파일은 WireGuard 구성이 아닙니다.",
        "The connection dropped.": "연결이 끊어졌습니다.",
        "Theme": "테마",
        "Trust the current Wi-Fi": "현재 Wi-Fi 신뢰",
        "Trusted networks": "신뢰하는 네트워크",
        "Type a hex color, e.g. #02bd88, and press Enter": "hex 색상을 입력하고 (예: #02bd88) Enter를 누르세요",
        "Username": "사용자 이름",
        "VPN disconnected": "VPN 연결 해제됨",
        "Websites / IPs": "웹사이트 / IP",
        "WireGuard only.": "WireGuard 전용입니다.",
        "Your Surfshark account: devices, add-ons, Alert, Incogni and more.": "내 Surfshark 계정: 기기, 부가 기능, Alert, Incogni 등.",
        "connected": "연결됨",
        "connected to {server}": "{server}에 연결됨",
        "e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)": "예: 1.1.1.1, 9.9.9.9 (비워 두면 Surfshark DNS)",
        "not connected": "연결 안 됨",
        "one command per line, e.g. steam": "한 줄에 명령 하나, 예: steam",
        "one domain or IP per line": "한 줄에 도메인 또는 IP 하나",
        "service password": "서비스 비밀번호",
        "service username": "서비스 사용자 이름",
        "Tidewire is an unofficial app and collects no data. Surfshark's policies apply to your VPN account.": "Tidewire는 비공식 앱이며 데이터를 수집하지 않습니다. VPN 계정에는 Surfshark의 정책이 적용됩니다.",
        "trusted Wi-Fi names, one per line": "신뢰하는 Wi-Fi 이름, 한 줄에 하나",
        "✓ Credentials saved for {user}. You're all set: OpenVPN, IKEv2 and NoBorders will use them.": "✓ {user}의 자격 증명을 저장했습니다. 준비 완료: OpenVPN, IKEv2, NoBorders에서 사용됩니다.",
        "＋ Add your dedicated IP…": "＋ 전용 IP 추가…",
    },
    "pt": {
        "(add apps in Settings → Bypasser)": "(adicione apps em Configurações → Bypasser)",
        "Accent": "Destaque",
        "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.": "Cor de destaque para botões, realces, o mapa e o ícone da bandeja. Aplica na hora.",
        "Account dashboard": "Painel da conta",
        "Account dashboard ↗": "Painel da conta ↗",
        "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.": "Ping preciso por local; pings enviados enquanto você está conectado revelam seu IP real ao servidor consultado.",
        "Add dedicated IP": "Adicionar IP dedicado",
        "Add dedicated IP…": "Adicionar IP dedicado…",
        "Alert (breach alerts)": "Alert (alertas de vazamento)",
        "Allow LAN while the kill switch blocks": "Permitir LAN enquanto o kill switch bloqueia",
        "Alternative ID": "ID alternativo",
        "Appearance": "Aparência",
        "Apps (reverse mode: experimental)": "Apps (modo inverso: experimental)",
        "Auto-connect": "Conexão automática",
        "Back to the default green (#02bd88)": "Voltar ao verde padrão (#02bd88)",
        "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).": "Bloqueia domínios de anúncios, rastreadores e malware (DNS de bloqueio da Mullvad, criptografado).",
        "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.": "Bloqueia toda a internet se a VPN cair inesperadamente. Requer o auxiliar root.",
        "Buttons shown on the home screen while connected. One per line: Name = command or URL": "Botões exibidos na tela inicial enquanto você está conectado. Um por linha: Nome = comando ou URL",
        "Bypass: listed sites/apps skip the VPN": "Bypass: sites/apps da lista não usam a VPN",
        "Bypasser": "Bypasser",
        "Check IP / DNS leaks": "Verificar vazamentos de IP / DNS",
        "Choose IKEv2 certificate…": "Escolher certificado IKEv2…",
        "CleanWeb / Threat protection": "CleanWeb / Proteção contra ameaças",
        "Click Ping or Load to sort (again to flip); click Location for the grouped view": "Clique em Ping ou Carga para ordenar (de novo para inverter); clique em Local para a visão agrupada",
        "Click a location to connect · ☆ to favorite · Load = how busy the server is": "Clique em um local para conectar · ☆ para favoritar · Carga = quão ocupado está o servidor",
        "Connect automatically on untrusted Wi-Fi": "Conectar automaticamente em redes Wi-Fi não confiáveis",
        "Connect to your dedicated IP": "Conectar ao seu IP dedicado",
        "Connect when the app starts": "Conectar quando o app iniciar",
        "Connected": "Conectado",
        "Connection": "Conexão",
        "Custom DNS": "DNS personalizado",
        "Dark": "Escuro",
        "Dedicated IP": "IP dedicado",
        "Desktop notifications": "Notificações da área de trabalho",
        "Disconnect": "Desconectar",
        "Dot color = load: green under 40%, yellow under 70%, red above. Hover for ping/load, click to connect. Scroll to zoom, drag to pan.": "Cor do ponto = carga: verde abaixo de 40%, amarelo abaixo de 70%, vermelho acima. Passe o mouse para ver ping/carga, clique para conectar. Role para dar zoom, arraste para mover.",
        "Enter login code ↗": "Inserir código de login ↗",
        "Fast, and reconnects instantly when you switch networks. Mainly for phones moving between networks; it brings little benefit on a desktop. Easy for networks to block.": "Rápido e reconecta instantaneamente ao trocar de rede. Voltado principalmente a celulares que mudam de rede; traz pouco benefício no desktop. Fácil de ser bloqueado pelas redes.",
        "Fastest and lightest. Best for everyday use, calls and screenshare.": "O mais rápido e leve. Ideal para o uso diário, chamadas e compartilhamento de tela.",
        "Fit": "Ajustar",
        "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).": "Para OpenVPN, IKEv2 e NoBorders. Você os encontra em my.surfshark.com → Manual setup → Credentials. Armazenadas apenas neste PC (modo 600).",
        "Get help ↗": "Obter ajuda ↗",
        "Get my credentials ↗": "Obter minhas credenciais ↗",
        "Hardest to block: looks like normal HTTPS. Use it when a network blocks VPNs: hotel, work or public Wi-Fi, or a country with VPN filtering. Can lag on calls.": "O mais difícil de bloquear: parece HTTPS normal. Use quando uma rede bloquear VPNs: hotel, trabalho ou Wi-Fi público, ou um país com filtragem de VPN. Pode dar lag em chamadas.",
        "Help & legal": "Ajuda e jurídico",
        "How busy the server is right now (lower = more free bandwidth)": "Quão ocupado o servidor está agora (menor = mais banda livre)",
        "ISO codes, e.g. US, GB": "Códigos ISO, ex.: US, GB",
        "Install / update root helper": "Instalar / atualizar auxiliar root",
        "Install IKEv2 support": "Instalar suporte a IKEv2",
        "Installs a small root helper (asks for your password once). It's needed for the kill switch,\nInvisible on LAN and per-app bypass, so Tidewire doesn't have to ask for your password every time.\nRun it again after updating tidewire.": "Instala um pequeno auxiliar root (pede sua senha uma vez). Ele é necessário para o kill switch,\nInvisível na LAN e o bypass por app, para que o Tidewire não precise pedir sua senha toda vez.\nExecute novamente após atualizar o tidewire.",
        "Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n(asks for your password). Only needed if you use the IKEv2 protocol.": "Instala o strongSwan, o componente do sistema que o NetworkManager usa para conexões IKEv2\n(pede sua senha). Necessário apenas se você usa o protocolo IKEv2.",
        "Invisible on LAN": "Invisível na LAN",
        "Kill switch": "Kill switch",
        "Language": "Idioma",
        "Language of the app. Changing it restarts Tidewire (the VPN stays connected).": "Idioma do app. Alterá-lo reinicia o Tidewire (a VPN continua conectada).",
        "Launch app (Bypasser)": "Abrir app (Bypasser)",
        "Launch at login (in the tray)": "Iniciar no login (na bandeja)",
        "Light": "Claro",
        "Load": "Carga",
        "Location": "Local",
        "Locations": "Locais",
        "Map": "Mapa",
        "Match device": "Seguir o dispositivo",
        "Match device follows your system's light/dark setting and switches with it.": "Seguir o dispositivo acompanha a configuração claro/escuro do seu sistema e muda junto com ela.",
        "MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick.": "MultiHop (WireGuard): seu tráfego passa primeiro pelo servidor de entrada e depois pelo local escolhido.",
        "MultiHop entry": "Entrada MultiHop",
        "My account": "Minha conta",
        "No credentials saved yet. Use the button below to find them.": "Nenhuma credencial salva ainda. Use o botão abaixo para encontrá-las.",
        "No recent servers yet": "Nenhum servidor recente ainda",
        "NoBorders / Camouflage": "NoBorders / Camuflagem",
        "Not connected": "Não conectado",
        "Not connected to Wi-Fi.": "Não conectado ao Wi-Fi.",
        "Open configs folder": "Abrir pasta de configurações",
        "Open the color picker (RGB, HSV or hex)": "Abrir o seletor de cores (RGB, HSV ou hex)",
        "OpenVPN TCP or NoBorders: a network blocks VPNs, like hotel, work or public Wi-Fi, or a country with VPN filtering.\nIKEv2: mainly for phones moving between networks; it brings little benefit on a desktop.": "OpenVPN TCP ou NoBorders: uma rede bloqueia VPNs, como em hotel, trabalho ou Wi-Fi público, ou um país com filtragem de VPN.\nIKEv2: principalmente para celulares que mudam de rede; traz pouco benefício no desktop.",
        "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.": "OpenVPN TCP pelos servidores ofuscados da Surfshark, para redes que bloqueiam VPNs. Requer credenciais de serviço.",
        "Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\nthen open the Credentials tab to copy your service username and password.\nThese are NOT your Surfshark e-mail and password.": "Abre my.surfshark.com → VPN → Manual setup. Faça login, escolha qualquer protocolo\ne abra a aba Credentials para copiar seu usuário e senha de serviço.\nEles NÃO são o e-mail e a senha da sua conta Surfshark.",
        "Opens your account on my.surfshark.com in the browser (sign in there). Tidewire itself never signs in.": "Abre sua conta em my.surfshark.com no navegador (faça login lá). O próprio Tidewire nunca faz login.",
        "Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\nmy.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\ncertificate authorities are tried, which usually works.": "Opcional. Escolha o certificado raiz IKEv2 da Surfshark (.crt/.pem), disponível em\nmy.surfshark.com → Manual setup → IKEv2. Sem ele, são testadas as autoridades\ncertificadoras integradas do sistema, o que geralmente funciona.",
        "Other devices on your local network can't reach this PC. Needs the root helper.": "Outros dispositivos da sua rede local não conseguem acessar este PC. Requer o auxiliar root.",
        "Password": "Senha",
        "Pause": "Pausar",
        "Paused": "Pausado",
        "Ping": "Ping",
        "Ping all": "Ping em todos",
        "Ping outside the VPN": "Ping fora da VPN",
        "Pinging all locations…": "Fazendo ping em todos os locais…",
        "Privacy and security": "Privacidade e segurança",
        "Privacy policy ↗": "Política de privacidade ↗",
        "Problems with this app itself.": "Problemas com o próprio app.",
        "Protocol": "Protocolo",
        "Quit": "Sair",
        "Restart": "Reiniciar",
        "Recent": "Recente",
        "Recent servers": "Servidores recentes",
        "Reconnect now to apply the changes?": "Reconectar agora para aplicar as alterações?",
        "Refresh locations": "Atualizar locais",
        "Report a Tidewire bug ↗": "Relatar um bug do Tidewire ↗",
        "Reset": "Redefinir",
        "Restart Tidewire now to change the language?": "Reiniciar o Tidewire agora para mudar o idioma?",
        "Rotate every": "Alternar a cada",
        "Rotating IP": "IP rotativo",
        "Round-trip time from your PC to the server (lower = snappier)": "Tempo de ida e volta do seu PC ao servidor (menor = mais ágil)",
        "Route via VPN: only listed sites/apps use the VPN": "Rotear pela VPN: só sites/apps da lista usam a VPN",
        "Save": "Salvar",
        "Search (private search)": "Search (busca privada)",
        "Search for a country or city": "Pesquisar um país ou cidade",
        "See your plan, renewal date and payment method; upgrade, or cancel auto-renewal.": "Veja seu plano, data de renovação e forma de pagamento; faça upgrade ou cancele a renovação automática.",
        "Selected location": "Local selecionado",
        "Service credentials": "Credenciais de serviço",
        "Settings": "Configurações",
        "Shortcuts": "Atalhos",
        "Show": "Mostrar",
        "Sign in a new device with a code: on the new device choose 'Logged in on another device?',\nthen on this page open My account → Enter login code and type the 6-character code it shows.": "Faça login em um novo dispositivo com um código: no novo dispositivo escolha 'Já fez login em outro dispositivo?',\ndepois, nesta página, abra Minha conta → Inserir código de login e digite o código de 6 caracteres exibido.",
        "Small packets": "Pacotes pequenos",
        "Smaller MTU (1280) for unstable or mobile networks.": "MTU menor (1280) para redes instáveis ou móveis.",
        "Smart DNS": "Smart DNS",
        "Smart location skips": "Saltos de local inteligente",
        "Speed test": "Teste de velocidade",
        "Start listed apps from ⋮ → Launch app (or `tidewire bypass <cmd>`); apps already running aren't affected. In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps.": "Inicie os apps da lista em ⋮ → Abrir app (ou `tidewire bypass <cmd>`); apps já em execução não são afetados. No modo Rotear pela VPN, as consultas DNS continuam usando seu DNS normal e o kill switch protege apenas os apps da lista.",
        "Statistics": "Estatísticas",
        "Strong and widely supported, but slower than WireGuard. Use it if WireGuard won't connect.": "Robusto e amplamente compatível, mas mais lento que o WireGuard. Use se o WireGuard não conectar.",
        "Subscription & billing ↗": "Assinatura e cobrança ↗",
        "Surfshark account features": "Recursos da conta Surfshark",
        "Surfshark's help center and 24/7 live chat.": "Central de ajuda da Surfshark e chat ao vivo 24/7.",
        "Surfshark's privacy policy.": "Política de privacidade da Surfshark.",
        "Surfshark's terms of service.": "Termos de serviço da Surfshark.",
        "Switches to another server IP in the same location on a timer (brief reconnect).": "Troca para outro IP de servidor no mesmo local por temporizador (reconexão breve).",
        "System": "Sistema",
        "Terms of service ↗": "Termos de serviço ↗",
        "Testing… (about 20 s)": "Testando… (cerca de 20 s)",
        "That file isn't a WireGuard config.": "Esse arquivo não é uma configuração WireGuard.",
        "The connection dropped.": "A conexão caiu.",
        "Theme": "Tema",
        "Trust the current Wi-Fi": "Confiar no Wi-Fi atual",
        "Trusted networks": "Redes confiáveis",
        "Type a hex color, e.g. #02bd88, and press Enter": "Digite uma cor hex, ex.: #02bd88, e pressione Enter",
        "Username": "Usuário",
        "VPN disconnected": "VPN desconectada",
        "Websites / IPs": "Sites / IPs",
        "WireGuard only.": "Somente WireGuard.",
        "Your Surfshark account: devices, add-ons, Alert, Incogni and more.": "Sua conta Surfshark: dispositivos, complementos, Alert, Incogni e mais.",
        "connected": "conectado",
        "connected to {server}": "conectado a {server}",
        "e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)": "ex.: 1.1.1.1, 9.9.9.9 (vazio = DNS da Surfshark)",
        "not connected": "não conectado",
        "one command per line, e.g. steam": "um comando por linha, ex.: steam",
        "one domain or IP per line": "um domínio ou IP por linha",
        "service password": "senha de serviço",
        "service username": "usuário de serviço",
        "Tidewire is an unofficial app and collects no data. Surfshark's policies apply to your VPN account.": "O Tidewire é um app não oficial e não coleta dados. As políticas da Surfshark se aplicam à sua conta VPN.",
        "trusted Wi-Fi names, one per line": "nomes de Wi-Fi confiáveis, um por linha",
        "✓ Credentials saved for {user}. You're all set: OpenVPN, IKEv2 and NoBorders will use them.": "✓ Credenciais salvas para {user}. Tudo pronto: OpenVPN, IKEv2 e NoBorders vão usá-las.",
        "＋ Add your dedicated IP…": "＋ Adicionar seu IP dedicado…",
    },
    "zh-Hans": {
        "(add apps in Settings → Bypasser)": "（在 设置 → Bypasser 中添加应用）",
        "Accent": "强调色",
        "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.": "按钮、高亮、地图和托盘图标的强调色。立即生效。",
        "Account dashboard": "账户面板",
        "Account dashboard ↗": "账户面板 ↗",
        "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.": "精确的各位置 Ping 值；连接时发送的 Ping 会向被 Ping 的服务器暴露您的真实 IP。",
        "Add dedicated IP": "添加专用 IP",
        "Add dedicated IP…": "添加专用 IP…",
        "Alert (breach alerts)": "Alert（泄露警报）",
        "Allow LAN while the kill switch blocks": "终止开关拦截时允许 LAN",
        "Alternative ID": "备用 ID",
        "Appearance": "外观",
        "Apps (reverse mode: experimental)": "应用（反向模式：实验性）",
        "Auto-connect": "自动连接",
        "Back to the default green (#02bd88)": "恢复默认绿色（#02bd88）",
        "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).": "拦截广告、跟踪器和恶意软件域名（Mullvad 拦截 DNS，已加密）。",
        "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.": "VPN 意外断开时阻止所有互联网访问。需要 root 辅助程序。",
        "Buttons shown on the home screen while connected. One per line: Name = command or URL": "连接时显示在主屏幕上的按钮。每行一个：名称 = 命令或 URL",
        "Bypass: listed sites/apps skip the VPN": "Bypass：列表中的网站/应用不经过 VPN",
        "Bypasser": "Bypasser",
        "Check IP / DNS leaks": "检查 IP / DNS 泄露",
        "Choose IKEv2 certificate…": "选择 IKEv2 证书…",
        "CleanWeb / Threat protection": "CleanWeb / 威胁防护",
        "Click Ping or Load to sort (again to flip); click Location for the grouped view": "点击 Ping 或 Load 排序（再次点击反向）；点击 Location 切换分组视图",
        "Click a location to connect · ☆ to favorite · Load = how busy the server is": "点击位置进行连接 · ☆ 收藏 · Load = 服务器繁忙程度",
        "Connect automatically on untrusted Wi-Fi": "在不受信任的 Wi-Fi 上自动连接",
        "Connect to your dedicated IP": "连接到您的专用 IP",
        "Connect when the app starts": "应用启动时连接",
        "Connected": "已连接",
        "Connection": "连接",
        "Custom DNS": "自定义 DNS",
        "Dark": "深色",
        "Dedicated IP": "专用 IP",
        "Desktop notifications": "桌面通知",
        "Disconnect": "断开连接",
        "Dot color = load: green under 40%, yellow under 70%, red above. Hover for ping/load, click to connect. Scroll to zoom, drag to pan.": "圆点颜色 = 负载：低于 40% 为绿色，低于 70% 为黄色，更高为红色。悬停查看 Ping/负载，点击连接。滚动缩放，拖动平移。",
        "Enter login code ↗": "输入登录码 ↗",
        "Fast, and reconnects instantly when you switch networks. Mainly for phones moving between networks; it brings little benefit on a desktop. Easy for networks to block.": "速度快，切换网络时立即重新连接。主要适用于在网络间移动的手机，在桌面端收益不大。容易被网络封锁。",
        "Fastest and lightest. Best for everyday use, calls and screenshare.": "最快最轻量。适合日常使用、通话和屏幕共享。",
        "Fit": "适应窗口",
        "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).": "适用于 OpenVPN、IKEv2 和 NoBorders。可在 my.surfshark.com → 手动设置 → 凭据 中找到。仅存储在此电脑上（模式 600）。",
        "Get help ↗": "获取帮助 ↗",
        "Get my credentials ↗": "获取我的凭据 ↗",
        "Hardest to block: looks like normal HTTPS. Use it when a network blocks VPNs: hotel, work or public Wi-Fi, or a country with VPN filtering. Can lag on calls.": "最难被封锁：看起来像普通 HTTPS。当网络封锁 VPN 时使用，例如酒店、工作场所、公共 Wi-Fi 或有 VPN 过滤的国家。通话时可能有延迟。",
        "Help & legal": "帮助与法律信息",
        "How busy the server is right now (lower = more free bandwidth)": "服务器当前的繁忙程度（越低 = 空闲带宽越多）",
        "ISO codes, e.g. US, GB": "ISO 代码，例如 US、GB",
        "Install / update root helper": "安装 / 更新 root 辅助程序",
        "Install IKEv2 support": "安装 IKEv2 支持",
        "Installs a small root helper (asks for your password once). It's needed for the kill switch,\nInvisible on LAN and per-app bypass, so Tidewire doesn't have to ask for your password every time.\nRun it again after updating tidewire.": "安装一个小型 root 辅助程序（仅需输入一次密码）。终止开关、\nLAN 隐身和按应用 Bypass 需要它，这样 Tidewire 就不必每次都询问密码。\n更新 Tidewire 后请再次运行。",
        "Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n(asks for your password). Only needed if you use the IKEv2 protocol.": "安装 strongSwan，这是 NetworkManager 用于 IKEv2 连接的系统组件\n（需要输入密码）。仅在使用 IKEv2 协议时才需要。",
        "Invisible on LAN": "LAN 隐身",
        "Kill switch": "终止开关",
        "Language": "语言",
        "Language of the app. Changing it restarts Tidewire (the VPN stays connected).": "应用语言。更改后 Tidewire 将重启（VPN 保持连接）。",
        "Launch app (Bypasser)": "启动应用（Bypasser）",
        "Launch at login (in the tray)": "登录时启动（托盘中）",
        "Light": "浅色",
        "Load": "Load",
        "Location": "Location",
        "Locations": "位置",
        "Map": "地图",
        "Match device": "跟随设备",
        "Match device follows your system's light/dark setting and switches with it.": "“跟随设备”会遵循系统的浅色/深色设置并随之切换。",
        "MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick.": "MultiHop（WireGuard）：您的流量先经过入口服务器，再经过您选择的位置。",
        "MultiHop entry": "MultiHop 入口",
        "My account": "我的账户",
        "No credentials saved yet. Use the button below to find them.": "尚未保存凭据。请使用下方按钮查找。",
        "No recent servers yet": "暂无最近的服务器",
        "NoBorders / Camouflage": "NoBorders / Camouflage",
        "Not connected": "未连接",
        "Not connected to Wi-Fi.": "未连接到 Wi-Fi。",
        "Open configs folder": "打开配置文件夹",
        "Open the color picker (RGB, HSV or hex)": "打开取色器（RGB、HSV 或十六进制）",
        "OpenVPN TCP or NoBorders: a network blocks VPNs, like hotel, work or public Wi-Fi, or a country with VPN filtering.\nIKEv2: mainly for phones moving between networks; it brings little benefit on a desktop.": "OpenVPN TCP 或 NoBorders：网络封锁 VPN 时使用，例如酒店、工作场所、公共 Wi-Fi 或有 VPN 过滤的国家。\nIKEv2：主要适用于在网络间移动的手机，在桌面端收益不大。",
        "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.": "通过 Surfshark 的混淆服务器使用 OpenVPN TCP，适用于封锁 VPN 的网络。需要服务凭据。",
        "Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\nthen open the Credentials tab to copy your service username and password.\nThese are NOT your Surfshark e-mail and password.": "打开 my.surfshark.com → VPN → 手动设置。登录后选择任意协议，\n然后打开“凭据”标签页，复制您的服务用户名和密码。\n这些不是您的 Surfshark 邮箱和密码。",
        "Opens your account on my.surfshark.com in the browser (sign in there). Tidewire itself never signs in.": "在浏览器中打开您在 my.surfshark.com 的账户（请在那里登录）。Tidewire 本身从不登录。",
        "Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\nmy.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\ncertificate authorities are tried, which usually works.": "可选。选择 Surfshark 的 IKEv2 根证书（.crt/.pem），可从\nmy.surfshark.com → 手动设置 → IKEv2 下载。如不选择，将尝试系统内置的\n证书颁发机构，通常可以正常工作。",
        "Other devices on your local network can't reach this PC. Needs the root helper.": "本地网络上的其他设备无法访问此电脑。需要 root 辅助程序。",
        "Password": "密码",
        "Pause": "暂停",
        "Paused": "已暂停",
        "Ping": "Ping",
        "Ping all": "全部 Ping",
        "Ping outside the VPN": "在 VPN 之外 Ping",
        "Pinging all locations…": "正在 Ping 所有位置…",
        "Privacy and security": "隐私与安全",
        "Privacy policy ↗": "隐私政策 ↗",
        "Problems with this app itself.": "此应用本身的问题。",
        "Protocol": "协议",
        "Quit": "退出",
        "Restart": "重新启动",
        "Recent": "最近",
        "Recent servers": "最近的服务器",
        "Reconnect now to apply the changes?": "现在重新连接以应用更改吗？",
        "Refresh locations": "刷新位置",
        "Report a Tidewire bug ↗": "报告 Tidewire 错误 ↗",
        "Reset": "重置",
        "Restart Tidewire now to change the language?": "现在重启 Tidewire 以更改语言吗？",
        "Rotate every": "轮换间隔",
        "Rotating IP": "轮换 IP",
        "Round-trip time from your PC to the server (lower = snappier)": "从您的电脑到服务器的往返时间（越低 = 越流畅）",
        "Route via VPN: only listed sites/apps use the VPN": "通过 VPN 路由：仅列表中的网站/应用使用 VPN",
        "Save": "保存",
        "Search (private search)": "Search（私密搜索）",
        "Search for a country or city": "搜索国家或城市",
        "See your plan, renewal date and payment method; upgrade, or cancel auto-renewal.": "查看您的套餐、续订日期和付款方式；升级或取消自动续订。",
        "Selected location": "所选位置",
        "Service credentials": "服务凭据",
        "Settings": "设置",
        "Shortcuts": "快捷方式",
        "Show": "显示",
        "Sign in a new device with a code: on the new device choose 'Logged in on another device?',\nthen on this page open My account → Enter login code and type the 6-character code it shows.": "使用代码登录新设备：在新设备上选择“已在其他设备上登录？”，\n然后在此页面打开 我的账户 → 输入登录码，并输入其显示的 6 位代码。",
        "Small packets": "小数据包",
        "Smaller MTU (1280) for unstable or mobile networks.": "较小的 MTU（1280），适用于不稳定或移动网络。",
        "Smart DNS": "Smart DNS",
        "Smart location skips": "智能位置跳过",
        "Speed test": "速度测试",
        "Start listed apps from ⋮ → Launch app (or `tidewire bypass <cmd>`); apps already running aren't affected. In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps.": "从 ⋮ → 启动应用（或 `tidewire bypass <cmd>`）启动列表中的应用；已在运行的应用不受影响。在“通过 VPN 路由”模式下，DNS 查询仍使用您的常规 DNS，终止开关仅保护列表中的应用。",
        "Statistics": "统计",
        "Strong and widely supported, but slower than WireGuard. Use it if WireGuard won't connect.": "稳定且支持广泛，但比 WireGuard 慢。WireGuard 无法连接时使用。",
        "Subscription & billing ↗": "订阅与账单 ↗",
        "Surfshark account features": "Surfshark 账户功能",
        "Surfshark's help center and 24/7 live chat.": "Surfshark 的帮助中心和 24/7 在线聊天。",
        "Surfshark's privacy policy.": "Surfshark 的隐私政策。",
        "Surfshark's terms of service.": "Surfshark 的服务条款。",
        "Switches to another server IP in the same location on a timer (brief reconnect).": "按计时器切换到同一位置的另一个服务器 IP（会短暂重连）。",
        "System": "系统",
        "Terms of service ↗": "服务条款 ↗",
        "Testing… (about 20 s)": "正在测试…（约 20 秒）",
        "That file isn't a WireGuard config.": "该文件不是 WireGuard 配置。",
        "The connection dropped.": "连接已断开。",
        "Theme": "主题",
        "Trust the current Wi-Fi": "信任当前 Wi-Fi",
        "Trusted networks": "受信任的网络",
        "Type a hex color, e.g. #02bd88, and press Enter": "输入十六进制颜色，例如 #02bd88，然后按 Enter",
        "Username": "用户名",
        "VPN disconnected": "VPN 已断开",
        "Websites / IPs": "网站 / IP",
        "WireGuard only.": "仅限 WireGuard。",
        "Your Surfshark account: devices, add-ons, Alert, Incogni and more.": "您的 Surfshark 账户：设备、附加组件、Alert、Incogni 等。",
        "connected": "已连接",
        "connected to {server}": "已连接到 {server}",
        "e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)": "例如 1.1.1.1、9.9.9.9（留空 = Surfshark DNS）",
        "not connected": "未连接",
        "one command per line, e.g. steam": "每行一条命令，例如 steam",
        "one domain or IP per line": "每行一个域名或 IP",
        "service password": "服务密码",
        "service username": "服务用户名",
        "Tidewire is an unofficial app and collects no data. Surfshark's policies apply to your VPN account.": "Tidewire 是非官方应用，不收集任何数据。您的 VPN 账户适用 Surfshark 的政策。",
        "trusted Wi-Fi names, one per line": "受信任的 Wi-Fi 名称，每行一个",
        "✓ Credentials saved for {user}. You're all set: OpenVPN, IKEv2 and NoBorders will use them.": "✓ 已为 {user} 保存凭据。一切就绪：OpenVPN、IKEv2 和 NoBorders 将使用它们。",
        "＋ Add your dedicated IP…": "＋ 添加您的专用 IP…",
    },
    "zh-Hant": {
        "(add apps in Settings → Bypasser)": "（在 設定 → Bypasser 中新增應用程式）",
        "Accent": "強調色",
        "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.": "按鈕、醒目提示、地圖和系統匣圖示的強調色。立即生效。",
        "Account dashboard": "帳戶儀表板",
        "Account dashboard ↗": "帳戶儀表板 ↗",
        "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.": "精確的各位置 Ping 值；連線時傳送的 Ping 會向被 Ping 的伺服器洩漏您的真實 IP。",
        "Add dedicated IP": "新增專用 IP",
        "Add dedicated IP…": "新增專用 IP…",
        "Alert (breach alerts)": "Alert（外洩警報）",
        "Allow LAN while the kill switch blocks": "終止開關封鎖時允許 LAN",
        "Alternative ID": "替代 ID",
        "Appearance": "外觀",
        "Apps (reverse mode: experimental)": "應用程式（反向模式：實驗性）",
        "Auto-connect": "自動連線",
        "Back to the default green (#02bd88)": "還原為預設綠色（#02bd88）",
        "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).": "封鎖廣告、追蹤器和惡意軟體網域（Mullvad 封鎖 DNS，已加密）。",
        "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.": "VPN 意外中斷時封鎖所有網際網路連線。需要 root 輔助程式。",
        "Buttons shown on the home screen while connected. One per line: Name = command or URL": "連線時顯示在主畫面上的按鈕。每行一個：名稱 = 指令或 URL",
        "Bypass: listed sites/apps skip the VPN": "Bypass：清單中的網站/應用程式不經過 VPN",
        "Bypasser": "Bypasser",
        "Check IP / DNS leaks": "檢查 IP / DNS 洩漏",
        "Choose IKEv2 certificate…": "選擇 IKEv2 憑證…",
        "CleanWeb / Threat protection": "CleanWeb / 威脅防護",
        "Click Ping or Load to sort (again to flip); click Location for the grouped view": "點擊 Ping 或 Load 排序（再次點擊反向）；點擊 Location 切換分組檢視",
        "Click a location to connect · ☆ to favorite · Load = how busy the server is": "點擊位置以連線 · ☆ 加入最愛 · Load = 伺服器忙碌程度",
        "Connect automatically on untrusted Wi-Fi": "在不受信任的 Wi-Fi 上自動連線",
        "Connect to your dedicated IP": "連線到您的專用 IP",
        "Connect when the app starts": "應用程式啟動時連線",
        "Connected": "已連線",
        "Connection": "連線",
        "Custom DNS": "自訂 DNS",
        "Dark": "深色",
        "Dedicated IP": "專用 IP",
        "Desktop notifications": "桌面通知",
        "Disconnect": "中斷連線",
        "Dot color = load: green under 40%, yellow under 70%, red above. Hover for ping/load, click to connect. Scroll to zoom, drag to pan.": "圓點顏色 = 負載：低於 40% 為綠色，低於 70% 為黃色，更高為紅色。懸停查看 Ping/負載，點擊連線。捲動縮放，拖曳平移。",
        "Enter login code ↗": "輸入登入碼 ↗",
        "Fast, and reconnects instantly when you switch networks. Mainly for phones moving between networks; it brings little benefit on a desktop. Easy for networks to block.": "速度快，切換網路時立即重新連線。主要適用於在網路間移動的手機，在桌面電腦上助益不大。容易被網路封鎖。",
        "Fastest and lightest. Best for everyday use, calls and screenshare.": "最快最輕量。適合日常使用、通話和螢幕分享。",
        "Fit": "符合視窗",
        "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).": "適用於 OpenVPN、IKEv2 和 NoBorders。可在 my.surfshark.com → 手動設定 → 憑證 中找到。僅儲存在此電腦上（模式 600）。",
        "Get help ↗": "取得協助 ↗",
        "Get my credentials ↗": "取得我的憑證 ↗",
        "Hardest to block: looks like normal HTTPS. Use it when a network blocks VPNs: hotel, work or public Wi-Fi, or a country with VPN filtering. Can lag on calls.": "最難被封鎖：看起來像一般 HTTPS。當網路封鎖 VPN 時使用，例如飯店、公司或公共 Wi-Fi，或有 VPN 過濾的國家。通話時可能有延遲。",
        "Help & legal": "說明與法律資訊",
        "How busy the server is right now (lower = more free bandwidth)": "伺服器目前的忙碌程度（越低 = 閒置頻寬越多）",
        "ISO codes, e.g. US, GB": "ISO 代碼，例如 US、GB",
        "Install / update root helper": "安裝 / 更新 root 輔助程式",
        "Install IKEv2 support": "安裝 IKEv2 支援",
        "Installs a small root helper (asks for your password once). It's needed for the kill switch,\nInvisible on LAN and per-app bypass, so Tidewire doesn't have to ask for your password every time.\nRun it again after updating tidewire.": "安裝一個小型 root 輔助程式（僅需輸入一次密碼）。終止開關、\nLAN 隱形和各應用程式 Bypass 需要它，這樣 Tidewire 就不必每次都詢問密碼。\n更新 Tidewire 後請再次執行。",
        "Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n(asks for your password). Only needed if you use the IKEv2 protocol.": "安裝 strongSwan，這是 NetworkManager 用於 IKEv2 連線的系統元件\n（需要輸入密碼）。僅在使用 IKEv2 通訊協定時才需要。",
        "Invisible on LAN": "LAN 隱形",
        "Kill switch": "終止開關",
        "Language": "語言",
        "Language of the app. Changing it restarts Tidewire (the VPN stays connected).": "應用程式語言。變更後 Tidewire 將重新啟動（VPN 保持連線）。",
        "Launch app (Bypasser)": "啟動應用程式（Bypasser）",
        "Launch at login (in the tray)": "登入時啟動（在系統匣中）",
        "Light": "淺色",
        "Load": "Load",
        "Location": "Location",
        "Locations": "位置",
        "Map": "地圖",
        "Match device": "跟隨裝置",
        "Match device follows your system's light/dark setting and switches with it.": "「跟隨裝置」會依照系統的淺色/深色設定並隨之切換。",
        "MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick.": "MultiHop（WireGuard）：您的流量先經過入口伺服器，再經過您選擇的位置。",
        "MultiHop entry": "MultiHop 入口",
        "My account": "我的帳戶",
        "No credentials saved yet. Use the button below to find them.": "尚未儲存憑證。請使用下方按鈕尋找。",
        "No recent servers yet": "尚無最近的伺服器",
        "NoBorders / Camouflage": "NoBorders / Camouflage",
        "Not connected": "未連線",
        "Not connected to Wi-Fi.": "未連線到 Wi-Fi。",
        "Open configs folder": "開啟設定檔資料夾",
        "Open the color picker (RGB, HSV or hex)": "開啟檢色器（RGB、HSV 或十六進位）",
        "OpenVPN TCP or NoBorders: a network blocks VPNs, like hotel, work or public Wi-Fi, or a country with VPN filtering.\nIKEv2: mainly for phones moving between networks; it brings little benefit on a desktop.": "OpenVPN TCP 或 NoBorders：網路封鎖 VPN 時使用，例如飯店、公司或公共 Wi-Fi，或有 VPN 過濾的國家。\nIKEv2：主要適用於在網路間移動的手機，在桌面電腦上助益不大。",
        "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.": "透過 Surfshark 的混淆伺服器使用 OpenVPN TCP，適用於封鎖 VPN 的網路。需要服務憑證。",
        "Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\nthen open the Credentials tab to copy your service username and password.\nThese are NOT your Surfshark e-mail and password.": "開啟 my.surfshark.com → VPN → 手動設定。登入後選擇任一通訊協定，\n然後開啟「憑證」分頁，複製您的服務使用者名稱和密碼。\n這些不是您的 Surfshark 電子郵件和密碼。",
        "Opens your account on my.surfshark.com in the browser (sign in there). Tidewire itself never signs in.": "在瀏覽器中開啟您在 my.surfshark.com 的帳戶（請在該處登入）。Tidewire 本身從不登入。",
        "Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\nmy.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\ncertificate authorities are tried, which usually works.": "選用。選擇 Surfshark 的 IKEv2 根憑證（.crt/.pem），可從\nmy.surfshark.com → 手動設定 → IKEv2 下載。若未選擇，將嘗試系統內建的\n憑證授權單位，通常可以正常運作。",
        "Other devices on your local network can't reach this PC. Needs the root helper.": "區域網路上的其他裝置無法存取此電腦。需要 root 輔助程式。",
        "Password": "密碼",
        "Pause": "暫停",
        "Paused": "已暫停",
        "Ping": "Ping",
        "Ping all": "全部 Ping",
        "Ping outside the VPN": "在 VPN 之外 Ping",
        "Pinging all locations…": "正在 Ping 所有位置…",
        "Privacy and security": "隱私與安全",
        "Privacy policy ↗": "隱私權政策 ↗",
        "Problems with this app itself.": "此應用程式本身的問題。",
        "Protocol": "通訊協定",
        "Quit": "結束",
        "Restart": "重新啟動",
        "Recent": "最近",
        "Recent servers": "最近的伺服器",
        "Reconnect now to apply the changes?": "現在重新連線以套用變更嗎？",
        "Refresh locations": "重新整理位置",
        "Report a Tidewire bug ↗": "回報 Tidewire 錯誤 ↗",
        "Reset": "重設",
        "Restart Tidewire now to change the language?": "現在重新啟動 Tidewire 以變更語言嗎？",
        "Rotate every": "輪換間隔",
        "Rotating IP": "輪換 IP",
        "Round-trip time from your PC to the server (lower = snappier)": "從您的電腦到伺服器的往返時間（越低 = 越流暢）",
        "Route via VPN: only listed sites/apps use the VPN": "透過 VPN 路由：僅清單中的網站/應用程式使用 VPN",
        "Save": "儲存",
        "Search (private search)": "Search（私密搜尋）",
        "Search for a country or city": "搜尋國家或城市",
        "See your plan, renewal date and payment method; upgrade, or cancel auto-renewal.": "查看您的方案、續訂日期和付款方式；升級或取消自動續訂。",
        "Selected location": "所選位置",
        "Service credentials": "服務憑證",
        "Settings": "設定",
        "Shortcuts": "捷徑",
        "Show": "顯示",
        "Sign in a new device with a code: on the new device choose 'Logged in on another device?',\nthen on this page open My account → Enter login code and type the 6-character code it shows.": "使用代碼登入新裝置：在新裝置上選擇「已在其他裝置上登入？」，\n然後在此頁面開啟 我的帳戶 → 輸入登入碼，並輸入其顯示的 6 位數代碼。",
        "Small packets": "小封包",
        "Smaller MTU (1280) for unstable or mobile networks.": "較小的 MTU（1280），適用於不穩定或行動網路。",
        "Smart DNS": "Smart DNS",
        "Smart location skips": "智慧位置略過",
        "Speed test": "速度測試",
        "Start listed apps from ⋮ → Launch app (or `tidewire bypass <cmd>`); apps already running aren't affected. In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps.": "從 ⋮ → 啟動應用程式（或 `tidewire bypass <cmd>`）啟動清單中的應用程式；已在執行的應用程式不受影響。在「透過 VPN 路由」模式下，DNS 查詢仍使用您的一般 DNS，終止開關僅保護清單中的應用程式。",
        "Statistics": "統計",
        "Strong and widely supported, but slower than WireGuard. Use it if WireGuard won't connect.": "穩定且廣泛支援，但比 WireGuard 慢。WireGuard 無法連線時使用。",
        "Subscription & billing ↗": "訂閱與帳單 ↗",
        "Surfshark account features": "Surfshark 帳戶功能",
        "Surfshark's help center and 24/7 live chat.": "Surfshark 的說明中心和 24/7 即時聊天。",
        "Surfshark's privacy policy.": "Surfshark 的隱私權政策。",
        "Surfshark's terms of service.": "Surfshark 的服務條款。",
        "Switches to another server IP in the same location on a timer (brief reconnect).": "依計時器切換到同一位置的另一個伺服器 IP（會短暫重新連線）。",
        "System": "系統",
        "Terms of service ↗": "服務條款 ↗",
        "Testing… (about 20 s)": "測試中…（約 20 秒）",
        "That file isn't a WireGuard config.": "該檔案不是 WireGuard 設定檔。",
        "The connection dropped.": "連線已中斷。",
        "Theme": "主題",
        "Trust the current Wi-Fi": "信任目前的 Wi-Fi",
        "Trusted networks": "受信任的網路",
        "Type a hex color, e.g. #02bd88, and press Enter": "輸入十六進位顏色，例如 #02bd88，然後按 Enter",
        "Username": "使用者名稱",
        "VPN disconnected": "VPN 已中斷連線",
        "Websites / IPs": "網站 / IP",
        "WireGuard only.": "僅限 WireGuard。",
        "Your Surfshark account: devices, add-ons, Alert, Incogni and more.": "您的 Surfshark 帳戶：裝置、附加元件、Alert、Incogni 等。",
        "connected": "已連線",
        "connected to {server}": "已連線到 {server}",
        "e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)": "例如 1.1.1.1、9.9.9.9（留空 = Surfshark DNS）",
        "not connected": "未連線",
        "one command per line, e.g. steam": "每行一個指令，例如 steam",
        "one domain or IP per line": "每行一個網域或 IP",
        "service password": "服務密碼",
        "service username": "服務使用者名稱",
        "Tidewire is an unofficial app and collects no data. Surfshark's policies apply to your VPN account.": "Tidewire 是非官方應用程式，不收集任何資料。您的 VPN 帳戶適用 Surfshark 的政策。",
        "trusted Wi-Fi names, one per line": "受信任的 Wi-Fi 名稱，每行一個",
        "✓ Credentials saved for {user}. You're all set: OpenVPN, IKEv2 and NoBorders will use them.": "✓ 已儲存 {user} 的憑證。一切就緒：OpenVPN、IKEv2 和 NoBorders 將使用它們。",
        "＋ Add your dedicated IP…": "＋ 新增您的專用 IP…",
    },
}

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--minimized"]
    cli(args) if args else gui(minimized="--minimized" in sys.argv)
