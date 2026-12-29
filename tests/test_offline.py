# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for Tidewire. Run: python3 -m unittest discover -s tests -v

Nothing here can touch the real network, NetworkManager or firewall: the app runs in a throwaway home,
PATH holds only the fake programs below, and sockets and web requests are replaced. The root helper is
tested inside its own network namespace (skipped where that isn't allowed).
"""
import base64, hashlib, importlib.util, io, json, os, shlex, shutil, socket, subprocess, sys, tempfile, threading, time, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="tidewire-test-"))
BIN, STATE = TMP / "bin", TMP / "fake"
UNSHARE, NFT = shutil.which("unshare"), shutil.which("nft") or shutil.which("nft", path="/usr/sbin:/sbin")
unittest.addModuleCleanup(shutil.rmtree, TMP, True)

FAKE = """#!%s -I
import json, sys, time
from pathlib import Path
S = Path(%r); name = Path(sys.argv[0]).name; a = sys.argv[1:]
with (S / "calls").open("a") as f: f.write(json.dumps([name, *a]) + "\\n")
if (S / ("hang-" + name)).exists(): time.sleep(30)
def cons(new=None):
    p = S / "cons.json"
    if new is not None: p.write_text(json.dumps(new))
    return json.loads(p.read_text()) if p.exists() else {}
c = cons()
if name == "nmcli":
    if "device" in a: print("ethernet:connected")
    elif "-g" in a:
        for line in (S / "stdin").read_text().splitlines():
            if line.startswith("set vpn.user-name ") and a[1] == "vpn.user-name": print(line.split(" ", 2)[2])
            if line.startswith("set vpn.data user=") and a[1] == "vpn.data": print(line.split(" ", 2)[2].replace("=", " = "))
    elif "up" in a:
        n = a[a.index("up") + 1]
        if (S / ("fail-" + n)).exists(): sys.exit("activation failed")
        c[n] = True; cons(c)
    elif "down" in a:
        if a[-1] in c: c[a[-1]] = False; cons(c)
    elif "delete" in a: c.pop(a[-1], None); cons(c)
    elif "show" in a:
        for n, up in c.items():
            if up or "--active" not in a: print(n)
    elif "import" in a: c[Path(a[-1]).stem] = False; cons(c)
    elif "add" in a: c[a[a.index("con-name") + 1]] = False; cons(c)
    elif "edit" in a:
        with (S / "stdin").open("a") as f: f.write(sys.stdin.read())
elif name == "pkexec":
    r = S / "rules"; admin = a[1] == "admin"; b = a[2:] if admin else a[1:]
    if admin and (S / "no-password").exists(): sys.exit(126)
    if b[0] == "apply":
        new = json.loads(b[1]); old = json.loads(r.read_text()) if r.exists() else {}
        strict = lambda c: c.get("killswitch") or c.get("lock")
        if not admin and (strict(old) and not strict(new) or old.get("invisible_lan") and not new.get("invisible_lan")):
            sys.exit(3)
        if any(new.get(k) for k in ("killswitch", "block_ipv6", "invisible_lan", "bypass_apps", "guard")): r.write_text(b[1])
        else: r.unlink(missing_ok=True)
        print("ok")
    elif b[0] == "location": print("ok")
    elif b[0] == "off": r.unlink(missing_ok=True); print("ok")
    elif b[0] == "status": print("table inet tidewire {}" if r.exists() else "")
elif name == "pkill":
    for p in (S / "net").glob("surfshark*"): p.rmdir()
elif name == "systemctl" and "is-active" in a: sys.exit(3)
"""


def load():
    env = {"HOME": str(TMP / "home"), "XDG_RUNTIME_DIR": str(TMP / "run"), "PATH": str(BIN), "TIDEWIRE_TEST": "1",
           "QT_QPA_PLATFORM": "offscreen", "LANG": "C.UTF-8"}
    for d in (BIN, STATE / "net", TMP / "home", TMP / "run"): d.mkdir(parents=True, exist_ok=True)
    for n in ("nmcli", "pkexec", "pkill", "ping", "curl", "systemctl", "systemd-run", "notify-send"):
        (BIN / n).write_text(FAKE % (sys.executable, str(STATE))); (BIN / n).chmod(0o755)
    os.environ.update(env)
    os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
    for k in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"): os.environ.pop(k, None)
    spec = importlib.util.spec_from_file_location("tidewire", ROOT / "plus" / "tidewire.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    assert str(m.CFG).startswith(str(TMP)), "the tests must not see the real settings"
    return m


m = load()
REAL_NAMES_WORK, REAL_GET = m.names_work, m._get
REAL_CONNECT, REAL_ADDR = socket.create_connection, socket.getaddrinfo


def server(i, city, cc, kind="generic"):
    return {"id": f"id-{i}", "connectionName": f"{cc.lower()}-{city[:3].lower()}.prod.example.com", "country": f"Land {cc}",
            "countryCode": cc, "location": city, "region": "Test", "regionCode": "T", "load": 10 + i, "type": kind,
            "pubKey": base64.b64encode(bytes([i] * 32)).decode(), "coordinates": {"latitude": i, "longitude": i},
            "flagUrl": "", "tags": [], "info": [], "transitCluster": None}


CLUSTERS = {"generic": [server(1, "Alpha", "AA"), server(2, "Beta", "BB")], "static": [], "obfuscated": []}


class Base(unittest.TestCase):
    def setUp(self):
        for d in (m.CFG, m.CACHE, m.DATA, STATE): shutil.rmtree(d, True)
        for d in (m.CFG, m.CACHE, m.DATA, m.CUSTOM, m.DEDICATED, m.CACHE / "flags", STATE / "net"):
            d.mkdir(parents=True, exist_ok=True)
        m.KEYFILE.write_text(base64.b64encode(b"k" * 32).decode())
        (m.CACHE / "clusters.json").write_text(json.dumps(CLUSTERS))
        self.helper = TMP / "helper"; self.helper.write_text("")
        self.flow = True; self.names = lambda: True; self.dns = ["198.51.100.7"]; m._beat[0] = 0; m._SEEN.clear()
        def conn(*a, **k):
            if not self.flow: raise OSError("blocked by the test")
            return mock.Mock()
        for target, name, new in ((m, "HELPER", str(self.helper)), (m, "OLD_HELPERS", (str(TMP / "none"),)),
                                  (m, "NET", STATE / "net"), (m, "_get", mock.Mock(side_effect=OSError("offline"))),
                                  (m, "_public", lambda ip: not ip.startswith(("0.", "127.", "10."))),
                                  (m, "lookup", lambda host: list(self.dns)),
                                  (m, "names_work", lambda wait=8: self.names()),
                                  (m, "tunnel_works", lambda wait=8: self.flow),
                                  (socket, "create_connection", conn),
                                  (socket, "getaddrinfo", mock.Mock(side_effect=OSError("offline")))):
            p = mock.patch.object(target, name, new); p.start(); self.addCleanup(p.stop)
        self.locs = m.fetch_locations(); self.a, self.b = self.locs[0], self.locs[1]

    def setting(self, **kw):
        s = m.settings(); s.update(kw); m.save_settings(s)

    def rules(self): return (STATE / "rules").exists()
    def calls(self): return [json.loads(x) for x in (STATE / "calls").read_text().splitlines()] if (STATE / "calls").exists() else []
    def official(self): (STATE / "net" / "surfshark_tun").mkdir()

    def cli(self, *a):
        out = io.StringIO(); code = None
        with redirect_stdout(out):
            try: m._cli(list(a))
            except SystemExit as e: code = e.code
            except RuntimeError as e: code = str(e)
        return out.getvalue(), code


class Connect(Base):
    def test_connect_and_disconnect(self):
        self.setting(killswitch=True)
        self.assertEqual(m.connect_fallback(self.a), "WireGuard")
        self.assertTrue(m.is_up()); self.assertTrue(self.rules())
        c = self.calls()
        fw = next(i for i, x in enumerate(c) if x[0] == "pkexec" and "apply" in x)
        up = next(i for i, x in enumerate(c) if x[0] == "nmcli" and "import" in x)
        self.assertLess(fw, up, "the kill switch must be armed before the tunnel")
        m.disconnect()
        self.assertFalse(m.is_up()); self.assertFalse(self.rules()); self.assertIsNone(m.session())
        self.assertEqual(m.history()[-1]["reason"], "You disconnected")

    def test_failure_releases_the_kill_switch(self):
        self.setting(killswitch=True); self.flow = False
        with self.assertRaises(RuntimeError): m.connect_fallback(self.a)
        self.assertFalse(self.rules()); self.assertFalse(m.FW_FLAG.exists()); self.assertIsNone(m.session())

    def test_failed_reconnect_keeps_blocking_until_unblock(self):
        self.setting(killswitch=True); m.connect_fallback(self.a)
        self.flow = False; m.note_drop("The tunnel went down by itself")
        with self.assertRaises(RuntimeError): m.connect_fallback(self.a, hold=True)
        self.assertTrue(self.rules()); self.assertTrue(m.blocked())
        out, code = self.cli("unblock")
        self.assertIsNone(code); self.assertFalse(self.rules()); self.assertFalse(m.blocked()); self.assertIsNone(m.session())

    def test_cancel(self):
        with self.assertRaises(m.Cancelled): m.connect_fallback(self.a, cancelled=lambda: True)
        self.assertFalse(m.is_up())

    def test_disconnect_releases_rules_when_networkmanager_is_broken(self):
        self.setting(killswitch=True); m.connect_fallback(self.a)
        with mock.patch.object(m, "teardown", side_effect=RuntimeError("stuck")):
            with self.assertRaises(RuntimeError): m.disconnect()
        self.assertFalse(self.rules())


class Safety(Base):
    def test_ipv6_is_blocked_while_connected_when_the_helper_is_there(self):
        m.connect_fallback(self.a)
        self.assertTrue(json.loads((STATE / "rules").read_text())["block_ipv6"])
        m.disconnect(); self.assertFalse(self.rules())
        self.helper.unlink(); m.connect_fallback(self.a); self.assertFalse(self.rules())

    def test_secrets_use_a_private_folder_that_is_removed(self):
        seen = []
        def nm(*a, **k):
            f = Path(a[-1]); seen.append((f, f.stat().st_mode & 0o777, f.parent.stat().st_mode & 0o777)); return ""
        with mock.patch.object(m, "nm", nm), mock.patch.dict(os.environ):
            os.environ.pop("XDG_RUNTIME_DIR")
            m.nm_import(m.WG, "wireguard", "x", ".conf"); m.nm_up(m.OVPN, "pw")
        for f, mode, parent in seen:
            self.assertEqual((mode, parent), (0o600, 0o700)); self.assertFalse(f.parent.exists())
        self.assertNotEqual(seen[0][0].parent, seen[1][0].parent)

    def test_server_list_cannot_name_local_files(self):
        with self.assertRaises(ValueError): REAL_GET("file:///etc/hostname")
        self.assertIsNone(m.flag_path({"flag": "https://example.com/f.png", "cc": "../x"}))

    def test_ping_stays_in_the_tunnel_by_default(self):
        self.assertFalse(m.settings()["icmp_bypass"])


class Official(Base):
    def test_never_fights(self):
        self.official()
        with self.assertRaisesRegex(RuntimeError, "official"): m.connect_fallback(self.a)
        out, code = self.cli("up", "alpha")
        self.assertIn("--take-over", code)
        self.assertFalse(any(c[0] in ("pkill", "pkexec") or "import" in c for c in self.calls()))

    def test_ipv6_blocker_is_not_a_tunnel(self):
        (STATE / "net" / "surfshark_ipv6").mkdir(); self.assertFalse(m.official_app_up())

    def test_take_over(self):
        self.official(); out, code = self.cli("up", "--take-over", "alpha")
        self.assertIsNone(code); self.assertTrue(m.is_up()); self.assertFalse(m.official_app_up())

    def test_autostart_switch(self):
        f = m.OFFICIAL_AUTOSTART; f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("[Desktop Entry]\nType=Application\nExec=x\n")
        self.assertTrue(m.official_autostart()); m.official_autostart_off()
        self.assertFalse(m.official_autostart()); self.assertIn("Exec=x", f.read_text()); f.unlink()
        self.assertFalse(m.official_autostart())


class Limits(Base):
    def test_hung_program(self):
        (STATE / "hang-nmcli").touch(); t = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "didn't answer"): m.nm("connection", "show", timeout=0.5)
        self.assertLess(time.monotonic() - t, 3)

    def test_up_gives_up(self):
        def slow(loc, report, cancelled):
            while not cancelled(): time.sleep(0.02)
            raise m.Cancelled()
        t = time.monotonic()
        with mock.patch.object(m, "connect_fallback", slow), mock.patch.object(m, "UP_LIMIT", 0.5):
            out, code = self.cli("up", "alpha")
        self.assertIn("Gave up", code); self.assertIn("Connecting to", out); self.assertLess(time.monotonic() - t, 5)

    def test_bounded(self):
        t = time.monotonic(); self.assertEqual(m.bounded(lambda: time.sleep(5), 0.2, "late"), "late")
        self.assertLess(time.monotonic() - t, 2)

    def test_status_offline(self):
        out, code = self.cli("status"); self.assertIsNone(code)
        self.assertIn("disconnected", out); self.assertIn("unknown", out)


class Firewall(Base):
    def test_start_check(self):
        m.FW_FLAG.touch(); self.assertEqual(m.fw_check(), "clean"); self.assertFalse(m.FW_FLAG.exists())
        (STATE / "rules").write_text("{}")                  # rules without a flag or a session: left over
        self.assertEqual(m.fw_check(), "released"); self.assertFalse(self.rules())
        self.setting(killswitch=True); m.connect_fallback(self.a)
        self.assertEqual(m.fw_check(), "kept"); self.assertTrue(self.rules())
        self.helper.unlink(); self.assertEqual(m.fw_check(), "unknown")

    def test_crash_is_logged_with_the_last_seen_time(self):
        m.connect_fallback(self.a); s = m.session(); s["seen"] = s["start"] + 60; m._atomic(m.SESSION, json.dumps(s))
        (STATE / "cons.json").write_text("{}"); self.official(); m.startup_check()
        x = m.disconnects()[0]
        self.assertIn("stopped while connected", x["reason"]); self.assertAlmostEqual(x["end"] - x["start"], 60, 1)
        self.assertIsNone(m.session())


class Addresses(Base):
    def test_cached_address(self):
        self.assertEqual(m.resolve("x.example"), ["198.51.100.7"])
        for bad in ([], ["0.0.0.0"], ["127.0.0.1"]):
            self.dns = bad; self.assertEqual(m.resolve("x.example"), ["198.51.100.7"])
        self.assertEqual(m.resolve("never-seen.example"), ["127.0.0.1"])

    def test_connects_when_the_name_does_not_resolve(self):
        m.connect_fallback(self.a); m.disconnect(); self.dns = []
        self.assertEqual(m.connect_fallback(self.a), "WireGuard")

    def test_broken_server_list_download_keeps_the_saved_one(self):
        self.assertEqual(len(m.fetch_locations(refresh=True)), len(self.locs))


class Dns(Base):
    def test_automatic_protocol(self):
        m._write_private(m.CREDS, json.dumps({"user": "u", "pass": "p"}))
        blocked, tried, net = {self.a["id"]}, [], ["home"]
        def works(wait=8):
            s = m.session(); tried.append(s["proto"]); return s["proto"] != "wireguard" or s["id"] not in blocked
        def go(loc): tried.clear(); m.connect_fallback(loc); return list(tried)
        c = {**self.b, "id": "id-3"}
        with mock.patch.object(m, "tunnel_works", works), mock.patch.object(m, "network_id", lambda: net[0]), \
             mock.patch.object(m, "up_openvpn", lambda *a, **k: m.OVPN):
            self.assertEqual(m.settings()["protocol"], "auto")
            self.assertEqual(go(self.a), ["wireguard", "openvpn-udp"])
            self.assertEqual(go(self.a), ["openvpn-udp"])                       # remembered for this server
            self.assertEqual(go(self.b), ["wireguard"])                         # one bad server doesn't change the others
            net[0] = "cafe"; blocked.update((self.b["id"], c["id"]))
            self.assertEqual(go(self.a), ["wireguard", "openvpn-udp"])          # another network starts fresh
            go(self.b); self.assertEqual(go(c), ["openvpn-udp"])                # two servers needed it: the network does
            f = m.CACHE / "protocols.json"; d = json.loads(f.read_text())
            for v in d["cafe"].values(): v[1] -= 86401
            f.write_text(json.dumps(d)); blocked.clear()
            self.assertEqual(go(self.a), ["wireguard"])                         # a day later WireGuard gets another chance
            self.setting(protocol="openvpn-udp"); self.assertEqual(go(self.b), ["openvpn-udp"])    # a fixed choice goes first
            blocked.add(self.b["id"]); self.setting(protocol="wireguard")
            for _ in range(2): self.assertEqual(go(self.b), ["wireguard", "openvpn-udp"])

    def test_dead_ad_blocking_dns_is_replaced(self):
        self.setting(cleanweb=True); said = []
        self.assertIn("194.242.2.3", m.dns_for(m.settings())[0])
        self.names = lambda: m.clean_level() == 1
        self.assertEqual(m.connect_fallback(self.a, report=said.append), "WireGuard")
        self.assertTrue(any("AdGuard" in x for x in said)); self.assertTrue(m.is_up())
        self.assertIn("94.140.14.14", m.dns_for(m.settings())[0]); self.assertIn("yes", m.dns_mods(m.settings()))
        self.assertTrue(any("94.140.14.14" in str(c) for c in self.calls() if c[0] == "nmcli"))

    def test_last_resort_is_plain_dns(self):
        self.setting(cleanweb=True); self.names = lambda: m.clean_level() == 2
        m.connect_fallback(self.a); self.assertEqual(m.dns_for(m.settings()), m.SURF_DNS)
        self.assertNotIn("yes", m.dns_mods(m.settings())[:2])

    def test_no_working_dns_is_a_failure(self):
        self.setting(custom_dns=["198.51.100.9"], killswitch=True); self.names = lambda: False
        with self.assertRaisesRegex(RuntimeError, "custom DNS server"): m.connect_fallback(self.a)
        self.assertFalse(m.is_up()); self.assertFalse(self.rules())

    def test_dns_check_skips_the_cache(self):
        seen = []
        def answer(rc, resolved=0):
            def run(cmd, *a, **k):
                seen.append(cmd); return subprocess.CompletedProcess(cmd, rc if cmd[0] == "resolvectl" else resolved, "", "")
            with mock.patch.object(m, "run", run), mock.patch.object(m.shutil, "which", lambda x: "/bin/" + x):
                return m.dns_alive()
        self.assertTrue(answer(0)); self.assertIn("--cache=no", seen[0])
        self.names = lambda: True
        self.assertFalse(answer(1)); self.assertTrue(answer(1, resolved=3))       # 3: systemd-resolved isn't used here

    def test_what_counts_as_an_answer(self):
        with mock.patch.object(socket, "getaddrinfo", return_value=[1]): self.assertTrue(REAL_NAMES_WORK(0.5))
        with mock.patch.object(socket, "getaddrinfo", side_effect=socket.gaierror(socket.EAI_AGAIN, "x")):
            self.assertFalse(REAL_NAMES_WORK(0.5))
        with mock.patch.object(socket, "getaddrinfo", side_effect=lambda *a: time.sleep(3)):      # no answer at all
            t = time.monotonic(); self.assertFalse(REAL_NAMES_WORK(0.5)); self.assertLess(time.monotonic() - t, 2)


class Location(Base):
    """Browser location. The real browsers are covered by tests/browser_check.py."""
    def setUp(self):
        super().setUp()
        self.h = TMP / "home"; self.menu, self.etc, self.fp = TMP / "menu", TMP / "etc", TMP / "flatpak"
        for d in (self.menu, self.etc, self.fp, *(self.h / x for x in (".local", ".config/mozilla", ".config/systemd", "snap"))): shutil.rmtree(d, True)
        self.menu.mkdir()
        for x in m.BROWSERS.values():
            for c in x["programs"]: (BIN / c).unlink(missing_ok=True)
        self.has("firefox", "firefox", "/usr/lib/firefox/firefox %u"); self.has("brave", "brave-browser", "brave %U")
        self.has("brave-origin", "brave-origin", "brave-origin %U\nExec=brave-origin --incognito", "Brave Origin")
        self.prof = self.h / ".config/mozilla/firefox/abc.default"; self.prof.mkdir(parents=True)
        (self.prof / "prefs.js").write_text('user_pref("a.b", 1);\n')
        (self.prof / "user.js").write_text('user_pref("mine", true);\n')
        self.open = {}; self.default("brave-origin")
        for name, new in (("MENU_DIRS", [self.menu]), ("ETC", self.etc), ("FLATPAK_DIRS", [self.fp]),
                          ("HELPER_SHA256", hashlib.sha256(b"").hexdigest()), ("running_browsers", lambda: self.open)):
            p = mock.patch.object(m, name, new); p.start(); self.addCleanup(p.stop)
        self.addCleanup(lambda: (BIN / "xdg-settings").unlink(missing_ok=True))
        self.ny = {"id": "x", "cc": "US", "city": "New York", "lat": 40.71, "lon": -74.0}
        self.tokyo = {"id": "y", "cc": "JP", "city": "Tokyo", "lat": 35.69, "lon": 139.69}

    def has(self, cmd, menu, exe, name="x"):
        (BIN / cmd).write_text(f'#!/bin/sh\necho "{cmd} $TZ $*"\n'); (BIN / cmd).chmod(0o755)
        (self.menu / f"{menu}.desktop").write_text(f"[Desktop Entry]\nName={name}\nExec={exe}\nTryExec={cmd}\n")

    def default(self, menu):
        (BIN / "xdg-settings").write_text(f"#!/bin/sh\necho {menu}.desktop\n"); (BIN / "xdg-settings").chmod(0o755)

    def policy(self, *names):
        shutil.rmtree(self.etc, True)
        for n in names:
            for d in m.POLICY_DIRS[n]: f = self.etc / d / "policies/managed/tidewire-location.json"; f.parent.mkdir(parents=True); f.write_text("{}")

    def last(self): m._atomic(m.STATE, json.dumps({"last": self.a["id"]}))

    def start(self, b, *a):
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.h)}
        return subprocess.run([str(self.h / ".local/bin" / b), *a], env=env, capture_output=True, text=True).stdout.strip()

    def test_time_zones(self):
        if not m.ZONES.exists(): self.skipTest("tzdata is not installed")
        for cc, city, lat, lon, want in (("US", "New York", 40.71, -74.0, "America/New_York"), ("US", "Dallas", 32.8, -96.8, "America/Chicago"),
                                         ("US", "Phoenix", 33.4, -112.1, "America/Phoenix"), ("GB", "London", 51.5, -0.1, "Europe/London"),
                                         ("AU", "Perth", -31.95, 115.86, "Australia/Perth"), ("AU", "Sydney", -33.87, 151.2, "Australia/Sydney")):
            self.assertEqual(m.timezone({"cc": cc, "city": city, "lat": lat, "lon": lon}), want)
        self.assertIsNone(m.timezone({"cc": "", "city": "own"}))

    def test_off_changes_nothing(self):
        m.connect_fallback(self.a)
        self.assertFalse(m.TZFILE.exists()); self.assertFalse((self.h / ".local/bin/firefox").exists())
        self.assertNotIn("geo.", (self.prof / "user.js").read_text())

    def test_follows_the_server(self):
        self.setting(match_location=True); m.match_location(self.ny)
        self.assertEqual(self.start("firefox", "a b"), "firefox America/New_York a b")
        self.assertEqual(self.start("brave-origin"), "brave-origin America/New_York")
        m.match_location(self.tokyo)
        self.assertEqual(self.start("firefox"), "firefox Asia/Tokyo")
        js = (self.prof / "user.js").read_text()
        self.assertIn("35.69", js); self.assertNotIn("40.71", js); self.assertIn("mine", js); self.assertEqual(js.count("begin"), 1)
        menu = (self.h / ".local/share/applications/brave-origin.desktop").read_text()
        self.assertEqual(menu.count(f"Exec={self.h}/.local/bin/brave-origin"), 2)
        menu = (self.h / ".local/share/applications/firefox.desktop").read_text()
        self.assertIn(f"\nExec={self.h}/.local/bin/firefox %u\nTryExec=firefox", menu)
        unit = self.h / ".config/systemd/user/app-brave\\x2dorigin@.service.d/20-tidewire-location.conf"
        self.assertIn(f"EnvironmentFile=-{m.TZFILE}", unit.read_text())

    def test_names_on_other_systems(self):
        """Commands and menu entries as in the Debian/Fedora packages, and Ubuntu's Firefox snap."""
        (BIN / "brave").unlink()
        self.has("brave-browser-stable", "brave-browser", "/usr/bin/brave-browser-stable %U")
        self.has("google-chrome-stable", "google-chrome", "/usr/bin/google-chrome-stable %U")
        (self.menu / "com.google.Chrome.desktop").write_text("[Desktop Entry]\nExec=/usr/bin/google-chrome-stable %U\n")
        self.has("firefox", "firefox_firefox", "env BAMF_DESKTOP_FILE_HINT=/x.desktop /snap/bin/firefox %u")
        snap = self.h / "snap/firefox/common/.mozilla/firefox/a.default"; snap.mkdir(parents=True); (snap / "prefs.js").write_text("")
        self.setting(match_location=True, match_browsers=["brave", "chrome", "firefox"]); m.match_location(self.tokyo)
        apps, b = self.h / ".local/share/applications", f"{self.h}/.local/bin"
        self.assertIn(f"Exec={b}/brave-browser-stable %U", (apps / "brave-browser.desktop").read_text())
        for n in ("google-chrome", "com.google.Chrome"): self.assertIn(f"Exec={b}/google-chrome-stable %U", (apps / f"{n}.desktop").read_text())
        self.assertIn(f"Exec=env BAMF_DESKTOP_FILE_HINT=/x.desktop {b}/firefox %u", (apps / "firefox_firefox.desktop").read_text())
        self.assertEqual(self.start("google-chrome-stable"), "google-chrome-stable Asia/Tokyo"); self.assertIn("35.69", (snap / "user.js").read_text())
        for menu, key in (("google-chrome", "chrome"), ("com.google.Chrome", "chrome"), ("firefox_firefox", "firefox"), ("brave-browser", "brave")):
            self.default(menu); self.assertEqual(m.your_browser()[0], key)

    def test_flatpak(self):
        app = "org.mozilla.firefox"; (self.fp / "app" / app).mkdir(parents=True); self.default(app)
        prof = self.h / f".var/app/{app}/.mozilla/firefox/x"; prof.mkdir(parents=True, exist_ok=True); (prof / "prefs.js").write_text("")
        f = self.h / ".local/share/flatpak/overrides" / app; f.parent.mkdir(parents=True); f.write_text("[Context]\nsockets=!x11;\n")
        self.assertEqual(m.your_browser(), (app, "Firefox (Flatpak)")); m.set_match_location([app]); m.match_location(self.ny)
        self.assertIn("geo.provider", (prof / "user.js").read_text())
        for loc in (self.ny, self.tokyo): m.match_location(loc)
        self.assertEqual(f.read_text().split(), ["[Context]", "sockets=!x11;", "[Environment]", "TZ=Asia/Tokyo"])
        m.set_match_location([]); self.assertEqual(f.read_text().split(), ["[Context]", "sockets=!x11;"]); self.assertFalse((prof / "user.js").exists())
        f.unlink(); m.set_match_location([app]); m.match_location(self.ny); m.set_match_location([]); self.assertFalse(f.exists())

    def test_speaks_about_the_users_browser(self):
        self.assertEqual(m.your_browser(), ("brave-origin", "Brave Origin"))
        self.assertEqual(m.match_button(m.your_browser()), "Brave Origin location: not hidden")
        self.assertIn("Your browser is Brave Origin.", m.match_info())
        self.open = {"firefox": 0}; self.assertEqual(m.your_browser()[0], "firefox")         # the only one open wins
        self.open = {"firefox": 0, "brave-origin": 0}; self.assertEqual(m.your_browser()[0], "brave-origin")
        self.open = {}; (self.menu / "org.kde.falkon.desktop").write_text("[Desktop Entry]\nName=Falkon\nExec=falkon\n"); self.default("org.kde.falkon")
        self.assertEqual(m.your_browser(), (None, "Falkon")); self.assertIn("Falkon. Tidewire can't", m.match_info())
        self.assertEqual(m.match_button(m.your_browser()), "Falkon location: not supported yet")
        self.default("gone"); self.assertEqual(m.your_browser()[0], "brave"); (BIN / "xdg-settings").unlink(); self.assertEqual(m.your_browser()[0], "brave")

    def test_open_browser_gets_a_note_only_when_the_place_changes(self):
        self.setting(match_location=True); self.open = {"brave-origin": 0}
        with mock.patch.object(m, "notify") as n:
            m.match_location(self.ny); m.match_location(self.ny); self.assertEqual(n.call_count, 1); self.assertIn("Brave Origin", n.call_args[0][0])
            m.match_location(self.tokyo); self.assertEqual(n.call_count, 2)
            self.open = {"chromium": 0}; m.match_location(self.ny); self.assertEqual(n.call_count, 2)      # not one of ours

    def test_connecting_sets_it_before_the_tunnel_and_never_fails_because_of_it(self):
        self.setting(match_location=True); order = []
        real = m.up_wireguard
        with mock.patch.object(m, "match_location", lambda l: order.append("match")), \
             mock.patch.object(m, "up_wireguard", lambda *a: (order.append("up"), real(*a))[1]):
            m.connect_fallback(self.a)
        self.assertEqual(order[:2], ["match", "up"])
        with mock.patch.object(m, "match_location", side_effect=OSError("disk full")):
            self.assertEqual(m.connect_fallback(self.b), "WireGuard")

    def test_the_window_says_what_to_do(self):
        me = m.your_browser(); self.setting(match_location=True); self.assertIn("after you connect", m.match_info())
        m.match_location(self.ny); self.assertEqual(m.matched_place(), ("New York", "America/New_York"))
        self.assertIn("⚠ can still share", m.browser_state("brave-origin"))
        self.policy("brave"); self.assertEqual(m.browser_state("brave-origin"), "New York time zone, location hidden")
        self.assertEqual(m.match_button(me), "Brave Origin: matches New York"); self.assertIn("Brave Origin, is set to match your VPN server: New York", m.match_info())
        self.open = {"brave-origin": 0, "firefox": time.time() + 9}
        self.assertIn("⚠ close it fully", m.browser_state("brave-origin")); self.assertEqual(m.match_button(me), "Brave Origin: reopen it to match New York")
        self.assertEqual(m.browser_state("firefox"), "New York time zone, location shows New York")
        m.match_location({**self.tokyo, "city": "x\nexit 1;`y`$(z)"}); self.assertEqual(self.start("firefox"), "firefox Asia/Tokyo")
        self.assertEqual(len(m.TZFILE.read_text().splitlines()), 2)

    def test_the_browser_test(self):
        """A stand-in for the browser loads the page and answers; the real ones do it in browser_check.py."""
        import re, urllib.request
        self.policy("brave"); self.setting(match_location=True); m.match_location(self.ny); seen = {}
        def browser(answer):
            def opener(b, url):
                def go():
                    seen["page"] = urllib.request.urlopen(url).read().decode()
                    for bad in (url[:-3], url.rsplit("/", 1)[0] + "/"):
                        with self.assertRaises(OSError): urllib.request.urlopen(bad)
                    seen["said"] = urllib.request.urlopen(url, json.dumps(answer).encode()).read().decode()
                threading.Thread(target=go, daemon=True).start()
            return opener
        with mock.patch.object(socket, "create_connection", REAL_CONNECT), mock.patch.object(socket, "getaddrinfo", REAL_ADDR):
            for b, answer, good in (("brave-origin", {"tz": "America/New_York", "permission": "denied"}, True),
                                    ("brave-origin", {"tz": "Europe/Paris", "permission": "denied"}, False),
                                    ("brave-origin", {"tz": "America/New_York", "permission": "prompt"}, False),
                                    ("firefox", {"tz": "America/New_York", "permission": "granted", "lat": 40.71, "lon": -74.0}, True),
                                    ("firefox", {"tz": "America/New_York", "permission": "granted", "lat": 48.8, "lon": 2.3}, False),
                                    ("firefox", {"tz": "America/New_York", "permission": "prompt", "error": 1}, True)):
                ok, text = m.test_browser(b, browser(answer), 10); self.assertEqual(ok, good, (b, answer, text)); self.assertEqual(seen["said"], text)
                self.assertNotIn("48.8", text); self.assertIn("if (true" if b == "firefox" else "if (false", seen["page"])
            with self.assertRaises(RuntimeError): m.test_browser("brave", lambda *a: None, 0.1)
        self.setting(match_location=False); _, code = self.cli("location", "test"); self.assertIn("Turn this on", code)

    def test_reopening_clears_the_warning(self):
        self.policy("brave"); self.setting(match_location=True); m.match_location(self.ny); self.open = {"brave-origin": time.time() + 5}
        m.match_location(self.ny); self.assertFalse(m.outdated("brave-origin"))                # reconnecting to the same place
        os.utime(m.TZFILE, (time.time() + 60,) * 2); self.assertTrue(m.outdated("brave-origin"))

    def test_own_files_stay(self):
        f = self.h / ".local/bin/firefox"; f.parent.mkdir(parents=True); f.write_text("#!/bin/sh\nmine\n")
        self.setting(match_location=True); m.match_location(self.ny); self.assertIn("mine", f.read_text())
        m.set_match_location([]); self.assertIn("mine", f.read_text())

    def test_switch_on_and_off(self):
        self.last(); self.has("chromium", "chromium", "chromium %U")
        with mock.patch.object(m, "timezone", lambda l: "Asia/Tokyo"): out, code = self.cli("location", "on")
        self.assertIsNone(code); self.assertIn("is on for Brave, Brave Origin, Chromium and Firefox", out); self.assertTrue(m.settings()["match_location"])
        self.assertIn(["pkexec", m.HELPER, "admin", "location", "brave", "chromium"], self.calls()); self.policy("brave", "chromium")
        # leaving one out cleans up only that one
        m.set_match_location(["brave", "brave-origin", "firefox"]); asked = [c for c in self.calls() if c[0] == "pkexec"]
        self.assertEqual(asked[-1], ["pkexec", m.HELPER, "admin", "location", "brave"])
        self.assertFalse((self.h / ".local/bin/chromium").exists()); self.assertTrue((self.h / ".local/bin/firefox").exists()); self.policy("brave")
        # Firefox copies user.js into prefs.js: turning it off takes it out of both
        prefs = self.prof / "prefs.js"; prefs.write_text(prefs.read_text() + "".join(
            l + "\n" for l in (self.prof / "user.js").read_text().splitlines() if "geo." in l))
        self.open = {"firefox": 0}; _, code = self.cli("location", "off"); self.assertIn("Close Firefox", code)
        self.assertTrue(m.settings()["match_location"]); self.open = {}
        (STATE / "no-password").touch(); _, code = self.cli("location", "off"); self.assertIn("refused", code)
        self.assertTrue(m.settings()["match_location"]); (STATE / "no-password").unlink()
        _, code = self.cli("location", "off"); self.assertIsNone(code)
        self.assertEqual([c for c in self.calls() if c[0] == "pkexec"][-1], ["pkexec", m.HELPER, "admin", "location"])
        self.assertEqual(prefs.read_text(), 'user_pref("a.b", 1);\n')
        self.assertEqual((self.prof / "user.js").read_text(), 'user_pref("mine", true);\n')
        self.assertFalse(m.settings()["match_location"]); self.assertFalse(m.TZFILE.exists())
        self.assertEqual([x for b in m.BROWSERS for g in m.starter_files(b) for x in g.values()
                          if x.exists() or x.parent.name.endswith(".d") and x.parent.exists()], [])
        _, code = self.cli("location", "on", "chrome"); self.assertIn("Not found here", code)

    def test_an_old_helper_is_named_as_the_problem(self):
        self.last()
        with mock.patch.object(m, "HELPER_SHA256", "0" * 64): _, code = self.cli("location", "on")
        self.assertIn("root helper", code); self.assertNotIn("location", json.dumps([c for c in self.calls() if c[0] == "pkexec"]))


class Log(Base):
    def test_reasons(self):
        m.connect_fallback(self.a); m.note_drop("first"); m.note_drop("second")
        m.connect_fallback(self.b); m.connect_fallback(self.a); m.disconnect()
        self.assertEqual([x["reason"] for x in m.disconnects()], ["You disconnected", "Switched server", "first"])
        self.assertEqual(m.disconnects()[-1]["kind"], "drop")
        out, _ = self.cli("log"); self.assertIn("Switched server", out)

    def test_recovered_tunnel_clears_the_reason(self):
        m.connect_fallback(self.a); m.note_drop("blip"); m.heartbeat(); m.disconnect()
        self.assertEqual(m.disconnects()[0]["reason"], "You disconnected")

    def test_torn_and_old_lines(self):
        m.HISTORY.write_text('{"id":"o","label":"Old","proto":"wireguard","start":1,"end":2,"rx":0,"tx":0}\n{"id": "x", "la')
        self.assertEqual(len(m.history()), 1); self.assertEqual(m.disconnects(), []); m.stats_summary()


class Tray(Base):
    def test_initials(self):
        for city, want in (("New York", "NY"), ("Atlanta", "AT"), ("Ho Chi Minh City", "HC"), ("Asunción", "AS"), ("my_vps", "MV"), ("", "")):
            self.assertEqual(m.initials({"city": city, "country": ""}), want)
        self.assertEqual(m.initials({"city": "", "country": "Peru"}), "PE")


class Window(Base):
    def test_window(self):
        try: from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton, QScrollArea
        except ImportError: self.skipTest("PySide6 is not installed")
        got = {}
        def fake_exec(*_):
            app = QApplication.instance()
            w = next(x for x in app.topLevelWidgets() if x.windowTitle() == "Tidewire" and hasattr(x, "stack")); got["w"] = w
            def spin(until, limit=10):
                end = time.time() + limit
                while not until() and time.time() < end: app.processEvents(); time.sleep(0.01)
                self.assertTrue(until())
            def poll(**kw): w.on_done("poll", {"up": True, "ok": True, "rtt": 20, "link": True, **kw})
            w.timer.stop(); spin(lambda: not getattr(w, "_polling", False))
            w.state["recent"] = ["id-1", "id-2"]; w.resize(420, 420); w._home_sig = None; w.refresh_home(); app.processEvents()
            page = w.stack.widget(0); self.assertIsInstance(page, QScrollArea)
            self.assertGreaterEqual(w.homemap.height(), 170)
            for b in page.findChildren(QPushButton):
                if b.isVisibleTo(w): self.assertGreaterEqual(b.height(), b.minimumSizeHint().height(), b.text())
            self.assertGreater(page.verticalScrollBar().maximum(), 0)
            # a drop with the kill switch on: reason noted, button offered, click releases it
            self.setting(killswitch=True); m.connect_fallback(self.a)
            def tray():                                             # the tile's colour, and whether there is a glow around it
                i = w.tray.icon().pixmap(64, 64).toImage(); return i.pixelColor(9, 32).name(), i.pixelColor(4, 32).alpha() > 0
            w.user_down = False; poll(); self.assertTrue(w.connected); self.assertEqual(tray(), ("#14474c", True))
            for _ in range(2): poll(ok=False, rtt=None)             # one miss is forgiven
            self.assertEqual(tray(), ("#2a3b3d", False)); poll(); self.assertEqual(tray(), ("#14474c", True))
            (STATE / "cons.json").write_text("{}"); poll(up=False, ok=False, rtt=None)
            c = w.tray.icon().pixmap(64, 64).toImage().pixelColor(32, 5); self.assertEqual((c.red(), c.green()), (c.green(), c.blue()))
            spin(lambda: (m.session() or {}).get("drop")); w.refresh_home()
            self.assertIn("by itself", m.session()["drop"]); self.assertTrue(w.unblockbtn.isVisibleTo(w))
            w.unblock(); spin(lambda: not w.busy); self.assertFalse(self.rules()); self.assertFalse(w.unblockbtn.isVisibleTo(w))
            w.fill_stats(); self.assertIn("by itself", w.stats_lbl.text())
            # browser location: the home screen names the user's browser, and one click switches it on
            from PySide6.QtWidgets import QCheckBox, QDialog
            def press(d):
                got["boxes"] = [c.text() for c in d.findChildren(QCheckBox)]
                next(b for b in d.findChildren(QPushButton) if b.text() == "Turn on").click()
            with mock.patch.object(m, "installed_browsers", lambda: ["firefox", "vivaldi"]), mock.patch.object(m, "your_browser", lambda: ("vivaldi", "Vivaldi")), \
                 mock.patch.object(m, "set_policies"), mock.patch.object(QDialog, "exec", press), mock.patch.object(QMessageBox, "information") as told:
                w.mine_at = 0; w.refresh_home(); spin(lambda: w.matchbtn.text() == "🌐  Vivaldi location: not hidden")
                w.matchbtn.click(); spin(lambda: told.called)      # wait for the message, or it opens for real later
                self.assertEqual(got["boxes"], ["Vivaldi (your browser)", "Firefox"])
                self.assertEqual(m.settings()["match_browsers"], ["firefox", "vivaldi"]); spin(lambda: "not hidden" not in w.matchbtn.text())
                self.setting(match_location=False)
            # Restart in the tray replaces this process, but only once a running connect is done
            again = next(x for x in w.tray.contextMenu().actions() if x.text() == "Restart")
            with mock.patch.object(m.os, "execv") as ran:
                w.busy = True; again.trigger(); self.assertFalse(ran.called); w.busy = False; spin(lambda: ran.called)
                self.assertEqual(ran.call_args[0][1][0], sys.executable); self.assertNotIn("--minimized", ran.call_args[0][1])
            w.tray.show()
            # official app connected: No means nothing happens
            self.official(); n = len(self.calls())
            with mock.patch.object(QMessageBox, "exec", return_value=QMessageBox.No): w.go(self.a)
            self.assertFalse(w.busy); self.assertFalse(any(c[0] == "pkill" for c in self.calls()[n:]))
            with mock.patch.object(QMessageBox, "exec", return_value=QMessageBox.Yes): w.go(self.a)
            spin(lambda: not w.busy); self.assertTrue(m.is_up()); self.assertFalse(m.official_app_up())
            # real exit: a different country is shown and flagged, a matching one isn't, an unprotected one never is
            ip = {"ip": "198.51.100.1", "city": "Gamma", "country": "Land BB", "countryCode": "BB", "secured": True}
            with mock.patch.object(m, "public_ip", lambda: dict(ip)):
                poll(); spin(lambda: w.exit)
            self.assertIn("not Land AA", w.exitwarn.text()); self.assertTrue(w.exitwarn.isVisibleTo(w))
            self.assertIn("Gamma, Land BB", w.tray.toolTip()); self.assertIn("Gamma", w.sub.text())
            w.exit = (w.exit[0], {**ip, "countryCode": "aa"}); w.refresh_home(); self.assertFalse(w.exitwarn.isVisibleTo(w))
            w.exit = (w.exit[0], {**ip, "secured": False}); w.refresh_home(); w.update_tray()
            self.assertFalse(w.exitwarn.isVisibleTo(w)); self.assertNotIn("Gamma", w.tray.toolTip())
            # the exit is looked up again during a session
            start = m.session()["start"]; w._ip_asked = (start, time.time() - 301)
            with mock.patch.object(m, "public_ip", lambda: {**ip, "city": "Delta"}):
                poll(); spin(lambda: "Delta" in w.sub.text())
            # DNS dies during a session: one miss is forgiven, two move to the next server and reconnect
            self.setting(cleanweb=True); m.set_clean_level(0); self.names = lambda: m.clean_level() == 1
            asked = []
            with mock.patch.object(m, "dns_alive", lambda: asked.append(1) or False):
                w._dns["next"] = 0; poll(); spin(lambda: asked and w._dns["misses"] == 1)
                self.assertFalse(w.busy); self.assertEqual(m.clean_level(), 0)
                w._dns["next"] = 0; poll(); spin(lambda: m.clean_level() == 1 and not w.busy)
            self.assertTrue(m.is_up()); self.assertNotEqual(m.session()["start"], start)
            self.assertIn("stopped answering", m.disconnects()[0]["reason"])
            # nothing left to switch to: warn once, keep the connection
            poll(); self.setting(cleanweb=False); start = m.session()["start"]; self.assertEqual(w._dns["start"], start)
            with mock.patch.object(m, "notify") as note:
                for _ in range(4): w.dns_result(start, False)
                self.assertEqual(note.call_count, 1)
            self.assertFalse(w.busy); self.assertEqual(m.session()["start"], start); self.names = lambda: True
            # another server clicked while connecting: it replaces the attempt, and the kill switch never opens
            def attempt(then):
                gate, seen = threading.Event(), threading.Event()
                def slow(wait=8): seen.set(); gate.wait(5); return True
                with mock.patch.object(m, "tunnel_works", slow):
                    w.go(self.a); spin(seen.is_set); n = len(self.calls()); then(); gate.set(); spin(lambda: not w.busy)
                return self.calls()[n:]
            c = attempt(lambda: w.go(self.b))
            self.assertEqual(m.session()["id"], self.b["id"]); self.assertTrue(m.is_up()); self.assertTrue(self.rules())
            self.assertFalse(any(x[0] == "pkexec" and "off" in x for x in c)); self.assertIsNone(w.next_loc)
            c = attempt(lambda: w.go(self.a)); self.assertEqual(m.session()["id"], self.a["id"])
            def swap_then_stop():
                w.go(self.b)
                with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.Yes): w.toggle()
            attempt(swap_then_stop)
            self.assertFalse(m.is_up()); self.assertFalse(self.rules()); self.assertIsNone(m.session())
            spin(lambda: threading.active_count() < 3, 5)
            got["ok"] = True; return 0
        with mock.patch.object(m, "single_instance", lambda *a: object()), mock.patch.object(m, "serve_instance", lambda *a: None), \
                mock.patch.object(QApplication, "exec", fake_exec), self.assertRaises(SystemExit):
            m.gui()
        self.assertTrue(got.get("ok"))


HELPER_FILE = ROOT / "plus" / "tidewire-helper"
POLICY_FILE = ROOT / "plus" / "io.github.akiq1776.tidewire.helper.policy"
SYSTEM_PATH = f"{Path(NFT).parent if NFT else '/usr/sbin'}:/usr/bin:/bin:/usr/sbin:/sbin"


def can(*flags, probe):
    """Can we make throwaway namespaces here and do `probe` inside them?"""
    if not (UNSHARE and NFT): return False
    return subprocess.run([UNSHARE, *flags, "sh", "-c", probe], env={"PATH": SYSTEM_PATH},
                          capture_output=True).returncode == 0


class Passwords(Base):
    """Turning protection off needs a password; refusing it must not leave anything half done."""
    def admin_calls(self): return [c for c in self.calls() if c[0] == "pkexec" and "admin" in c]

    def test_no_password_without_kill_switch(self):
        m.connect_fallback(self.a); m.disconnect(); m.connect_fallback(self.a); m.unblock()
        self.assertEqual([c for c in self.admin_calls() if "off" not in c], [])
        m.connect_fallback(self.a); n = len(self.calls()); m.disconnect()
        self.assertFalse(any("admin" in c for c in self.calls()[n:]))

    def test_connecting_and_reconnecting_need_no_password(self):
        self.setting(killswitch=True)
        m.connect_fallback(self.a); m.connect_fallback(self.b); m.connect_fallback(self.a)
        self.assertEqual(self.admin_calls(), [])
        cfg = json.loads((STATE / "rules").read_text())
        self.assertEqual((cfg["endpoints"], cfg["allow"]), (["198.51.100.7/32"], []))

    def test_refused_password_keeps_you_connected(self):
        self.setting(killswitch=True); m.connect_fallback(self.a); (STATE / "no-password").touch()
        for stop in (m.disconnect, m.unblock):
            with self.assertRaisesRegex(RuntimeError, "password"): stop()
            self.assertTrue(m.is_up()); self.assertTrue(self.rules()); self.assertIsNotNone(m.session())
            self.assertEqual(m.history(), [])
        (STATE / "no-password").unlink(); m.disconnect()
        self.assertFalse(m.is_up()); self.assertFalse(self.rules())

    def test_failed_connect_without_password_stays_blocked_but_recoverable(self):
        self.setting(killswitch=True); self.flow = False; (STATE / "no-password").touch()
        with self.assertRaisesRegex(RuntimeError, "still blocking"): m.connect_fallback(self.a)
        self.assertFalse(m.is_up()); self.assertTrue(self.rules()); self.assertTrue(m.blocked())
        self.flow = True; m.connect_fallback(self.a); self.assertTrue(m.is_up())       # connecting stays free

    def test_reverse_mode_guards_the_listed_sites(self):
        self.setting(killswitch=True, bypass_mode="only", bypass_sites=["203.0.113.5"]); m.connect_fallback(self.a)
        cfg = json.loads((STATE / "rules").read_text())
        self.assertEqual((cfg["guard"], cfg["lock"], cfg["killswitch"], cfg["allow"]),
                         (["203.0.113.5"], True, False, []))

    def test_website_bypass_keeps_its_addresses_while_the_kill_switch_is_on(self):
        self.setting(killswitch=True, bypass_sites=["a.example"]); m.connect_fallback(self.a)
        self.dns = ["198.51.100.99"]; m.connect_fallback(self.b)
        self.assertEqual(json.loads((STATE / "rules").read_text())["allow"], ["198.51.100.7/32"])
        m.disconnect(); m.connect_fallback(self.a)
        self.assertEqual(json.loads((STATE / "rules").read_text())["allow"], ["198.51.100.99/32"])

    def test_service_username_is_never_on_a_command_line(self):
        m._write_private(m.CREDS, json.dumps({"user": "SVCUSER", "pass": "SVCPASS"}))
        with mock.patch.object(m, "ovpn_text", lambda *a: "client\n"):
            m.up_openvpn(self.a, "198.51.100.7", m.settings(), False)
        with mock.patch.object(Path, "exists", lambda self: True):
            m.up_ikev2(self.a, "198.51.100.7", m.settings())
        for secret in ("SVCUSER", "SVCPASS"):
            self.assertFalse([c for c in self.calls() if secret in " ".join(c)])
        typed = (STATE / "stdin").read_text()
        self.assertIn("set vpn.user-name SVCUSER\n", typed); self.assertIn("set vpn.data user=SVCUSER\n", typed)

    def test_username_that_was_not_saved_is_an_error(self):
        with mock.patch.object(m, "nm", lambda *a, **k: ""):
            with self.assertRaisesRegex(RuntimeError, "didn't save"):
                m.nm_set_private("x", "vpn.user-name", "u", "u")


class Upgrade(unittest.TestCase):
    """Settings from the older names move over; nothing is overwritten."""
    def home(self):
        h = Path(tempfile.mkdtemp(dir=TMP)); (h / ".config").mkdir(); return h

    def make(self, path, text, mode=0o600):
        path.parent.mkdir(parents=True, exist_ok=True); path.write_text(text); path.chmod(mode)

    def test_full_edition(self):
        h = self.home()
        cfg, cache, data = h / ".config/tidewire", h / ".cache/tidewire", h / ".local/share/tidewire"
        self.make(h / ".config/sshark-plus/private.key", "newer")
        self.make(h / ".config/sshark-plus/dedicated/a.conf", "A")
        self.make(h / ".config/sharkwg-plus/private.key", "oldest")
        self.make(h / ".config/sharkwg-plus/service.json", "svc")
        self.make(h / ".cache/sshark-plus/ping.json", "old ping")
        self.make(cache / "ping.json", "new ping")
        self.make(h / ".local/share/sshark-plus/history.jsonl", "H\n")
        self.make(h / ".local/share/sshark-plus/app/sshark_plus.py", "code")
        self.make(h / ".config/autostart/sshark-plus.desktop",
                  "Name=SShark Plus\nExec=/x/sshark-plus --minimized\nIcon=/x/sshark-plus/app/sshark.svg\n")
        with mock.patch.object(m, "CFG", cfg), mock.patch.object(m, "CACHE", cache), \
                mock.patch.object(m, "DATA", data), mock.patch.object(Path, "home", lambda: h):
            m.migrate(); self.assertFalse((h / ".config/autostart/sshark-plus.desktop").exists()); m.migrate()
        self.assertEqual((cfg / "private.key").read_text(), "newer")
        self.assertEqual((cfg / "private.key").stat().st_mode & 0o777, 0o600)
        self.assertEqual((cfg / "service.json").read_text(), "svc")
        self.assertEqual((cfg / "dedicated/a.conf").read_text(), "A")
        self.assertEqual((cache / "ping.json").read_text(), "new ping")
        self.assertEqual((h / ".cache/sshark-plus/ping.json").read_text(), "old ping")     # not overwritten, not lost
        self.assertEqual((data / "history.jsonl").read_text(), "H\n")
        self.assertTrue((h / ".local/share/sshark-plus/app/sshark_plus.py").exists())
        start = (h / ".config/autostart/tidewire.desktop").read_text()
        self.assertIn("/x/tidewire/app/tidewire.svg", start); self.assertNotIn("sshark", start.lower())

    def test_waits_for_a_running_older_version(self):
        run = Path(tempfile.mkdtemp(dir="/tmp")); self.addCleanup(shutil.rmtree, run, True)
        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(run)}), mock.patch.object(m, "NET", run):
            self.assertFalse(m.old_app_running())
            with socket.socket(socket.AF_UNIX) as s:
                s.bind(str(run / f"sshark-gui-{os.getuid()}")); s.listen()
                self.assertTrue(m.old_app_running())
            (run / f"sshark-gui-{os.getuid()}").unlink(); (run / "shkp").mkdir()
            self.assertTrue(m.old_app_running())


class Lite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("tidewire_lite", ROOT / "tidewire_lite.py")
        cls.lite = importlib.util.module_from_spec(spec); spec.loader.exec_module(cls.lite)
        assert str(cls.lite.CFG).startswith(str(TMP))

    def test_ipv6_goes_into_the_tunnel(self):
        lite = self.lite
        base = "[Interface]\nAddress = 10.14.0.2/16\nPrivateKey = k\n\n[Peer]\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n"
        out = lite.block_ipv6(base)
        self.assertIn(f"Address = 10.14.0.2/16, {lite.ADDRESS6}\n", out); self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0\n", out)
        self.assertEqual(lite.block_ipv6(out), out)
        with self.assertRaises(RuntimeError): lite.block_ipv6("[Interface]\n")
        seen, calls = [], []
        def nm(*a, **k):
            calls.append(a)
            if "import" in a: seen.append(Path(a[-1]).read_text())
            return ""
        with mock.patch.object(lite, "nm", nm), mock.patch.object(lite, "build_conf", lambda loc: base), \
                mock.patch.object(lite, "official_app_up", lambda: False):
            lite.connect({"id": "x"})
        self.assertIn("::/0", seen[0])
        self.assertFalse(any("ipv6.method" in a for a in calls))

    def test_upgrade_keeps_the_key_private(self):
        h = Path(tempfile.mkdtemp(dir=TMP)); old = h / ".config/sshark"; old.mkdir(parents=True)
        (old / "private.key").write_text("k"); (old / "private.key").chmod(0o600)
        with mock.patch.object(self.lite, "CFG", h / ".config/tidewire-lite"), \
                mock.patch.object(self.lite, "CACHE", h / ".cache/tidewire-lite"):
            self.lite.migrate()
        key = h / ".config/tidewire-lite/private.key"
        self.assertEqual((key.read_text(), key.stat().st_mode & 0o777), ("k", 0o600)); self.assertFalse(old.exists())


class Installer(unittest.TestCase):
    """install.sh in a throwaway home, with fake system programs and its own view of the network devices."""
    def setUp(self):
        if not can("-rnm", probe="mount -t sysfs s /sys"): self.skipTest("namespaces are not allowed here")
        if not importlib.util.find_spec("PySide6"): self.skipTest("PySide6 is not installed")
        shutil.rmtree(STATE, True); STATE.mkdir()
        self.h = Path(tempfile.mkdtemp(dir=TMP))
        for f, t in ((".config/sshark-plus/private.key", "KEY"), (".config/sshark-plus/config.json", "{}"),
                     (".local/share/sshark-plus/history.jsonl", ""), (".local/share/sshark-plus/app/sshark_plus.py", ""),
                     (".local/bin/sshark-plus", ""), (".local/share/applications/sshark-plus.desktop", ""),
                     (".config/sshark/private.key", "LITE"), (".local/share/sshark/sshark.py", "")):
            (self.h / f).parent.mkdir(parents=True, exist_ok=True); (self.h / f).write_text(t); (self.h / f).chmod(0o600)

    def install(self, script):
        env = {"HOME": str(self.h), "XDG_RUNTIME_DIR": str(self.h), "PATH": f"{BIN}:/usr/bin:/bin"}
        env["PATH"] = f"{BIN}:{Path(sys.executable).parent}:/usr/bin:/bin"
        return subprocess.run([UNSHARE, "-rnm", "sh", "-c", 'mount -t sysfs s /sys && exec sh "$0"', str(ROOT / script)],
                              env=env, capture_output=True, text=True, timeout=60)

    def test_upgrade(self):
        r = self.install("plus/install.sh"); self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        h = self.h
        self.assertEqual((h / ".config/tidewire/private.key").read_text(), "KEY")
        self.assertEqual((h / ".config/tidewire/private.key").stat().st_mode & 0o777, 0o600)
        self.assertTrue((h / ".local/share/tidewire/history.jsonl").exists())
        self.assertTrue((h / ".local/share/tidewire/app/tidewire-helper").exists())
        self.assertIn("tidewire.py", (h / ".local/bin/tidewire").read_text())
        for gone in (".config/sshark-plus", ".local/share/sshark-plus", ".local/bin/sshark-plus"):
            self.assertFalse((h / gone).exists(), gone)
        self.assertTrue((h / ".config/sshark/private.key").exists())                 # Lite is left alone
        r = self.install("install.sh"); self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((h / ".config/tidewire-lite/private.key").read_text(), "LITE")
        self.assertFalse((h / ".local/share/sshark").exists())

    def test_refuses_while_the_old_version_is_connected(self):
        (STATE / "cons.json").write_text(json.dumps({"shkp": True}))
        r = self.install("plus/install.sh")
        self.assertEqual(r.returncode, 1); self.assertIn("still connected", r.stdout)
        self.assertTrue((self.h / ".config/sshark-plus/private.key").exists())
        self.assertFalse((self.h / ".local/share/tidewire").exists())


class Helper(unittest.TestCase):
    def box(self, script, probe="nft add table inet probe && mount -t tmpfs t /run"):
        if not can("-rnm", probe=probe): self.skipTest("namespaces are not allowed here")
        r = subprocess.run([UNSHARE, "-rnm", "sh", "-c", "set -e\n" + script, "sh", sys.executable, str(HELPER_FILE)],
                           env={"PATH": SYSTEM_PATH}, capture_output=True, text=True, timeout=60, cwd=str(TMP))
        self.assertIn("PASSED", r.stdout, r.stdout + r.stderr)

    def test_policy(self):
        acts = {a.find("annotate[@key='org.freedesktop.policykit.exec.argv1']").text:
                a.findtext("defaults/allow_active") for a in ElementTree.parse(POLICY_FILE).getroot()}
        self.assertEqual(acts, {"admin": "auth_admin_keep", "apply": "yes", "status": "yes"})
        for a in ElementTree.parse(POLICY_FILE).getroot():
            self.assertEqual((a.findtext("defaults/allow_any"), a.findtext("defaults/allow_inactive")),
                             ("auth_admin", "auth_admin"))

    def test_only_a_password_can_weaken(self):
        self.box(r"""
        mount -t tmpfs t /run
        H="$1 -I $2"
        refused() { rc=0; $H apply "$1" >/dev/null 2>&1 || rc=$?; [ $rc = 3 ] || { echo "allowed: $1 ($rc)"; exit 1; }; }
        ks='"killswitch": true, "block_ipv6": true'
        nft add table inet sshark
        $H apply "{$ks, \"endpoints\": [\"198.51.100.7\"]}"
        nft list table inet sshark >/dev/null        # apply leaves the older names' rules alone
        refused '{}'
        refused '{"block_ipv6": true}'
        refused "{$ks, \"allow_lan\": true}"
        refused "{$ks, \"allow_icmp\": true}"
        refused "{$ks, \"allow\": [\"0.0.0.0/0\"]}"
        refused "{$ks, \"bypass_apps\": true}"
        ! $H off 2>/dev/null; ! $H fw '{}' 2>/dev/null
        ! $H apply "{$ks, \"endpoints\": [\"0.0.0.0/0\"]}" 2>/dev/null
        ! $H apply "{$ks, \"allow\": [\"x; drop\"]}" 2>/dev/null
        nft list chain inet tidewire ks_out | grep -q 'counter packets'
        nft list chain inet tidewire ks_fwd | grep -q 'counter packets'
        ! nft list ruleset | grep -q '1\.1\.1\.1'
        $H apply "{$ks, \"endpoints\": [\"198.51.100.8\"]}"                     # another server: free
        $H apply "{$ks, \"invisible_lan\": true}"                                # stronger: free
        refused "{$ks}"
        $H admin apply "{$ks, \"allow\": [\"198.51.100.20\"]}"
        $H apply "{$ks}"; $H apply "{$ks, \"allow\": [\"198.51.100.20\"]}"       # already accepted once
        $H admin apply '{"block_ipv6": true}'
        ip link add tdw type dummy 2>/dev/null || ip link add tdw type bridge
        refused '{}'                                                             # IPv6 while the tunnel is there
        ip link del tdw; $H apply '{}'; ! nft list table inet tidewire 2>/dev/null
        nft add table inet tidewire; refused '{}'                                # rules nobody recorded
        $H admin off; $H apply "{$ks}"; $H status | grep -q ks_out; echo PASSED
        """)

    def test_rules_stop_real_packets(self):
        probe = "mount -t tmpfs t /run && ip link add x type wireguard && ip netns add y && setpriv --reuid 1000 --regid 1000 --clear-groups true"
        if not (shutil.which("wg", path=SYSTEM_PATH) and can("-rnmpf", "--map-auto", "--kill-child", probe=probe)):
            self.skipTest("needs WireGuard and namespaces with more than one user")
        r = subprocess.run([UNSHARE, "-rnmpf", "--map-auto", "--kill-child", "sh", str(ROOT / "tests" / "killswitch_box.sh"),
                            sys.executable, str(HELPER_FILE)], env={"PATH": SYSTEM_PATH}, capture_output=True,
                           text=True, timeout=90)
        self.assertIn("PASSED", r.stdout, r.stdout + r.stderr)

    def test_browser_policies(self):
        self.box(r"""
        mount -t tmpfs t /etc; P=policies/managed/tidewire-location.json; H="$1 -I $2"
        ! $H location brave 2>/dev/null; ! $H admin location ../x 2>/dev/null; ! $H admin location brave x 2>/dev/null; [ -z "$(ls /etc)" ]
        $H admin location brave edge; for d in brave opt/edge; do
            [ "$(cat /etc/$d/$P)" = '{"DefaultGeolocationSetting": 2}' ]; [ "$(stat -c %a /etc/$d/$P)" = 644 ]; done
        echo x > /etc/brave/policies/managed/other.json
        $H admin location chromium; [ -e /etc/chromium/$P ]; [ -e /etc/chromium-browser/$P ]; [ ! -e /etc/opt/edge/$P ]
        [ "$(ls /etc/brave/policies/managed)" = other.json ]; $H admin location; [ ! -e /etc/chromium/$P ]; $H admin location; echo PASSED
        """, probe="mount -t tmpfs t /etc")

    def test_the_helper_and_the_app_list_the_same_browsers(self):
        self.assertIn(str(m.POLICY_DIRS).replace("'", '"').replace(" ", ""), HELPER_FILE.read_text().replace(" ", "").replace("\n", ""))

    def install_box(self, script):
        """The exact script "Install root helper" runs, with empty folders over the system ones."""
        files = [str(HELPER_FILE), str(POLICY_FILE)]
        setup = """
        mount -t tmpfs t /run; mount -t tmpfs t /usr/local; mount -t tmpfs t /usr/share/polkit-1/actions
        L=/usr/local/libexec; A=/usr/share/polkit-1/actions; mkdir -p $L
        for f in $L/sshark-helper $L/sharkwg-helper $A/io.github.sshark.helper.policy; do echo old > $f; done
        nft add table inet sshark; nft add table ip sharkwg_nat
        """
        q = shlex.quote
        args = " ".join(q(x) for x in (m.INSTALL_SCRIPT, "tidewire-install", *files))
        self.box(setup + f"A1={q(m.HELPER_SHA256)}; A2={q(m.POLICY_SHA256)}; I() {{ /bin/sh -c {args} \"$@\"; }}\n" + script,
                 probe="nft add table inet probe && mount -t tmpfs t /usr/local && mount -t tmpfs t /usr/share/polkit-1/actions")

    def test_fingerprints_match_the_files(self):
        for f, h in ((HELPER_FILE, m.HELPER_SHA256), (POLICY_FILE, m.POLICY_SHA256)):
            self.assertEqual(hashlib.sha256(f.read_bytes()).hexdigest(), h, f"update the fingerprint of {f.name}")
            self.assertIn(f"{h}  {f.name}", (ROOT / "RELEASE_NOTES.md").read_text())
        cmd = m.install_command()
        self.assertEqual((cmd[:4], cmd[-2:]), (["pkexec", "/bin/sh", "-c", m.INSTALL_SCRIPT],
                                                [m.HELPER_SHA256, m.POLICY_SHA256]))

    def test_install(self):
        self.install_box(r"""
        I "$A1" "$A2"
        cmp $L/tidewire-helper "$2"; [ "$(stat -c %a $L/tidewire-helper)" = 755 ]
        [ "$(stat -c %a $A/io.github.akiq1776.tidewire.helper.policy)" = 644 ]
        [ "$(ls $L)" = tidewire-helper ]; [ "$(ls $A)" = io.github.akiq1776.tidewire.helper.policy ]
        [ -z "$(nft list tables | grep -v probe)" ]; [ -z "$(ls /run | grep tidewire-install)" ]
        ! $1 -I $L/tidewire-helper install $A/io.github.akiq1776.tidewire.helper.policy 2>/dev/null
        echo PASSED
        """)

    def test_changed_files_are_not_installed(self):
        zero = "0" * 64
        self.install_box(f"""
        ! I {zero} "$A2" 2>/dev/null; ! I "$A1" {zero} 2>/dev/null
        [ ! -e $L/tidewire-helper ]; [ -e $L/sshark-helper ]; nft list table inet sshark >/dev/null
        [ -z "$(ls /run | grep tidewire-install)" ]; echo PASSED
        """)


if __name__ == "__main__":
    unittest.main()
