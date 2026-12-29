# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for SShark Plus. Run: python3 -m unittest discover -s tests -v

Nothing here can touch the real network, NetworkManager or firewall: the app runs in a throwaway home,
PATH holds only the fake programs below, and sockets and web requests are replaced. The root helper is
tested inside its own network namespace (skipped where that isn't allowed).
"""
import base64, importlib.util, io, json, os, shutil, socket, subprocess, sys, tempfile, threading, time, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="sshark-test-"))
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
    elif "show" in a:
        for n, up in c.items():
            if up or "--active" not in a: print(n)
    elif "import" in a: c[Path(a[-1]).stem] = False; cons(c)
    elif "add" in a: c[a[a.index("con-name") + 1]] = False; cons(c)
    elif "up" in a:
        n = a[a.index("up") + 1]
        if (S / ("fail-" + n)).exists(): sys.exit("activation failed")
        c[n] = True; cons(c)
    elif "down" in a:
        if a[-1] in c: c[a[-1]] = False; cons(c)
    elif "delete" in a: c.pop(a[-1], None); cons(c)
elif name == "pkexec":
    r = S / "rules"
    if a[1] == "fw": r.write_text(a[2]); print("ok")
    elif a[1] == "off": r.unlink(missing_ok=True); print("ok")
    elif a[1] == "status": print("table inet sshark {}" if r.exists() else "")
elif name == "pkill":
    for p in (S / "net").glob("surfshark*"): p.rmdir()
elif name == "systemctl" and "is-active" in a: sys.exit(3)
"""


def load():
    env = {"HOME": str(TMP / "home"), "XDG_RUNTIME_DIR": str(TMP / "run"), "PATH": str(BIN), "SSHARK_TEST": "1",
           "QT_QPA_PLATFORM": "offscreen", "LANG": "C.UTF-8"}
    for d in (BIN, STATE / "net", TMP / "home", TMP / "run"): d.mkdir(parents=True, exist_ok=True)
    for n in ("nmcli", "pkexec", "pkill", "ping", "curl", "systemctl", "systemd-run", "notify-send"):
        (BIN / n).write_text(FAKE % (sys.executable, str(STATE))); (BIN / n).chmod(0o755)
    os.environ.update(env)
    for k in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"): os.environ.pop(k, None)
    spec = importlib.util.spec_from_file_location("sshark_plus", ROOT / "plus" / "sshark_plus.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    assert str(m.CFG).startswith(str(TMP)), "the tests must not see the real settings"
    return m


m = load()
REAL_NAMES_WORK, REAL_GET = m.names_work, m._get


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
        for target, name, new in ((m, "HELPER", str(self.helper)), (m, "OLD_HELPER", str(TMP / "none")),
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
        fw = next(i for i, x in enumerate(c) if x[0] == "pkexec" and "fw" in x)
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
        (STATE / "rules").write_text("x")                  # rules without a flag or a session: left over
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


class Window(Base):
    def test_window(self):
        try: from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton, QScrollArea
        except ImportError: self.skipTest("PySide6 is not installed")
        got = {}
        def fake_exec(*_):
            app = QApplication.instance()
            w = next(x for x in app.topLevelWidgets() if x.windowTitle() == "SShark Plus" and hasattr(x, "stack")); got["w"] = w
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
            w.user_down = False; poll(); self.assertTrue(w.connected)
            (STATE / "cons.json").write_text("{}"); poll(up=False, ok=False, rtt=None)
            spin(lambda: (m.session() or {}).get("drop")); w.refresh_home()
            self.assertIn("by itself", m.session()["drop"]); self.assertTrue(w.unblockbtn.isVisibleTo(w))
            w.unblock(); spin(lambda: not w.busy); self.assertFalse(self.rules()); self.assertFalse(w.unblockbtn.isVisibleTo(w))
            w.fill_stats(); self.assertIn("by itself", w.stats_lbl.text())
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


class Helper(unittest.TestCase):
    def test_rules_in_a_private_namespace(self):
        if not (UNSHARE and NFT): self.skipTest("unshare or nft missing")
        env = {"PATH": f"{Path(NFT).parent}:/usr/bin:/bin:/usr/sbin"}
        if subprocess.run([UNSHARE, "-rn", NFT, "add", "table", "inet", "probe"], env=env, capture_output=True).returncode:
            self.skipTest("network namespaces are not allowed here")
        script = r"""
        H="$1 -I $2"; set -e
        nft add table inet sharkwg; $H status | grep -q 'table inet sharkwg'
        $H fw '{"killswitch": true, "allow": ["198.51.100.7/32"]}'
        nft list ruleset | grep -q 'counter packets'; ! nft list table inet sharkwg 2>/dev/null
        $H fw '{"killswitch": true, "invisible_lan": true}'; test "$(nft list tables | wc -l)" = 2
        ! nft list ruleset | grep -q ipv6_guard
        $H fw '{"block_ipv6": true}'; nft list chain inet sshark ipv6_guard | grep -q reject
        ! $H install-ikev2 2>/dev/null
        $H fw '{"killswitch": true, "invisible_lan": true}'
        ! $H fw '{"allow": ["x; drop"]}' 2>/dev/null; nft list ruleset | grep -q lan_in
        $H off; test -z "$(nft list ruleset)"; echo PASSED
        """
        r = subprocess.run([UNSHARE, "-rn", "sh", "-c", script, "sh", sys.executable, str(ROOT / "plus" / "sshark-helper")],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertIn("PASSED", r.stdout, r.stderr)


if __name__ == "__main__":
    unittest.main()
