# SPDX-License-Identifier: GPL-3.0-or-later
"""Location match in the real, installed browsers: python3 tests/browser_check.py [--net]

Headless, with throwaway profiles in a throwaway home: your own browsers, settings and policies are not touched.
--net also checks for leaks over the internet, and only runs while a Tidewire tunnel is up. It compares addresses
and never prints one.
"""
import http.server, importlib.util, json, os, re, shutil, signal, subprocess, sys, tempfile, threading, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NET = "--net" in sys.argv
PAGE = """<!doctype html><title>check</title><script>
const late = (p, ms, v) => Promise.race([p, new Promise(r => setTimeout(() => r(v), ms))]);
(async () => {
  const out = {tz: Intl.DateTimeFormat().resolvedOptions().timeZone, clock: new Date(2027, 0, 1).getTimezoneOffset()};
  out.permission = (await navigator.permissions.query({name: "geolocation"})).state;
  out.geo = await late(new Promise(r => navigator.geolocation.getCurrentPosition(
      p => r({lat: p.coords.latitude, lon: p.coords.longitude}), e => r({error: e.code}), {timeout: 15000})), 16000, "no answer");
  if (NETWORK) {
    out.ice = [];
    const c = new RTCPeerConnection({iceServers: [{urls: "stun:stun.l.google.com:19302"}, {urls: "stun:stun.cloudflare.com:3478"}]});
    c.createDataChannel("x"); c.onicecandidate = e => e.candidate && out.ice.push(e.candidate.candidate);
    await c.setLocalDescription(await c.createOffer()); await new Promise(r => setTimeout(r, 7000));
    out.ip = await late(fetch("https://api.ipify.org?format=json").then(r => r.json()).then(j => j.ip).catch(() => null), 10000, null);
    const id = [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, "0")).join("");
    out.dns = await late(fetch(`https://${id}.edns.ip-api.com/json`).then(r => r.json()).then(j => j.dns).catch(() => null), 10000, null);
  }
  await fetch("/result", {method: "POST", body: JSON.stringify(out)});
})();
</script>""".replace("NETWORK", "true" if NET else "false")


class Site(http.server.BaseHTTPRequestHandler):
    got = None
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(PAGE.encode())
    def do_POST(self):
        Site.got = json.loads(self.rfile.read(int(self.headers["Content-Length"]))); self.send_response(204); self.end_headers()
    def log_message(self, *a): pass


def load(name, path):
    from importlib.machinery import SourceFileLoader
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, SourceFileLoader(name, str(path))))
    sys.dont_write_bytecode = True; mod.__spec__.loader.exec_module(mod); return mod


def visit(browser, home, policies, url):
    """Open the page with the start script Tidewire wrote and return what the page saw."""
    Site.got = None; prof = home / "profiles" / browser
    script = str(home / ".local" / "bin" / browser)
    if browser == "firefox": cmd = [script, "--headless", "--no-remote", "--profile", str(FIREFOX), url]
    else: cmd = [script, "--headless=new", "--no-first-run", "--disable-gpu", f"--user-data-dir={prof}", url]
    if browser == "brave-origin": cmd.insert(1, "--remote-debugging-port=0")   # a new profile opens a welcome page instead
    p = subprocess.Popen(["bwrap", "--dev-bind", "/", "/", "--ro-bind", str(policies), "/etc/brave/policies/managed",
                          "--die-with-parent", "--unshare-pid", "--proc", "/proc", *cmd], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    end = time.time() + 75
    port = prof / "DevToolsActivePort"; opened = browser != "brave-origin"
    while Site.got is None and p.poll() is None and time.time() < end:
        time.sleep(0.2)
        if not opened and port.exists() and port.read_text().strip():
            req = urllib.request.Request(f"http://127.0.0.1:{port.read_text().split()[0]}/json/new?{url}", method="PUT")
            try: urllib.request.urlopen(req, timeout=5).close(); opened = True
            except OSError: pass
    try: os.killpg(p.pid, signal.SIGTERM)
    except OSError: pass
    p.wait(); return Site.got


home = Path(tempfile.mkdtemp(prefix="tidewire-browsers-"))
try:
    real_path = os.environ["PATH"]; own = Path.home() / ".local/bin"
    clusters = Path.home() / ".cache/tidewire/clusters.json"
    os.environ["PATH"] = os.pathsep.join([str(home / ".local/bin")] + [d for d in real_path.split(":") if d != str(own)])
    for k in [k for k in os.environ if k.startswith(("XDG_", "DBUS_", "WAYLAND", "DISPLAY", "TZ", "PYTHON"))]: del os.environ[k]
    (home / "run").mkdir(mode=0o700)
    os.environ.update(HOME=str(home), XDG_RUNTIME_DIR=str(home / "run"), TIDEWIRE_TEST="1")
    m = load("tidewire", ROOT / "plus/tidewire.py"); h = load("tidewire_helper", ROOT / "plus/tidewire-helper")
    for d in (m.CFG, m.CACHE, m.DATA): d.mkdir(parents=True, exist_ok=True)
    m.notify = lambda *a: None
    shutil.copy(clusters, m.CACHE / "clusters.json")
    st = m.settings(); st["match_location"] = True; m.save_settings(st)
    FIREFOX = home / ".config/mozilla/firefox/test"; FIREFOX.mkdir(parents=True); (FIREFOX / "prefs.js").write_text("")
    (FIREFOX / "user.js").write_text('user_pref("geo.prompt.testing", true);\nuser_pref("geo.prompt.testing.allow", true);\n')
    before, after = home / "before", home / "after"
    shutil.copytree("/etc/brave/policies/managed", before, ignore=shutil.ignore_patterns("tidewire*"))
    shutil.copytree(before, after); h.BRAVE_POLICY = str(after / "tidewire-location.json"); h.location(True)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site); threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://localhost:{srv.server_port}/"
    if NET:
        up = subprocess.run(["nmcli", "-t", "-f", "NAME", "connection", "show", "--active"], capture_output=True, text=True).stdout.split()
        route = subprocess.run(["ip", "route", "get", "1.1.1.1"], capture_output=True, text=True).stdout
        if not any(x.startswith("tdw") for x in up) or " dev tdw" not in route: sys.exit("No Tidewire tunnel: network checks not run")
        vpn = m.public_ip()
        if not vpn or not vpn.get("secured"): sys.exit("Surfshark doesn't confirm the VPN: network checks not run")
    locs = m.fetch_locations(cached=True); bad = 0
    def check(name, ok):
        global bad
        bad += not ok; print("  ", "ok  " if ok else "FAIL", name)
    if not NET:
        got = visit("brave", home, before, url) if m.match_location(m.find(locs, "Tokyo")) is None else None
        print("Brave without our policy asks for permission:", got and got["permission"])
    for city, tz in (("Tokyo", "Asia/Tokyo"), ("Seattle", "America/Los_Angeles"))[:1 if NET else 2]:
        loc = m.find(locs, city); m.match_location(loc)
        for b in m.installed_browsers():
            got = visit(b, home, after, url); print(f"{b}, server in {city}")
            if not got: check("page answered", False); continue
            check(f"time zone {tz}", got["tz"] == tz)
            if b == "firefox":
                g = got["geo"] if isinstance(got["geo"], dict) else {}
                check("reports the server's position", abs(g.get("lat", 999) - loc["lat"]) < 0.01 and abs(g.get("lon", 999) - loc["lon"]) < 0.01)
            else: check("location blocked", got["permission"] == "denied" and got["geo"] == {"error": 1})
            if NET:
                check("website sees the VPN address", got["ip"] == vpn["ip"])
                ice = [c for c in got["ice"] if c]            # Firefox ends the list with an empty one
                kinds = ", ".join(sorted({c.split()[7] for c in ice})) or "none"
                seen = {a for c in ice for a in (c.split()[4], *re.findall(r"raddr (\S+)", c))}
                outside = {a for a in seen if not a.endswith(".local") and a not in (vpn["ip"], "0.0.0.0", "::", "10.14.0.2")}
                check(f"WebRTC shows no other address (kinds: {kinds})", not outside)
                owner = (got["dns"] or {}).get("geo", "")
                known = next((k for k in ("Surfshark", "Mullvad", "31173", "AdGuard", "Cloudflare", "Quad9", "Datacamp", "M247", "Google") if k.lower() in owner.lower()), None)
                print("   DNS resolver:", known or ("no answer" if not got["dns"] else "NOT RECOGNISED (name hidden)"))
    print("PASSED" if not bad else f"{bad} FAILED"); sys.exit(bool(bad))
finally:
    shutil.rmtree(home, ignore_errors=True)
