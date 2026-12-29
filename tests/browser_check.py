# SPDX-License-Identifier: GPL-3.0-or-later
"""Browser location in the real browsers: python3 tests/browser_check.py [--net] [folder of unpacked packages]

Headless, with throwaway profiles in a throwaway home: your own browsers, settings and policies are not touched.
The folder may hold browsers that aren't installed: one unpacked .deb or .rpm per subfolder.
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


def visit(browser, home, policies, url, done=lambda: Site.got is not None):
    """Open the page the way Tidewire makes the browser start and return what the page saw."""
    Site.got = None; prof = home / "profiles" / browser; flat = browser in m.FLATPAKS
    if flat:                                            # the zone comes from the override file, checked on its own
        zone = re.search("^TZ=(.*)$", (home / ".local/share/flatpak/overrides" / browser).read_text(), re.M)[1]
        cmd = ["flatpak", "run", f"--env=TZ={zone}", f"--filesystem={home}", browser]
        os.environ["HOME"] = str(REAL_HOME); os.environ["XDG_RUNTIME_DIR"] = REAL_RUN
    else:
        name = next(iter(m.programs(browser))); text = (home / ".local/bin" / name).read_text(); assert m.OURS in text
        cmd = [str(home / ".local/bin" / name)]
    if m.BROWSERS[browser]["profiles"]: cmd += ["--headless", "--no-remote", "--profile", str(FIREFOX[browser]), url]
    else: cmd += ["--headless=new", "--no-first-run", "--disable-gpu", "--no-default-browser-check", "--remote-debugging-port=0",
                  f"--user-data-dir={prof}", "about:blank"]          # some open a welcome page first, so the test opens its own tab
    box = [] if flat else ["bwrap", "--dev-bind", "/", "/", "--overlay-src", "/etc", "--overlay-src", str(policies), "--tmp-overlay", "/etc",
                           "--die-with-parent", "--unshare-pid", "--proc", "/proc"]
    p = subprocess.Popen([*box, *cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    os.environ["HOME"] = str(home); os.environ["XDG_RUNTIME_DIR"] = str(home / "run")
    end = time.time() + 75; port = prof / "DevToolsActivePort"; opened = bool(m.BROWSERS[browser]["profiles"])
    while not done() and p.poll() is None and time.time() < end:
        time.sleep(0.2)
        if not opened and port.exists() and port.read_text().strip():
            req = urllib.request.Request(f"http://127.0.0.1:{port.read_text().split()[0]}/json/new?{url}", method="PUT")
            try: urllib.request.urlopen(req, timeout=5).close(); opened = True
            except OSError: pass
    seen = (browser in m.running_browsers(), m.outdated(browser))
    try: os.killpg(p.pid, signal.SIGTERM)
    except OSError: pass
    p.wait()
    if Site.got: Site.got["seen"] = seen
    return Site.got


home = Path(tempfile.mkdtemp(prefix="tidewire-browsers-"))
REAL_HOME, REAL_RUN = Path.home(), os.environ.get("XDG_RUNTIME_DIR", "")
try:
    extra = next((Path(a).resolve() for a in sys.argv[1:] if not a.startswith("-")), None)
    real_path = os.environ["PATH"]; own = Path.home() / ".local/bin"
    clusters = Path.home() / ".cache/tidewire/clusters.json"
    os.environ["PATH"] = os.pathsep.join([str(home / ".local/bin"), str(home / "extra")] + [d for d in real_path.split(":") if d != str(own)])
    for k in [k for k in os.environ if k.startswith(("XDG_", "WAYLAND", "DISPLAY", "TZ", "PYTHON"))]: del os.environ[k]
    (home / "run").mkdir(mode=0o700); (home / "extra").mkdir()
    os.environ.update(HOME=str(home), XDG_RUNTIME_DIR=str(home / "run"), TIDEWIRE_TEST="1")
    m = load("tidewire", ROOT / "plus/tidewire.py")
    m.FLATPAK_DIRS[1] = REAL_HOME / ".local/share/flatpak"
    for pkg in sorted(extra.iterdir()) if extra else ():        # each program, under the name its package gives it
        for link in (pkg / "usr/bin").glob("*"):
            target = pkg / str(os.readlink(link)).lstrip("/") if link.is_symlink() else link
            for b, x in m.BROWSERS.items():
                big = next((f for f in pkg.rglob("*") if x["exe"] and re.search(x["exe"] + "$", str(f)) and f.is_file() and f.stat().st_size > 5e7), None)
                if link.name in x["programs"] and big and not shutil.which(link.name):
                    f = home / "extra" / link.name; f.write_text(f'#!/bin/sh\nexec "{big}" "$@"\n'); f.chmod(0o755)
    for d in (m.CFG, m.CACHE, m.DATA): d.mkdir(parents=True, exist_ok=True)
    m.notify = lambda *a: None
    shutil.copy(clusters, m.CACHE / "clusters.json")
    already = m.running_browsers()                      # your own open browsers would be mistaken for the test's
    has = m.installed_browsers(); print("Browsers:", ", ".join(has))
    st = m.settings(); st.update(match_location=True, match_browsers=has); m.save_settings(st)
    FIREFOX = {}
    for b in has:
        if not m.BROWSERS[b]["profiles"]: continue
        FIREFOX[b] = f = home / m.BROWSERS[b]["profiles"][0] / "test"; f.mkdir(parents=True); (f / "prefs.js").write_text("")
        (f / "user.js").write_text('user_pref("geo.prompt.testing", true);\nuser_pref("geo.prompt.testing.allow", true);\n')
    after = home / "after"
    for dirs in m.POLICY_DIRS.values():                 # next to the policies this PC already has
        for d in dirs:
            f = after / d / "policies/managed/tidewire-location.json"; f.parent.mkdir(parents=True); f.write_text('{"DefaultGeolocationSetting": 2}\n')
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
    for city, tz in (("Tokyo", "Asia/Tokyo"), ("Seattle", "America/Los_Angeles"))[:1 if NET else 2]:
        loc = m.find(locs, city); m.match_location(loc)
        for b in has:
            x = m.BROWSERS[b]; got = visit(b, home, after, url); print(f"{x['name']}, server in {city}")
            if not got: check("page answered", False); continue
            if b == "librewolf": check("time zone hidden by LibreWolf itself", got["tz"] in ("UTC", "Atlantic/Reykjavik"))
            else: check(f"time zone {tz}", got["tz"] == tz)
            if b not in already: check("recognised while open, and up to date", got["seen"] == (True, False))
            if x["profiles"]:
                g = got["geo"] if isinstance(got["geo"], dict) else {}
                check("reports the server's position", abs(g.get("lat", 999) - loc["lat"]) < 0.01 and abs(g.get("lon", 999) - loc["lon"]) < 0.01)
            elif x["policy"]: check("location blocked", got["permission"] == "denied" and got["geo"] == {"error": 1})
            else: print("   location not covered; a website gets:", got["permission"])
            answer = []; stop = threading.Event()             # the app's own "Test" button, in the real browser
            def opener(b, address): threading.Thread(target=visit, args=(b, home, after, address, stop.is_set)).start()
            try: answer = m.test_browser(b, opener, 40)
            except RuntimeError as e: answer = (False, str(e))
            stop.set(); time.sleep(1); right = answer[0] if x["profiles"] or x["policy"] else "✓ Time zone" in answer[1]
            check("the app's test: " + answer[1].replace("\n", " "), right)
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
