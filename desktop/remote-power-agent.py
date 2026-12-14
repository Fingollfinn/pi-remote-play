#!/usr/bin/env python3
"""Tiny power agent: lets the Pi check status, read metrics and request shutdown.
Accepts only requests from ALLOWED_IPS carrying the shared token."""
import glob, hmac, http.server, ipaddress, json, os, re, shutil, subprocess, threading, time, urllib.parse

PORT = 47900
PI_LAN_IP, PI_TS_IP = os.environ["PI_LAN_IP"], os.environ["PI_TS_IP"]  # the Pi (LAN, Tailscale)
ALLOWED_IPS = {PI_LAN_IP, PI_TS_IP}
TOKEN = open(os.path.expanduser("~/.config/remote-power/token")).read().strip()

RAPL = "/sys/class/powercap/intel-rapl:0/"  # CPU package; readable via 71-cpu-power-readable.rules

def read_int(path):
    try:
        with open(path) as f: return int(f.read())
    except (OSError, ValueError, TypeError): return None

def hwmon(name):
    """hwmon numbers change between boots, so look the chip up by name."""
    for d in glob.glob("/sys/class/hwmon/hwmon*"):
        try:
            with open(d + "/name") as f:
                if f.read().strip() == name: return d
        except OSError: pass
    return "/nonexistent"

def scaled(v, div): return None if v is None else round(v / div, 1)

def cpu_times():
    with open("/proc/stat") as f: t = [int(x) for x in f.readline().split()[1:9]]
    return sum(t), t[3] + t[4]  # total, idle + iowait

def metrics():
    """Any sensor that can't be read is reported as null."""
    e0, t0, (tot0, idle0) = read_int(RAPL + "energy_uj"), time.monotonic(), cpu_times()
    time.sleep(0.5)  # CPU watts and load are averages over this window
    e1, t1, (tot1, idle1) = read_int(RAPL + "energy_uj"), time.monotonic(), cpu_times()
    watts = None
    if e0 is not None and e1 is not None:
        d = e1 - e0
        if d < 0: d += read_int(RAPL + "max_energy_range_uj") or 0  # counter wrapped
        if d >= 0: watts = round(d / 1e6 / (t1 - t0), 1)
    load = round(100 * (1 - (idle1 - idle0) / (tot1 - tot0))) if tot1 > tot0 else None
    cpu, gpu = hwmon("k10temp"), hwmon("amdgpu")
    return {
        "cpu": {"temp": scaled(read_int(cpu + "/temp1_input"), 1000), "watts": watts, "load": load},
        "gpu": {"temp": scaled(read_int(gpu + "/temp1_input"), 1000),
                "hotspot": scaled(read_int(gpu + "/temp2_input"), 1000),
                "watts": scaled(read_int(gpu + "/power1_average"), 1e6),
                "load": read_int(gpu + "/device/gpu_busy_percent")},
    }

# --- display / Steam control (Hyprland session) ---
NATIVE = "3440x1440@120"
MODES = {"native": NATIVE, "1440p": "2560x1440@120", "1080p": "1920x1080@120", "720p": "1280x720@100"}

def hypr_env():
    """The agent can start before Hyprland, so find the live instance each time."""
    run = f"/run/user/{os.getuid()}/hypr"
    sigs = sorted(glob.glob(run + "/*/.socket.sock"), key=os.path.getmtime, reverse=True)
    if not sigs: raise RuntimeError("Hyprland is not running (no session open?)")
    return dict(os.environ, HYPRLAND_INSTANCE_SIGNATURE=os.path.basename(os.path.dirname(sigs[0])))

def hyprctl(*args):
    r = subprocess.run(["hyprctl", *args], env=hypr_env(), capture_output=True, text=True, timeout=10)
    if r.returncode: raise RuntimeError(r.stderr.strip() or r.stdout.strip())
    return r.stdout

def physical_monitor():
    """The real screen, not the HEADLESS-* output used for Sunshine."""
    mons = [m for m in json.loads(hyprctl("monitors", "-j")) if not m["name"].startswith("HEADLESS-")]
    if not mons: raise RuntimeError("no physical monitor found")
    return mons[0]

def display_state():
    m = physical_monitor()
    cur = f'{m["width"]}x{m["height"]}@{round(m["refreshRate"])}'
    preset = next((k for k, v in MODES.items() if v == cur), None)
    return {"output": m["name"], "mode": cur, "preset": preset, "native": cur == NATIVE}

def set_mode(preset):
    mode = MODES[preset]  # KeyError -> caller replies 400
    out = physical_monitor()["name"]
    res = hyprctl("eval", f'hl.monitor({{output="{out}", mode="{mode}", position="0x0", scale=1}})')
    if res.strip() != "ok": raise RuntimeError(res.strip())
    time.sleep(1.5)  # let the mode settle before reading it back
    st = display_state()
    if st["mode"] != mode: raise RuntimeError(f"asked {mode}, screen is {st['mode']}")
    return st

def restore_native():
    """Called before shutdown/reboot. Never blocks the power action."""
    try:
        st = display_state()
        return "already native" if st["native"] else "restored " + set_mode("native")["mode"]
    except Exception as e:
        return f"restore skipped: {e}"

# /unlock carries a password: accept it only from PI_TS_IP (over Tailscale)

def qs_ipc(*args):
    r = subprocess.run(["qs", "-c", "ii", "ipc", "call", "lock", *args],
                       capture_output=True, text=True, timeout=10)
    if r.returncode: raise RuntimeError((r.stderr or r.stdout).strip()[-200:])
    return r.stdout.strip()

def steam_running():
    return subprocess.run(["pgrep", "-x", "steam"], capture_output=True).returncode == 0

def session_state():
    try: locked = qs_ipc("isLocked") == "true"
    except Exception: locked = None  # Quickshell not running (no session yet)
    return {"steam": steam_running(), "locked": locked}

def unlock(password):
    """Hands the password to the lock screen's own PAM check, then waits for the result."""
    res = qs_ipc("unlock", password)
    if res == "not-locked": return {"ok": True, "msg": "already unlocked"}
    if res != "started": return {"ok": False, "msg": res}
    for _ in range(30):
        time.sleep(0.25)
        if qs_ipc("isLocked") == "false": return {"ok": True, "msg": "unlocked"}
    return {"ok": False, "msg": "wrong password"}

def steam_streaming():
    r = subprocess.run(["pactl", "list", "short", "sinks"], capture_output=True, text=True, timeout=5)
    return "steam-streaming-playback" in r.stdout  # Steam creates this sink only during a stream

SUNSHINE_LOG = os.path.expanduser("~/.config/sunshine/sunshine.log")

def moonlight_streaming():
    """Last CLIENT CONNECTED/DISCONNECTED line in Sunshine's log (it starts a fresh log at each start)."""
    try:
        with open(SUNSHINE_LOG, "rb") as f:
            f.seek(0, 2); f.seek(max(0, f.tell() - 262144))
            tail = f.read().decode(errors="replace")
    except OSError:
        return False
    return tail.rfind("CLIENT CONNECTED") > tail.rfind("CLIENT DISCONNECTED")

def any_streaming():
    return steam_streaming() or moonlight_streaming()

def stream_watcher(grace=120):
    """When every stream (Steam Remote Play or Moonlight) has ended and stayed ended for
    `grace` s, go back to native. 2 min leaves time to pick a game and reconnect."""
    was, ended_at = False, None
    while True:
        time.sleep(3)
        try: now = any_streaming()
        except Exception: continue
        if now: was, ended_at = True, None; continue
        if not was: continue
        ended_at = ended_at or time.monotonic()
        if time.monotonic() - ended_at < grace: continue
        was, ended_at = False, None
        print("stream ended:", restore_native(), flush=True)  # -> journalctl --user -u remote-power-agent

def launch_steam():
    # Started through Hyprland so it gets the full graphical session environment.
    if steam_running(): return "already running"
    return hyprctl("eval", 'hl.exec_cmd("steam -pipewire")').strip()

# --- health checks (read-only), shown in the page's "Diagnostic" section ---
# status: ok / warn / bad count toward the page's dot; info never does.
def chk(group, label, status, detail="", hint=""):
    return {"group": group, "label": label, "status": status, "detail": detail, "hint": hint}

def run(cmd, timeout=5, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)

def health_session():
    out = []
    try:
        hyprctl("version"); out.append(chk("session", "Hyprland", "ok", "session ouverte"))
    except Exception as e:
        out.append(chk("session", "Hyprland", "bad", str(e), "Pas de session graphique : redémarre le PC."))
        return out
    n = len(run(["pgrep", "-f", "^qs -c ii$"]).stdout.split())
    crashed = run(["pgrep", "-f", "^/usr/bin/quickshell( |$)"]).returncode == 0
    if crashed:
        out.append(chk("session", "Quickshell", "bad", "a planté (fenêtre de crash ouverte)",
                       "Ferme la fenêtre de crash dans le stream. Ne lance pas un 2e « qs -c ii » s'il tourne déjà."))
    elif n == 0:
        out.append(chk("session", "Quickshell", "bad", "non lancé : pas de barre ni d'écran de verrouillage",
                       "Relance-le : hyprctl eval 'hl.exec_cmd(\"qs -c ii\")'"))
    elif n > 1:
        out.append(chk("session", "Quickshell", "warn", f"{n} instances (barres en double)",
                       "Garde une seule instance « qs -c ii » (tue les autres par PID)."))
    else:
        out.append(chk("session", "Quickshell", "ok", "1 instance"))
    locked = session_state()["locked"]
    if locked is None:
        out.append(chk("session", "Verrouillage", "warn", "état inconnu (IPC Quickshell injoignable)"))
    elif locked:
        out.append(chk("session", "Verrouillage", "warn", "écran verrouillé", "Déverrouille-le avec le champ au-dessus."))
    else:
        out.append(chk("session", "Verrouillage", "ok", "déverrouillé"))
    try:
        d = display_state()
        mode = d["mode"].replace("@", " @ ") + " Hz"
        if d["native"]:
            out.append(chk("session", "Écran " + d["output"], "ok", mode + " (natif)"))
        else:
            streaming = any_streaming()
            out.append(chk("session", "Écran " + d["output"], "ok" if streaming else "info",
                           mode + (" — stream en cours" if streaming else " — pas de stream en cours"),
                           "" if streaming else "Bouton « Natif » pour revenir en 3440x1440@120."))
    except Exception as e:
        out.append(chk("session", "Écran", "bad", str(e), "Écran éteint ou débranché ? Le stream Steam capture DP-3."))
    return out

def failed_units(user):
    r = run(["systemctl", *(["--user"] if user else []), "--failed", "--no-legend", "--plain"])
    return [l.split()[0] for l in r.stdout.splitlines() if l.strip()]

def health_hw():
    out = []
    m = metrics()
    t, hs = m["cpu"]["temp"], m["gpu"]["hotspot"]
    for label, v, warn, bad in (("CPU", t, 85, 95), ("GPU (hotspot)", hs, 95, 105)):
        if v is None: out.append(chk("health", "Température " + label, "info", "capteur illisible"))
        else:
            s = "bad" if v >= bad else "warn" if v >= warn else "ok"
            out.append(chk("health", "Température " + label, s, f"{v:.0f} °C",
                           "" if s == "ok" else f"Seuils : {warn} °C attention, {bad} °C critique."))
    du = shutil.disk_usage("/")
    free = du.free / du.total * 100
    s = "bad" if free < 5 else "warn" if free < 10 else "ok"
    out.append(chk("health", "Disque /", s, f"{du.free / 1e9:.0f} Go libres ({free:.0f} %)"))
    uf = failed_units(True)
    out.append(chk("health", "Services utilisateur", "warn" if uf else "ok",
                   ", ".join(uf) + " en échec" if uf else "aucun en échec",
                   "journalctl --user -u <service> pour voir pourquoi." if uf else ""))
    sf = failed_units(False)
    if sf: out.append(chk("health", "Services système", "info", ", ".join(sf) + " en échec"))
    r = run(["journalctl", "-k", "-b", "-q", "--no-pager", "-o", "cat",
             "--grep", "amdgpu.*(reset|timeout|hang|fault)"], timeout=10)
    lines = r.stdout.splitlines()
    serious = [l for l in lines if "MODE1" not in l]  # MODE1 resets come with waking from sleep
    if serious:
        out.append(chk("health", "GPU (noyau)", "warn", f"{len(serious)} erreur(s) depuis le démarrage : {serious[-1][:120]}",
                       "journalctl -k -b | grep amdgpu pour le détail."))
    else:
        out.append(chk("health", "GPU (noyau)", "ok", "aucune erreur depuis le démarrage"
                       + (f" ({len(lines)} reset MODE1 au réveil)" if lines else "")))
    with open("/proc/uptime") as f: up = float(f.read().split()[0])
    out.append(chk("health", "Uptime PC", "info", f"{int(up // 3600)} h {int(up % 3600 // 60):02d} min"))
    return out

TS_NETS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))

def health_network(peer, full):
    try:
        st = json.loads(run(["tailscale", "status", "--json"]).stdout)
    except Exception as e:
        return [chk("network", "Tailscale (PC)", "bad", str(e)[:150])]
    if st.get("BackendState") != "Running":
        return [chk("network", "Tailscale (PC)", "bad", "état " + str(st.get("BackendState")), "tailscale up sur le PC.")]
    mine = st["Self"]["TailscaleIPs"]
    out = [chk("network", "Tailscale (PC)", "ok", mine[0])]
    if not peer or peer in mine: return out
    p = next((p for p in (st.get("Peer") or {}).values() if peer in p.get("TailscaleIPs", [])), None)
    name = p["HostName"] if p else peer
    label = f"PC ↔ {name}"
    if not full:  # cheap: last known path only (empty while idle, so never more than info)
        if p and p.get("CurAddr"): out.append(chk("network", label, "ok", "connexion directe"))
        else: out.append(chk("network", label, "info", f"pas de chemin direct actif (relais {p.get('Relay') if p else '?'})",
                             "Le diagnostic complet teste le chemin réel."))
        return out
    r = run(["tailscale", "ping", "--timeout", "2s", "-c", "5", peer], timeout=15)
    pongs = [l for l in r.stdout.splitlines() if l.startswith("pong")]
    m = re.search(r"via (\S+) in ([\d.]+)ms", pongs[-1]) if pongs else None
    if not m:
        out.append(chk("network", label, "bad", "pas de réponse au ping Tailscale",
                       "L'appareil est-il connecté au tailnet ?"))
    elif m.group(1).startswith("DERP"):
        out.append(chk("network", label, "warn", f"via relais {m.group(1)}, {float(m.group(2)):.0f} ms",
                       "Pas de connexion directe : le stream sera dégradé. Le réseau où tu es bloque sans doute l'UDP."))
    else:
        ms = float(m.group(2))
        out.append(chk("network", label, "ok" if ms < 40 else "warn", f"directe, {ms:.0f} ms",
                       "" if ms < 40 else "Latence élevée pour du stream."))
    return out

def health(query):
    q = urllib.parse.parse_qs(query)
    full = q.get("full", ["0"])[0] == "1"
    peer = q.get("peer", [""])[0]
    try:
        ip = ipaddress.ip_address(peer)
        peer = str(ip) if any(ip in n for n in TS_NETS) else ""
    except ValueError:
        peer = ""
    out = []
    for f in (lambda: health_network(peer, full), health_session, health_hw):
        try: out += f()
        except Exception as e: out.append(chk("health", "Agent", "bad", f"{f.__name__}: {e}"[:200]))
    return {"checks": out}

class H(http.server.BaseHTTPRequestHandler):
    def _ok(self):
        if self.client_address[0] not in ALLOWED_IPS:
            return False
        return hmac.compare_digest(self.headers.get("X-Token", ""), TOKEN)

    def _reply(self, code, body=b""):
        self.send_response(code); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ping" and self._ok(): return self._reply(200, b"ok")
        if self.path == "/metrics" and self._ok(): return self._reply(200, json.dumps(metrics()).encode())
        if self.path.split("?")[0] == "/health" and self._ok():
            return self._reply(200, json.dumps(health(self.path.partition("?")[2])).encode())
        if self.path == "/session" and self._ok(): return self._reply(200, json.dumps(session_state()).encode())
        if self.path == "/display" and self._ok():
            try: return self._reply(200, json.dumps(display_state()).encode())
            except Exception as e: return self._reply(503, json.dumps({"error": str(e)}).encode())
        self._reply(403)

    def do_POST(self):
        if not self._ok(): return self._reply(403)
        if self.path in ("/shutdown", "/reboot"):
            note = restore_native()
            verb, cmd = ("shutting down", "poweroff") if self.path == "/shutdown" else ("rebooting", "reboot")
            self._reply(200, f"{verb} ({note})".encode())
            threading.Timer(2, lambda: subprocess.run(["systemctl", cmd])).start()
        elif self.path.startswith("/display/"):
            try: self._reply(200, json.dumps(set_mode(self.path[len("/display/"):])).encode())
            except KeyError: self._reply(400, b'{"error": "unknown mode"}')
            except Exception as e: self._reply(503, json.dumps({"error": str(e)}).encode())
        elif self.path == "/unlock":
            if self.client_address[0] != PI_TS_IP: return self._reply(403, b'{"ok": false, "msg": "tailscale only"}')
            try:
                n = int(self.headers.get("Content-Length", 0))
                pw = json.loads(self.rfile.read(min(n, 4096)) or b"{}").get("password", "")
                if not pw: return self._reply(400, b'{"ok": false, "msg": "empty password"}')
                self._reply(200, json.dumps(unlock(pw)).encode())
            except Exception as e: self._reply(503, json.dumps({"ok": False, "msg": str(e)}).encode())
        elif self.path == "/steam":
            try: self._reply(200, launch_steam().encode())
            except Exception as e: self._reply(503, str(e).encode())
        else:
            self._reply(404)

    def log_message(self, *a): pass

threading.Thread(target=stream_watcher, daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
