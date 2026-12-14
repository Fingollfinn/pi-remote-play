import ipaddress, urllib.error, urllib.parse, hashlib, hmac, json, logging, logging.handlers, os, socket, sys, time, urllib.request
from datetime import timedelta
from flask import Flask, abort, jsonify, redirect, render_template_string, request, session

E = os.environ
app = Flask(__name__)
app.secret_key = E["SECRET_KEY"]
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Strict", PERMANENT_SESSION_LIFETIME=timedelta(days=30))
DESKTOP_IP, MAC, TS_IP, TOKEN = E["DESKTOP_IP"], E["DESKTOP_MAC"], E["DESKTOP_TS_IP"], E["AGENT_TOKEN"]
AGENT = f"http://{DESKTOP_IP}:47900"

# --- event log: stdout (docker logs) + rotated file in ./logs on the host ---
log = logging.getLogger("events")
log.setLevel(logging.INFO)
_fmt = logging.Formatter("%(asctime)s %(message)s", "%Y-%m-%d %H:%M:%S%z")
for _h in (logging.StreamHandler(sys.stdout),
           logging.handlers.RotatingFileHandler(E.get("EVENT_LOG", "/data/events.log"),
                                                maxBytes=1_000_000, backupCount=5)):
    _h.setFormatter(_fmt); log.addHandler(_h)

def who():
    """Who is calling: device token index or web session, plus tailnet identity/IP."""
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    user = request.headers.get("Tailscale-User-Login", "-")
    if device_ok():
        tok = request.headers["Authorization"][7:].strip()
        idx = next(i for i, t in enumerate(DEVICE_TOKENS, 1) if hmac.compare_digest(tok, t))
        src = f"device#{idx}"
    elif session.get("ok"): src = "web"
    else: src = "anon"
    ua = request.headers.get("User-Agent", "-")[:80]
    return f"src={src} ip={ip} ts_user={user} ua={ua!r}"
fails = []  # timestamps of failed logins (global limiter)
last_remote_start = [0.0]  # when the Pi last woke/rebooted the desktop
AUTOLOGIN_WINDOW = 600     # seconds: a boot within this window gets autologin

def check_pw(pw):
    salt, h = E["LOGIN_PASSWORD_HASH"].split(":")
    return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 600000).hex(), h)

def port_open(port, t=0.6, host=None):
    try:
        with socket.create_connection((host or DESKTOP_IP, port), timeout=t): return True
    except OSError: return False

def agent(path, method="GET", timeout=3):
    req = urllib.request.Request(AGENT + path, method=method, headers={"X-Token": TOKEN})
    with urllib.request.urlopen(req, timeout=timeout) as r: return r.read().decode()

DEVICE_TOKENS = [t for t in E.get("DEVICE_TOKENS", "").split(",") if t]

def device_ok():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "): return False
    tok = auth[7:].strip()
    return any(hmac.compare_digest(tok, t) for t in DEVICE_TOKENS)

def api_guard():
    if device_ok(): return  # headless clients (Steam Deck scripts)
    if not session.get("ok"): abort(401)
    if request.method == "POST" and request.headers.get("X-Requested-With") != "fetch": abort(403)

@app.get("/")
def index():
    return render_template_string(PAGE, logged=session.get("ok"), ts_ip=TS_IP, err=request.args.get("e"))

@app.post("/login")
def login():
    now = time.time(); fails[:] = [t for t in fails if now - t < 900]
    if len(fails) >= 10:
        log.warning("LOGIN locked-out attempt %s", who()); return redirect("/?e=locked")
    if check_pw(request.form.get("password", "")):
        session.clear(); session.permanent = True; session["ok"] = True
        log.info("LOGIN ok %s", who())
        return redirect("/")
    fails.append(now); log.warning("LOGIN failed (%d in 15min) %s", len(fails), who()); time.sleep(1)
    return redirect("/?e=bad")

@app.post("/logout")
def logout():
    log.info("LOGOUT %s", who()); session.clear(); return redirect("/")

@app.get("/api/status")
def status():
    api_guard()
    if port_open(47989): s = "ready"        # Sunshine listening
    elif port_open(47900): s = "booting"    # session up, Sunshine not yet
    else: s = "off"
    return jsonify(state=s)

@app.get("/api/metrics")
def metrics():
    api_guard()
    try: return jsonify(json.loads(agent("/metrics")))
    except Exception as e: return jsonify(error=str(e)), 502  # PC off or agent not up yet

@app.post("/api/wake")
def wake():
    api_guard()
    pkt = b"\xff" * 6 + bytes.fromhex(MAC.replace(":", "")) * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for _ in range(3):
            for addr in {"255.255.255.255", E.get("WOL_BROADCAST", "255.255.255.255")}:
                s.sendto(pkt, (addr, 9))
    last_remote_start[0] = time.time()
    log.info("WAKE sent %s", who())
    return jsonify(ok=True)

PRESETS = ("native", "1440p", "1080p", "720p")

@app.get("/api/display")
def display():
    api_guard()
    try: return jsonify(json.loads(agent("/display")))
    except Exception as e: return jsonify(error=str(e)), 502

@app.post("/api/display/<preset>")
def set_display(preset):
    api_guard()
    if preset not in PRESETS: abort(404)
    try:
        st = json.loads(agent("/display/" + preset, "POST"))
        log.info("DISPLAY %s -> %s %s", preset, st.get("mode"), who())
        return jsonify(ok=True, **st)
    except Exception as e:
        log.error("DISPLAY %s failed: %s", preset, e)
        return jsonify(ok=False, msg=str(e)), 502

@app.get("/api/session")
def session_state():
    api_guard()
    try: return jsonify(json.loads(agent("/session")))
    except Exception as e: return jsonify(error=str(e)), 502

# --- Diagnostic: Pi-side checks + the desktop agent's /health (all read-only) ---
def chk(group, label, status, detail="", hint=""):
    return {"group": group, "label": label, "status": status, "detail": detail, "hint": hint}

def client_ip():
    """The viewer's tailnet IP (tailscale serve puts it in X-Forwarded-For)."""
    try: return str(ipaddress.ip_address(request.headers.get("X-Forwarded-For", "").split(",")[0].strip()))
    except ValueError: return ""

def pi_checks():
    out = []
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f: t = int(f.read()) / 1000
        s = "bad" if t >= 80 else "warn" if t >= 70 else "ok"
        out.append(chk("health", "Température Pi", s, f"{t:.0f} °C"))
    except (OSError, ValueError): out.append(chk("health", "Température Pi", "info", "capteur illisible"))
    st = os.statvfs("/data")  # ./logs on the Pi's SD card
    free = st.f_bavail / st.f_blocks * 100
    out.append(chk("health", "Disque Pi", "bad" if free < 5 else "warn" if free < 10 else "ok",
                   f"{st.f_bavail * st.f_frsize / 1e9:.0f} Go libres ({free:.0f} %)"))
    return out

RANK = {"ok": 0, "warn": 1, "bad": 2}

@app.get("/api/health")
def health():
    api_guard()
    full = request.args.get("full") == "1"
    lan, ts = port_open(47900), port_open(47900, host=TS_IP)
    checks = []
    if not lan and not ts:
        checks.append(chk("network", "Agent du PC", "info", "injoignable : PC éteint ?"))
    else:
        checks.append(chk("network", "Agent du PC (LAN)", "ok" if lan else "warn",
                          "joignable" if lan else "injoignable alors que Tailscale répond",
                          "" if lan else "Câble / IP du PC changée ? Le réveil (WoL) passe par le LAN."))
        checks.append(chk("network", "Agent du PC (Tailscale)", "ok" if ts else "warn",
                          "joignable" if ts else "injoignable alors que le LAN répond",
                          "" if ts else "Tailscale arrêté sur le PC ? Le déverrouillage passe par Tailscale."))
        try:
            q = urllib.parse.urlencode({"full": int(full), "peer": client_ip()})
            checks += json.loads(agent("/health?" + q, timeout=25 if full else 8))["checks"]
        except Exception as e:
            checks.append(chk("session", "Agent du PC", "bad", f"/health : {e}"[:200],
                              "journalctl --user -u remote-power-agent sur le PC."))
    checks += pi_checks()
    worst = max((RANK.get(c["status"], 0) for c in checks), default=0)
    overall = next(k for k, v in RANK.items() if v == worst)
    if full:
        bad = [f'{c["label"]}={c["status"]}' for c in checks if RANK.get(c["status"], 0)]
        log.info("HEALTH full -> %s %s %s", overall, " ".join(bad), who())
    return jsonify(checks=checks, overall=overall, full=full, at=time.strftime("%H:%M:%S"))

unlock_fails = []  # separate limiter: a wrong desktop password costs more than a page login

@app.post("/api/unlock")
def unlock():
    api_guard()
    now = time.time(); unlock_fails[:] = [t for t in unlock_fails if now - t < 900]
    if len(unlock_fails) >= 5:
        log.warning("UNLOCK locked-out attempt %s", who())
        return jsonify(ok=False, msg="Trop d'essais, réessaie dans 15 min."), 429
    pw = (request.get_json(silent=True) or {}).get("password", "")
    if not pw: return jsonify(ok=False, msg="Mot de passe vide."), 400
    # Sent over Tailscale (WireGuard), never over the plain-HTTP LAN address. Never logged.
    req = urllib.request.Request(f"http://{TS_IP}:47900/unlock", method="POST",
                                 data=json.dumps({"password": pw}).encode(),
                                 headers={"X-Token": TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r: res = json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: res = json.loads(e.read())
        except Exception: res = {"ok": False, "msg": f"HTTP {e.code}"}
    except Exception as e:
        log.error("UNLOCK failed: %s", e)
        return jsonify(ok=False, msg=str(e)), 502
    if res.get("ok"):
        log.info("UNLOCK ok (%s) %s", res.get("msg"), who())
    else:
        unlock_fails.append(now)
        log.warning("UNLOCK failed (%s, %d in 15min) %s", res.get("msg"), len(unlock_fails), who())
    return jsonify(ok=bool(res.get("ok")), msg=res.get("msg", ""))

@app.post("/api/steam")
def steam():
    api_guard()
    try:
        agent("/steam", "POST"); log.info("STEAM launch %s", who())
        return jsonify(ok=True)
    except Exception as e:
        log.error("STEAM launch failed: %s", e)
        return jsonify(ok=False, msg=str(e)), 502

@app.post("/api/<action>")
def power(action):
    api_guard()
    if action not in ("shutdown", "reboot"): abort(404)
    log.info("%s requested %s", action.upper(), who())
    try:
        msg = agent("/" + action, "POST")
        if action == "reboot": last_remote_start[0] = time.time()
        log.info("%s accepted by desktop agent: %s", action.upper(), msg.strip()[:100])
        return jsonify(ok=True, msg=msg)
    except Exception as e:
        log.error("%s failed: %s", action.upper(), e)
        return jsonify(ok=False, msg=str(e)), 502

@app.get("/boot-check")
def boot_check():
    auth = request.headers.get("Authorization", "")
    if not hmac.compare_digest(auth, "Bearer " + TOKEN): abort(403)
    yes = time.time() - last_remote_start[0] < AUTOLOGIN_WINDOW
    last_remote_start[0] = 0.0  # consume: only one boot gets autologin
    log.info("BOOT-CHECK from %s -> autologin=%s", request.remote_addr, yes)
    return jsonify(autologin=yes)

# The LAN listener (:8091) only exposes /boot-check
class LanOnlyBootCheck:
    def __init__(self, app): self.app = app
    def __call__(self, env, start):
        if env.get("SERVER_PORT") == "8091" and env.get("PATH_INFO") != "/boot-check":
            start("404 Not Found", [("Content-Length", "0")]); return [b""]
        return self.app(env, start)
app.wsgi_app = LanOnlyBootCheck(app.wsgi_app)

PAGE = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Remote Play</title>
<style>
:root{color-scheme:dark;--bg:#0f1115;--card:#181b22;--fg:#e8e8ec;--mut:#8a8f9c;--acc:#5b8cff;--ok:#3ecf8e;--warn:#f5b041;--bad:#ef5f5f}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}
.card{background:var(--card);padding:28px;border-radius:16px;width:min(92vw,380px);box-shadow:0 10px 40px #0006}
h1{margin:0 0 18px;font-size:1.3rem}input,button{width:100%;padding:13px;border-radius:10px;border:1px solid #2a2f3a;font:inherit}
input{background:#0f1115;color:var(--fg);margin-bottom:12px}button{background:var(--acc);color:#fff;border:0;font-weight:600;cursor:pointer;margin-top:10px}
button.sec{background:#262a33}button:disabled{opacity:.5;cursor:default}.row{display:flex;gap:10px}.row button{flex:1}
.st{display:flex;align-items:center;gap:10px;padding:12px 14px;background:#0f1115;border-radius:10px}
.dot{width:12px;height:12px;border-radius:50%;background:var(--mut)}.off .dot{background:var(--bad)}.booting .dot,.waking .dot{background:var(--warn);animation:p 1s infinite alternate}.ready .dot{background:var(--ok)}
@keyframes p{to{opacity:.3}}.hint{color:var(--mut);font-size:.88rem;margin-top:16px}.err{color:var(--bad);font-size:.9rem;margin:0 0 10px}
code{background:#0f1115;padding:2px 6px;border-radius:6px}form.lo button{background:none;color:var(--mut);margin-top:14px;padding:4px}
.mx{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:10px}.mx[hidden]{display:none}
.m{background:#0f1115;border-radius:10px;padding:12px 14px;font-variant-numeric:tabular-nums}.m h2{margin:0;font-size:.8rem;font-weight:600;color:var(--mut)}
.ctl[hidden]{display:none}.res{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;margin-top:10px}
.res button{margin:0;padding:10px 4px;font-size:.85rem;background:#262a33}.res button.on{background:var(--acc)}
.cur{color:var(--mut);font-size:.85rem;margin-top:8px;text-align:center}
h1{display:flex;align-items:center;justify-content:space-between}
.info{position:relative;display:grid;place-items:center;width:24px;height:24px;border-radius:50%;background:#262a33;color:var(--mut);font-size:.85rem;font-weight:600;cursor:help;outline:none}
.info:hover,.info:focus{color:var(--fg)}
.tip{display:none;position:absolute;right:0;top:calc(100% + 8px);width:min(84vw,330px);background:#0f1115;border:1px solid #2a2f3a;color:var(--fg);font-size:.85rem;font-weight:400;line-height:1.5;padding:12px 14px;border-radius:10px;box-shadow:0 10px 30px #0009;z-index:10;text-align:left;cursor:default}
.tip p{margin:0 0 8px}.tip p:last-child{margin:0}
.info:hover .tip,.info:focus .tip{display:block}
.lk{margin-top:10px;background:#0f1115;border-radius:10px;padding:12px}.lk[hidden]{display:none}
.lkt{font-size:.9rem;color:var(--warn);margin-bottom:8px}.lk .row input{margin:0;flex:1.4;min-width:0}.lk .row button{margin:0}
.dg{margin-top:12px;background:#0f1115;border-radius:10px;padding:10px 14px}
.dg summary{display:flex;align-items:center;gap:10px;cursor:pointer;list-style:none}.dg summary::-webkit-details-marker{display:none}
.dg summary::after{content:"▸";margin-left:auto;color:var(--mut)}.dg[open] summary::after{content:"▾"}
.dgs{color:var(--mut);font-size:.88rem}
.hd.s-ok{background:var(--ok)}.hd.s-warn{background:var(--warn)}.hd.s-bad{background:var(--bad)}
.hd,.cd{flex:none;width:10px;height:10px;border-radius:50%;background:var(--mut)}
.s-ok>.cd{background:var(--ok)}.s-warn>.cd{background:var(--warn)}.s-bad>.cd{background:var(--bad)}.hd.run{background:var(--acc);animation:p 1s infinite alternate}
.dg h3{margin:12px 0 4px;font-size:.78rem;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.ck{display:flex;gap:10px;align-items:baseline;padding:3px 0;font-size:.88rem}.ck .cd{transform:translateY(-1px)}
.ck .dd{color:var(--mut)}.ck .hn{color:var(--warn);font-size:.82rem}.ck.s-bad .hn{color:var(--bad)}.ck.s-info .hn{color:var(--mut)}
.dg button{margin-top:12px}
.m .t{font-size:1.6rem;font-weight:600;line-height:1.3}.m .s{color:var(--mut);font-size:.88rem}
</style></head><body><div class="card">
{% if not logged %}
<h1>🎮 Remote Play</h1>
{% if err=='bad' %}<p class="err">Mot de passe incorrect.</p>{% elif err=='locked' %}<p class="err">Trop d'essais, réessaie dans 15 min.</p>{% endif %}
<form method="post" action="/login"><input type="password" name="password" placeholder="Mot de passe" autofocus autocomplete="current-password"><button>Connexion</button></form>
{% else %}
<h1>🎮 Remote Play <span class="info" tabindex="0" aria-label="Aide">i<span class="tip">
<p><b>Résolution</b> : choisis celle de l'appareil avant de lancer le jeu (1080p = PC portable, 720p = Steam Deck).</p>
<p>L'écran repasse en <b>natif</b> (3440×1440@120) 2 min après la fin d'un stream (Steam ou Moonlight), et avant Éteindre / Redémarrer.</p>
<p><b>Moonlight</b> : hôte <code>{{ts_ip}}</code> → Steam Big Picture.</p>
<p><b>Écran verrouillé</b> au démarrage : déverrouille-le ici ou dans le stream.</p>
</span></span></h1>
<div id="st" class="st"><span class="dot"></span><span id="txt">…</span></div>
<div id="mx" class="mx" hidden>
<div class="m"><h2>CPU</h2><div class="t" id="cpuT"></div><div class="s" id="cpuS"></div></div>
<div class="m"><h2>GPU</h2><div class="t" id="gpuT"></div><div class="s" id="gpuS"></div></div>
</div>
<button id="wake">Allumer le PC</button>
<div id="ctl" class="ctl" hidden>
<form id="lk" class="lk" hidden autocomplete="off"><div class="lkt">🔒 Écran du PC verrouillé</div>
<div class="row"><input type="password" id="lkpw" placeholder="Mot de passe" autocomplete="off"><button id="lkb">Déverrouiller</button></div></form>
<button id="steamBtn">Lancer Steam</button>
<div class="res" id="res">
<button data-p="native">Natif</button><button data-p="1440p">1440p</button><button data-p="1080p">1080p</button><button data-p="720p">720p</button>
</div>
<div class="cur" id="cur">…</div>
</div>
<details id="dg" class="dg"><summary><span class="hd" id="hd"></span><span>Diagnostic</span><span class="dgs" id="dgS">…</span></summary>
<div id="dgL"></div><button class="sec" id="dgRun">Relancer le diagnostic complet</button><div class="cur" id="dgT"></div></details>
<div class="row"><button class="sec" id="reboot">Redémarrer</button><button class="sec" id="shutdown">Éteindre</button></div>
<form class="lo" method="post" action="/logout"><button>Déconnexion</button></form>
<script>
const L={off:"PC éteint",booting:"Démarrage… (session ouverte)",ready:"Prêt à streamer",waking:"Réveil en cours…"};
let waking=0,state="";
const post=p=>fetch(p,{method:"POST",headers:{"X-Requested-With":"fetch"}}).then(r=>r.json());
function show(s){state=s;st.className="st "+s;txt.textContent=L[s];
  wake.disabled=s!=="off";ctl.hidden=s!=="ready";if(s==="ready"&&!disp)pollD();if(s==="ready"&&!sess)pollS();if(s!=="ready"){disp=null;sess=null;}shutdown.disabled=reboot.disabled=s==="off"||s==="waking";}
async function poll(){try{const r=await fetch("/api/status");if(r.status==401)return location.reload();
  let s=(await r.json()).state;if(s==="off"&&Date.now()-waking<120000)s="waking";show(s);}catch(e){}}
wake.onclick=async()=>{waking=Date.now();show("waking");await post("/api/wake");};
function powerMsg(verb){return verb+" le PC ?"+(disp&&!disp.native?"\\n\\nL'écran est en "+disp.mode+" : il sera remis en 3440x1440@120 avant.":"");}
function powerDone(r){if(!r.ok)return alert(r.msg);if(/restore skipped/.test(r.msg))alert("Attention : résolution non restaurée.\\n"+r.msg);}
shutdown.onclick=async()=>{if(confirm(powerMsg("Éteindre"))){powerDone(await post("/api/shutdown"));}};
reboot.onclick=async()=>{if(confirm(powerMsg("Redémarrer"))){waking=Date.now()+15000;powerDone(await post("/api/reboot"));}};
let disp=null;
function showD(d){disp=d.error?null:d;cur.textContent=d.error?"Écran : "+d.error:"Écran : "+d.mode.replace("@"," @ ")+" Hz";
  for(const b of res.children)b.classList.toggle("on",!!disp&&b.dataset.p===disp.preset);}
async function pollD(){try{const r=await fetch("/api/display");showD(await r.json());}catch(e){}}
for(const b of res.children)b.onclick=async()=>{for(const x of res.children)x.disabled=true;cur.textContent="Changement…";
  try{const r=await post("/api/display/"+b.dataset.p);if(!r.ok)alert(r.msg);}finally{for(const x of res.children)x.disabled=false;pollD();}};
let sess=null,launching=0;
function showS(){const on=!!(sess&&sess.steam);
  if(on)launching=0;else if(launching&&Date.now()-launching>90000)launching=0;
  steamBtn.disabled=on||!!launching;steamBtn.textContent=on?"Steam ouvert ✓":launching?"Lancement de Steam…":"Lancer Steam";
  lk.hidden=!(sess&&sess.locked);}
async function pollS(){try{const d=await (await fetch("/api/session")).json();sess=d.error?null:d;showS();}catch(e){}}
steamBtn.onclick=async()=>{launching=Date.now();showS();const r=await post("/api/steam");if(!r.ok){launching=0;alert(r.msg);}pollS();};
lk.onsubmit=async e=>{e.preventDefault();if(!lkpw.value)return;lkb.disabled=true;lkb.textContent="…";
  try{const r=await fetch("/api/unlock",{method:"POST",headers:{"X-Requested-With":"fetch","Content-Type":"application/json"},
      body:JSON.stringify({password:lkpw.value})}).then(r=>r.json());
    lkpw.value="";if(!r.ok)alert(r.msg==="wrong password"?"Mot de passe incorrect.":r.msg);}
  catch(e){alert("Erreur réseau");}finally{lkb.disabled=false;lkb.textContent="Déverrouiller";pollS();}};
setInterval(()=>{if(state==="ready"&&!document.hidden)pollS();},3000);
setInterval(()=>{if(state==="ready"&&!document.hidden)pollD();},15000);
const n=(v,u)=>v==null?"–":Math.round(v)+" "+u;
async function pollM(){if(document.hidden)return;
  if(state!=="ready"&&state!=="booting"){mx.hidden=true;return;}
  try{const r=await fetch("/api/metrics");if(!r.ok)throw 0;const d=await r.json();
    cpuT.textContent=n(d.cpu.temp,"°C");cpuS.textContent=n(d.cpu.watts,"W")+" · "+n(d.cpu.load,"%");
    gpuT.textContent=n(d.gpu.temp,"°C");gpuS.textContent=n(d.gpu.watts,"W")+" · "+n(d.gpu.load,"%");
    gpuT.title="Hotspot : "+n(d.gpu.hotspot,"°C");
    mx.hidden=state!=="ready"&&state!=="booting";}catch(e){mx.hidden=true;}}
const GN={network:"Réseau",session:"Session",health:"Santé"};
const esc=s=>String(s==null?"":s).replace(/[&<>"]/g,c=>"&#"+c.charCodeAt(0)+";");
let hLast=null,hBusy=false,hFullBusy=false;
function sumH(d){hd.className="hd s-"+d.overall;const n=d.checks.filter(c=>c.status==="warn"||c.status==="bad").length;
  dgS.textContent=n?n+" problème"+(n>1?"s":""):"tout va bien";}
function listH(d){let h="";for(const g in GN){const cs=d.checks.filter(c=>c.group===g);if(!cs.length)continue;h+="<h3>"+GN[g]+"</h3>";
  for(const c of cs)h+='<div class="ck s-'+esc(c.status)+'"><span class="cd"></span><div><b>'+esc(c.label)+'</b> <span class="dd">'+esc(c.detail)+"</span>"
    +(c.hint&&c.status!=="ok"?'<div class="hn">'+esc(c.hint)+"</div>":"")+"</div></div>";}
  dgL.innerHTML=h;dgT.textContent=(d.full?"Diagnostic complet":"Vérification rapide")+" à "+d.at;}
async function pollH(full){if(full?hFullBusy:(hBusy||document.hidden))return;if(full)hFullBusy=true;else hBusy=true;
  if(full){hd.className="hd run";dgS.textContent="diagnostic en cours…";dgRun.disabled=true;}
  try{const r=await fetch("/api/health"+(full?"?full=1":""));if(r.status==401)return location.reload();const d=await r.json();
    if(!full&&hFullBusy)return;sumH(d);if(full||!hLast||!hLast.full||Date.now()-hLast.t>120000){hLast={full:d.full,t:Date.now()};listH(d);}}
  catch(e){dgS.textContent="erreur réseau";}finally{if(full){hFullBusy=false;dgRun.disabled=false;}else hBusy=false;}}
dg.ontoggle=()=>{if(dg.open)pollH(true);};dgRun.onclick=()=>pollH(true);
pollH(false);setInterval(()=>pollH(false),30000);
poll().then(pollM);setInterval(poll,3000);setInterval(pollM,3000);
</script>
{% endif %}
</div></body></html>"""
