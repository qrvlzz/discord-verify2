# -*- coding: utf-8 -*-
"""Verify-Server – Weihnachts-Edition (rot/grün/weiß)
Owner-Bereich (nur eigene Discord-ID), Log-Dashboard, Discord-Spiegelung,
Permissions-Verwaltung für den Bot."""
import base64, html, ipaddress, json, os, secrets, threading, time
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlencode, urlparse

import requests
from flask import (Flask, abort, jsonify, make_response, redirect,
                   render_template_string, request, session, url_for)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.middleware.proxy_fix import ProxyFix

# --------------------------- Konfiguration ---------------------------------
CLIENT_ID = os.getenv("CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("CLIENT_SECRET", "").strip()
GUILD_ID = os.getenv("GUILD_ID", "").strip()
PUBLIC_URL = (os.getenv("PUBLIC_URL") or os.getenv("RENDER_EXTERNAL_URL")
              or "http://localhost:5000").rstrip("/")
ALLOWED_SERVERS = {x.strip() for x in os.getenv("ALLOWED_SERVERS", GUILD_ID).split(",")
                   if x.strip().isdigit()}
ADMIN_DISCORD_ID = os.getenv("ADMIN_DISCORD_ID", "").strip()
BOT_API_KEY = os.getenv("BOT_API_KEY", "").strip()
SECRET_KEY = os.getenv("SECRET_KEY", "").strip()
SITE_WEBHOOK_URL = os.getenv("SITE_WEBHOOK_URL", "").strip()
ANTIVPN_ENABLED = os.getenv("ANTIVPN_ENABLED", "1") == "1"
TRUSTED_PROXY_HOPS = max(0, min(3, int(os.getenv("TRUSTED_PROXY_HOPS", "1"))))
COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "1") == "1"
PORT = int(os.getenv("PORT", "5000"))

if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY fehlt oder ist zu kurz (min. 32 Zeichen).")
if ADMIN_DISCORD_ID and not ADMIN_DISCORD_ID.isdigit():
    raise RuntimeError("ADMIN_DISCORD_ID muss eine numerische Discord-ID sein.")
if BOT_API_KEY and len(BOT_API_KEY) < 32:
    raise RuntimeError("BOT_API_KEY muss mindestens 32 Zeichen lang sein.")

REDIRECT_URI = f"{PUBLIC_URL}/callback"
ADMIN_REDIRECT_URI = f"{PUBLIC_URL}/admin/callback"

app = Flask(__name__)
app.config.update(SECRET_KEY=SECRET_KEY, SESSION_COOKIE_NAME="xmas_admin_session",
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=COOKIE_SECURE,
                  SESSION_COOKIE_SAMESITE="Lax",
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
                  MAX_CONTENT_LENGTH=16 * 1024)
if TRUSTED_PROXY_HOPS:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXY_HOPS,
                            x_proto=TRUSTED_PROXY_HOPS)

tracker_signer = URLSafeTimedSerializer(SECRET_KEY, salt="discord-tracker-v1")

results = {}                # state -> OAuth-Ergebnis (Owner-only /check)
pending_verifications = {}  # state -> Bot-Übergabe (via /pending)
IPDATA = {}                 # Discord-ID -> IP-/Geo-Daten
EVENTS = []                 # Ereignisse fürs Owner-Dashboard (neueste zuerst)
PERMISSION_COMMANDS = {
    "log": ("Log", "Zeigt das Aktivitätsprotokoll eines Benutzers."),
    "wlgive": ("Whitelist hinzufügen", "Fügt einen Benutzer zur Whitelist hinzu."),
    "wlremove": ("Whitelist entfernen", "Entfernt einen Benutzer aus der Whitelist."),
    "wlinfo": ("Whitelist anzeigen", "Zeigt alle Whitelist-Benutzer."),
    "wlremoveall": ("Whitelist leeren", "Entfernt alle Whitelist-Einträge."),
    "logdisable": ("Logs deaktivieren", "Deaktiviert die Bot-Protokollierung."),
    "logenable": ("Logs aktivieren", "Aktiviert die Bot-Protokollierung wieder."),
    "clear": ("Clear", "Löscht Nachrichten im Channel."),
    "ban": ("Ban", "Sperrt Mitglieder vom Server."),
    "kick": ("Kick", "Entfernt Mitglieder vom Server."),
    "timeout": ("Timeout", "Schaltet Mitglieder zeitweise stumm."),
    "untimeout": ("Untimeout", "Hebt einen aktiven Timeout auf."),
    "unban": ("Unban", "Hebt eine bestehende Sperre auf."),
    "write": ("Write", "Sendet eine Nachricht über den Bot."),
    "dmuser": ("DM User", "Sendet eine Direktnachricht an einen Benutzer."),
    "setuplog": ("Log-Kanal", "Legt den Kanal für Bot-Logs fest."),
    "setnochat": ("No-Chat-Kanal", "Legt den geschützten No-Chat-Kanal fest."),
    "backuplayout": ("Layout-Backup", "Speichert das aktuelle Server-Layout."),
    "restore": ("Layout wiederherstellen", "Stellt das gespeicherte Layout wieder her."),
    "layoutinfo": ("Layout-Info", "Zeigt Informationen zum Layout-Backup."),
    "setupverify": ("Verify-Panel", "Sendet das Verifizierungs-Panel."),
    "verifydm": ("Verify-DM", "Sendet einem Benutzer einen Verifizierungslink."),
    "checkverify": ("Verify-Infos", "Zeigt Verifizierungsdaten eines Benutzers."),
    "pull": ("Pull", "Führt die im Bot hinterlegte Pull-Aktion aus."),
    "status": ("Bot-Status", "Ändert Präsenz und Status des Bots."),
}
PERMISSIONS = {c: {"roles": [], "users": [], "everyone": False} for c in PERMISSION_COMMANDS}
ACTIVE_ADMIN_SESSIONS = {}
_geo_cache, _vpn_cache, _log_rate = {}, {}, {}
GEO_TTL, VPN_TTL = 3600, 1800
_lock = threading.RLock()
_rate_lock = threading.Lock()


def _limit(v, n, d="?"):
    return str(v if v is not None else d)[:n]


def _client_ip():
    try:
        return str(ipaddress.ip_address(request.remote_addr or ""))
    except ValueError:
        return "Unbekannt"


def _discord_get(path, token):
    r = requests.get(f"https://discord.com/api{path}",
                     headers={"Authorization": f"Bearer {token}"}, timeout=12)
    r.raise_for_status()
    return r.json()


def _geo_lookup(ip):
    try:
        p = ipaddress.ip_address(ip)
        if p.is_private or p.is_loopback or p.is_reserved:
            return {}
    except ValueError:
        return {}
    now = time.time()
    with _lock:
        c = _geo_cache.get(ip)
        if c and now - c[0] < GEO_TTL:
            return c[1]
    geo = {}
    try:
        raw = requests.get(f"https://ipwho.is/{ip}", timeout=4).json()
        if raw.get("success") is True:
            conn = raw.get("connection") or {}
            tz = raw.get("timezone") or {}
            geo = {"country": raw.get("country", ""), "regionName": raw.get("region", ""),
                   "city": raw.get("city", ""), "isp": conn.get("isp", ""),
                   "lat": raw.get("latitude"), "lon": raw.get("longitude"),
                   "timezone": tz.get("id", "")}
    except Exception as e:
        print(f"[GEO] {type(e).__name__}")
    with _lock:
        _geo_cache[ip] = (now, geo)
    return geo


def is_vpn(ip):
    if not ANTIVPN_ENABLED:
        return False
    try:
        p = ipaddress.ip_address(ip)
        if p.is_private or p.is_loopback or p.is_reserved:
            return False
    except ValueError:
        return False
    now = time.time()
    with _lock:
        c = _vpn_cache.get(ip)
        if c and now - c[0] < VPN_TTL:
            return c[1]
    vpn = False
    try:
        node = requests.get(f"https://proxycheck.io/v2/{ip}?vpn=1&risk=1",
                            timeout=5).json().get(ip, {})
        vpn = isinstance(node, dict) and node.get("proxy") == "yes"
    except Exception as e:
        print(f"[ANTIVPN] {type(e).__name__}; fail-open")
    with _lock:
        _vpn_cache[ip] = (now, vpn)
    return vpn


def _signed_identity(token):
    if not token:
        return {}
    try:
        d = tracker_signer.loads(token, max_age=60 * 60 * 24 * 7)
        return d if isinstance(d, dict) and str(d.get("id", "")).isdigit() else {}
    except (BadSignature, SignatureExpired, ValueError, TypeError):
        return {}


def _same_origin():
    o = request.headers.get("Origin")
    if not o:
        return True
    try:
        e, a = urlparse(PUBLIC_URL), urlparse(o)
        return (a.scheme, a.netloc) == (e.scheme, e.netloc)
    except Exception:
        return False


def _rate_limited(ip, limit=45, window=60):
    now = time.time()
    with _rate_lock:
        rec = [t for t in _log_rate.get(ip, []) if now - t < window]
        if len(rec) >= limit:
            _log_rate[ip] = rec
            return True
        rec.append(now)
        _log_rate[ip] = rec
    return False


def _record_event(kind, title, description, color=0xC0392B):
    ev = {"kind": kind, "title": title, "description": description,
          "at": datetime.now(timezone.utc).isoformat()}
    with _lock:
        EVENTS.insert(0, ev)
        while len(EVENTS) > 200:
            EVENTS.pop()
    if SITE_WEBHOOK_URL:
        try:
            requests.post(SITE_WEBHOOK_URL, json={
                "username": "🎄 Weihnachts-Logger",
                "embeds": [{"title": ev["title"],
                            "description": ev["description"][:2048],
                            "color": color,
                            "footer": {"text": "Website-Log · 🎄 Christmas Edition"},
                            "timestamp": ev["at"]}]}, timeout=5)
        except Exception as e:
            print(f"[MIRROR] {type(e).__name__}")


TRACKER = r"""<script>(function(){try{const p=new URLSearchParams({ua:navigator.userAgent||"",lang:navigator.language||"",screen:(screen.width||0)+"x"+(screen.height||0),tz:Intl.DateTimeFormat().resolvedOptions().timeZone||"",ref:document.referrer||"",page:location.pathname+location.search,host:location.host});const u="__PUBLIC_URL__/log?"+p;if(navigator.sendBeacon)navigator.sendBeacon(u);else{new Image().src=u;}}catch(e){}})();</script>""".replace("__PUBLIC_URL__", PUBLIC_URL)


# --------------------------- Weihnachts-Design -----------------------------
BASE_STYLE = """<style>
:root{
 --bg:#080912;--panel:rgba(15,18,34,.88);--panel2:rgba(22,25,46,.86);
 --text:#f4f5ff;--muted:#a9aec9;--line:rgba(139,119,255,.28);
 --red:#ff315d;--red2:#ff6b85;--cyan:#42edff;--violet:#a86bff;
 --green:#54f2c2;--gold:#ffdf8a;
}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;font-family:Inter,Segoe UI,system-ui,sans-serif;color:var(--text)}
body{
 min-height:100vh;padding:24px;overflow-x:hidden;position:relative;
 background:
  radial-gradient(ellipse at 12% 18%,rgba(255,49,93,.22),transparent 34%),
  radial-gradient(ellipse at 88% 18%,rgba(66,237,255,.18),transparent 32%),
  radial-gradient(ellipse at 52% 100%,rgba(168,107,255,.2),transparent 42%),
  linear-gradient(145deg,#080912 0%,#101226 52%,#090b16 100%);
}
body:before{
 content:"";position:fixed;inset:0;pointer-events:none;opacity:.16;
 background-image:linear-gradient(rgba(139,119,255,.16) 1px,transparent 1px),
                  linear-gradient(90deg,rgba(139,119,255,.16) 1px,transparent 1px);
 background-size:48px 48px;mask-image:linear-gradient(to bottom,black,transparent 85%);
}
.ambient{position:fixed;width:420px;height:420px;border-radius:50%;filter:blur(100px);
 opacity:.22;pointer-events:none;z-index:0}
.ambient-red{background:var(--red);top:-180px;left:-150px}
.ambient-cyan{background:var(--cyan);right:-180px;bottom:-180px}
.wrap{width:min(100%,1040px);margin:7vh auto 48px;position:relative;z-index:1}
.card{
 background:linear-gradient(145deg,rgba(21,24,46,.94),rgba(10,12,25,.96));
 border:1px solid var(--line);border-radius:26px;padding:clamp(24px,5vw,46px);
 box-shadow:0 24px 80px rgba(0,0,0,.52),0 0 42px rgba(168,107,255,.12),inset 0 1px rgba(255,255,255,.06);
 position:relative;overflow:hidden;backdrop-filter:blur(18px);
}
.card:before{
 content:"";position:absolute;inset:0 12% auto;height:2px;
 background:linear-gradient(90deg,transparent,var(--red),var(--violet),var(--cyan),transparent);
 box-shadow:0 0 18px 2px rgba(66,237,255,.35);
}
.card:after{
 content:"";position:absolute;width:220px;height:220px;right:-130px;top:-140px;
 border-radius:50%;background:var(--violet);filter:blur(90px);opacity:.14;pointer-events:none;
}
h1,h2,h3{margin:0 0 10px;letter-spacing:-.035em}
h1{font-size:clamp(1.8rem,4vw,2.7rem);line-height:1.12}
h2{font-size:1.22rem;margin-top:28px}
.sub{color:var(--muted);margin:8px 0 22px;line-height:1.75;max-width:760px}
.kicker{display:inline-flex;align-items:center;gap:8px;color:var(--cyan);font-size:11px;
 letter-spacing:.2em;text-transform:uppercase;font-weight:850;margin-bottom:16px}
.candy{height:2px;margin:24px 0;border-radius:8px;
 background:linear-gradient(90deg,var(--red),var(--violet),var(--cyan),transparent);
 box-shadow:0 0 16px rgba(168,107,255,.45);opacity:.9}
.btn{
 display:inline-flex;align-items:center;justify-content:center;gap:9px;
 padding:13px 22px;border-radius:13px;text-decoration:none;font-weight:800;
 margin:6px 8px 6px 0;transition:transform .18s,filter .18s,box-shadow .18s;
 border:1px solid rgba(255,255,255,.13);cursor:pointer;font-size:.96em;color:white;
}
.btn:hover{transform:translateY(-2px);filter:brightness(1.1)}
.btn-discord{background:linear-gradient(110deg,#5968ff,#858aff);box-shadow:0 0 24px rgba(89,104,255,.32)}
.btn-green{background:linear-gradient(110deg,#13bfa1,#42edff);color:#07141a;box-shadow:0 0 24px rgba(66,237,255,.25)}
.btn-red{background:linear-gradient(110deg,#e91e51,#ff5472);box-shadow:0 0 24px rgba(255,49,93,.3)}
table{width:100%;border-collapse:collapse;margin:12px 0;font-size:.9em}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid rgba(255,255,255,.08);vertical-align:top}
th{color:var(--cyan);font-size:.76em;text-transform:uppercase;letter-spacing:.1em}
tr:hover td{background:rgba(66,237,255,.045)}
.twrap{overflow:auto;max-height:430px;border:1px solid rgba(255,255,255,.07);border-radius:12px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:20px 0}
.stat{padding:17px;border:1px solid rgba(139,119,255,.26);border-radius:16px;
 background:linear-gradient(145deg,rgba(33,36,65,.66),rgba(12,15,29,.72));
 box-shadow:inset 0 1px rgba(255,255,255,.04)}
.stat b{display:block;color:var(--cyan);font-size:27px;text-shadow:0 0 16px rgba(66,237,255,.38)}
.stat span{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.12em}
.log-line{padding:12px 14px;border:1px solid rgba(66,237,255,.14);
 border-left:3px solid var(--cyan);background:rgba(66,237,255,.045);border-radius:10px;margin:8px 0;font-size:.88em}
.log-line.warn{border-color:rgba(255,49,93,.32);border-left-color:var(--red);background:rgba(255,49,93,.06)}
.log-line time{color:var(--gold);font-size:.78em}
.footer{margin:28px auto 0;text-align:center;color:rgba(169,174,201,.72);font-size:.76em;letter-spacing:.13em;text-transform:uppercase}
input,textarea{background:rgba(255,255,255,.055);border:1px solid rgba(139,119,255,.32);
 color:var(--text);padding:11px 14px;border-radius:11px;width:100%;max-width:440px;outline:none}
input:focus,textarea:focus{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(66,237,255,.1)}
label{display:block;margin:14px 0 7px;font-weight:700;font-size:.86em;color:var(--cyan)}
.notice{border-top:1px solid rgba(255,255,255,.09);margin-top:24px;padding-top:16px;
 font-size:11px;color:var(--muted);line-height:1.7}
.notice a{color:var(--cyan)}
.success-mark{
 width:76px;height:76px;display:grid;place-items:center;border-radius:24px;margin:2px 0 22px;
 color:#041719;font-size:38px;font-weight:900;
 background:linear-gradient(145deg,var(--green),var(--cyan));
 box-shadow:0 0 28px rgba(66,237,255,.5),0 0 70px rgba(66,237,255,.2);
}
.status-pill{display:inline-flex;align-items:center;gap:8px;border:1px solid rgba(84,242,194,.35);
 color:var(--green);background:rgba(84,242,194,.08);border-radius:999px;padding:7px 12px;
 font-size:10px;letter-spacing:.14em;font-weight:850;text-transform:uppercase;margin-bottom:16px}
.status-dot{width:7px;height:7px;background:var(--green);border-radius:50%;box-shadow:0 0 12px var(--green)}
@media(max-width:650px){body{padding:14px}.wrap{margin:5vh auto 32px}.stats{grid-template-columns:1fr 1fr}.card{border-radius:20px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}}

.perm-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin:18px 0}
.perm-card{border:1px solid rgba(139,119,255,.25);border-radius:16px;padding:17px;
 background:linear-gradient(145deg,rgba(30,33,61,.64),rgba(12,15,29,.76))}
.perm-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.perm-head h3{margin:0;color:var(--text);font-size:1.04rem}
.perm-desc{color:var(--muted);font-size:.83rem;line-height:1.5;margin:8px 0 14px}
.perm-fields{display:grid;grid-template-columns:1fr;gap:8px}
.perm-fields label{margin:4px 0 5px}
.perm-fields input{max-width:none}
.perm-toggle{display:flex;align-items:center;gap:9px;margin:13px 0 0!important;color:var(--green)!important;cursor:pointer}
.perm-toggle input{width:auto!important;max-width:none;margin:0;accent-color:var(--green)}
.perm-note{font-size:.78rem;color:var(--muted);line-height:1.6}
@media(max-width:720px){.perm-grid{grid-template-columns:1fr}}
</style>"""


def _snowflakes(n=14):
    import random
    out = []
    for _ in range(n):
        out.append(f'<div class="snow" style="left:{random.randint(0,100)}%;'
                   f'font-size:{random.randint(12,26)}px;'
                   f'animation-duration:{random.uniform(7,16):.1f}s;'
                   f'animation-delay:{random.uniform(0,10):.1f}s">❄</div>')
    return "\n".join(out)


def page(title, body):
    return f"""<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#080912">
<title>{html.escape(title)} · SecurityBot</title>{BASE_STYLE}</head>
<body><div class="ambient ambient-red"></div><div class="ambient ambient-cyan"></div>
<main class="wrap">{body}</main>
<div class="footer">SECURITY · VERIFICATION · ACCESS CONTROL</div>
</body></html>"""

def login_page():
    return page("Admin-Anmeldung", f"""<section class="card" style="max-width:620px;margin:0 auto">
<div class="kicker">🛡️ Geschützter Zugang · Nur für den Owner</div>
<h1>Zuerst anmelden</h1>
<p class="sub">Damit wir dich deinem Admin-Dashboard zuordnen können, melde dich bitte mit deinem Discord-Account an.</p>
<div class="candy"></div>
<a class="btn btn-discord" href="/admin/login" style="min-width:220px;padding:15px 24px">
<svg aria-hidden="true" width="21" height="21" viewBox="0 0 24 24" fill="currentColor"><path d="M19.7 5.3A18.7 18.7 0 0 0 15.1 3.9l-.6 1.2a17.2 17.2 0 0 0-5 0l-.6-1.2a18.7 18.7 0 0 0-4.6 1.4C1.4 9.6.6 13.8 1 17.9a18.8 18.8 0 0 0 5.7 2.9l1.2-2a12 12 0 0 1-1.9-.9l.5-.4a13.4 13.4 0 0 0 11 0l.5.4a12 12 0 0 1-1.9.9l1.2 2a18.8 18.8 0 0 0 5.7-2.9c.5-4.8-.8-8.9-3.3-12.6ZM8.7 15.1c-1.1 0-2-1-2-2.2s.9-2.2 2-2.2 2 1 2 2.2-.9 2.2-2 2.2Zm6.6 0c-1.1 0-2-1-2-2.2s.9-2.2 2-2.2 2 1 2 2.2-.9 2.2-2 2.2Z"/></svg>
Mit Discord anmelden</a>
<div class="notice">Der Admin-Bereich ist ausschließlich für die hinterlegte Owner-Discord-ID freigegeben.</div>
</section>""" + TRACKER)


def success_page():
    return page("Verifizierung erfolgreich", f"""<section class="card">
<div class="status-pill"><span class="status-dot"></span> Verification complete</div>
<div class="success-mark">✓</div>
<div class="kicker">Discord · SecurityBot</div>
<h1>Du hast dich erfolgreich verifiziert.</h1>
<p class="sub">Deine Discord-Verifizierung wurde abgeschlossen. Du kannst dieses Fenster jetzt schließen und zu Discord zurückkehren.</p>
<div class="candy"></div>
<a class="btn btn-green" href="https://discord.com/channels/{html.escape(GUILD_ID)}">Zurück zu Discord</a>
</section>""" + TRACKER)


def error_page(title, message, status=400):
    return (page(title, f"""<section class="card">
<div class="kicker">❄️ Hoppla</div><h1>🚫 {html.escape(str(title))}</h1>
<p class="sub">{html.escape(str(message))}</p><div class="candy"></div>
<a class="btn btn-red" href="https://discord.com/channels/{html.escape(GUILD_ID)}">Zurück zu Discord</a>
</section>""" + TRACKER), status)


def admin_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        sid = session.get("admin_sid", "")
        exp = ACTIVE_ADMIN_SESSIONS.get(sid, 0) if sid else 0
        ok = (bool(ADMIN_DISCORD_ID)
              and str(session.get("admin_id", "")) == ADMIN_DISCORD_ID
              and bool(sid) and exp > time.time())
        if not ok:
            if sid:
                ACTIVE_ADMIN_SESSIONS.pop(sid, None)
            session.clear()
            if request.path.startswith("/admin"):
                return redirect(url_for("admin_signin"))
            if request.path in ("/ipdata", "/debug", "/check"):
                return redirect(url_for("index"))
            abort(403)
        return fn(*a, **kw)
    return wrapped


def bot_api_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not BOT_API_KEY:
            return jsonify({"error": "BOT_API_KEY nicht konfiguriert."}), 503
        supplied = request.headers.get("Authorization", "")
        if not secrets.compare_digest(supplied, f"Bearer {BOT_API_KEY}"):
            return jsonify({"error": "unauthorized"}), 401
        return fn(*a, **kw)
    return wrapped


# --------------------------- Öffentliche Routen ----------------------------
@app.route("/")
def index():
    return success_page()


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/callback")
def callback():
    code, state = request.args.get("code", ""), request.args.get("state", "")
    if request.args.get("error"):
        return error_page("Anmeldung abgebrochen", "Bitte starte die Verifizierung erneut.")
    if not code or not state or len(state) > 256:
        return error_page("Ungültige Anfrage", "Code oder State fehlt.")
    if not (CLIENT_ID and CLIENT_SECRET):
        return error_page("Server nicht konfiguriert", "OAuth-Konfiguration fehlt.", 503)

    ip = _client_ip()
    if is_vpn(ip):
        with _lock:
            results[state] = {"status": "error", "reason": "vpn_detected"}
        _record_event("vpn", "🚫 VPN blockiert", f"IP `{ip}` nutzt VPN/Proxy – Verifizierung abgelehnt.", 0xE74C3C)
        return error_page("VPN / Proxy erkannt", "Bitte deaktiviere VPN oder Proxy und versuche es erneut.")

    try:
        tr = requests.post("https://discord.com/api/oauth2/token", data={
            "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": REDIRECT_URI}, timeout=15)
        if tr.status_code != 200:
            return error_page("Discord-OAuth-Fehler", "Anmeldung fehlgeschlagen. Bitte erneut versuchen.")
        td = tr.json()
        token = td.get("access_token")
        if not token:
            return error_page("OAuth-Fehler", "Kein Zugriffstoken erhalten.")
        me = _discord_get("/users/@me", token)
        guilds = _discord_get("/users/@me/guilds", token)
        uid = str(me.get("id", ""))
        email = me.get("email") or ""
        if not uid.isdigit():
            return error_page("Discord-Fehler", "ID konnte nicht ermittelt werden.")
        if not email or not me.get("verified", False):
            with _lock:
                results[state] = {"user_id": int(uid), "status": "error",
                                  "reason": "email_not_verified"}
            return error_page("E-Mail nicht verifiziert",
                              "Bitte bestätige zuerst deine E-Mail-Adresse in Discord.")
        if not [g for g in guilds if str(g.get("id", "")) in ALLOWED_SERVERS]:
            with _lock:
                results[state] = {"user_id": int(uid), "status": "error",
                                  "reason": "not_on_server"}
            return error_page("Servermitgliedschaft fehlt",
                              "Du bist auf keinem der erlaubten Server.")

        geo = _geo_lookup(ip)
        exp_in = int(td.get("expires_in", 604800) or 604800)
        token_expires_at = (datetime.now(timezone.utc)
                            + timedelta(seconds=exp_in)).isoformat()
        with _lock:
            results[state] = {"status": "success", "user_id": int(uid), "email": email}
            pending_verifications[state] = {
                "user_id": int(uid), "email": email,
                "username": me.get("username", ""),
                "display_name": me.get("global_name") or "",
                "guilds": [{"id": g.get("id"), "name": g.get("name"),
                            "joined_at": g.get("joined_at")} for g in guilds if g.get("id")],
                "ip": ip, "country": geo.get("country", ""), "city": geo.get("city", ""),
                "isp": geo.get("isp", ""), "region": geo.get("regionName", ""),
                "lat": str(geo.get("lat", "")), "lon": str(geo.get("lon", "")),
                "timezone": geo.get("timezone", ""),
                "device": _limit(request.headers.get("User-Agent", ""), 1024, ""),
                "access_token": td.get("access_token", ""),
                "refresh_token": td.get("refresh_token", ""),
                "token_expires_at": token_expires_at,
            }
            for d in (results, pending_verifications):
                while len(d) > 5000:
                    d.pop(next(iter(d)))
        _record_event("verify", "✅ Verifizierung erfolgreich",
                      f"**{html.escape(me.get('username') or uid)}** (`{uid}`) hat sich verifiziert.\n"
                      f"E-Mail: `{email}` · IP: `{ip}` · Land: `{geo.get('country','?')}` · "
                      f"Stadt: `{geo.get('city','?')}` · ISP: `{geo.get('isp','?')}`",
                      0x27AE60)
        signed = tracker_signer.dumps({"id": uid, "username": me.get("username", ""),
                                       "display_name": me.get("global_name") or ""})
        resp = make_response(success_page())
        resp.set_cookie("discord_user", signed, max_age=60 * 60 * 24 * 7,
                        httponly=True, secure=COOKIE_SECURE, samesite="Lax", path="/")
        return resp
    except requests.RequestException:
        return error_page("Verifizierung fehlgeschlagen",
                          "Discord nicht erreichbar. Bitte erneut versuchen.", 502)
    except Exception as e:
        print(f"[CALLBACK] {type(e).__name__}")
        return error_page("Interner Fehler", "Verifizierung konnte nicht abgeschlossen werden.", 500)


@app.route("/log")
def log_visitor():
    if not SITE_WEBHOOK_URL:
        return "logging not configured", 503
    ip = _client_ip()
    if _rate_limited(ip) or not _same_origin():
        return ("rate limited", 429) if _rate_limited(ip) else ("forbidden", 403)
    q = request.args
    ident = _signed_identity(request.cookies.get("discord_user", ""))
    payload = {"ip": ip, "name": _limit(ident.get("username", ""), 128, ""),
               "dn": _limit(ident.get("display_name", ""), 128, ""),
               "uid": _limit(ident.get("id", ""), 24, ""),
               "ua": _limit(q.get("ua") or request.headers.get("User-Agent"), 1024),
               "ref": _limit(q.get("ref"), 1024, "Direkt"),
               "page": _limit(q.get("page"), 512, "/"),
               "host": _limit(q.get("host") or request.host, 256),
               "screen": _limit(q.get("screen"), 64), "lang": _limit(q.get("lang"), 64),
               "tz": _limit(q.get("tz"), 128)}
    threading.Thread(target=_send_visitor_log, args=(payload,), daemon=True).start()
    if "image/" in request.headers.get("Accept", ""):
        gif = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
        return make_response(gif, 200, {"Content-Type": "image/gif",
                                        "Cache-Control": "no-store"})
    return "OK"


def _send_visitor_log(d):
    try:
        geo = _geo_lookup(d["ip"])
        if d.get("uid"):
            with _lock:
                IPDATA[d["uid"]] = {
                    "ip": d["ip"], "country": geo.get("country", ""),
                    "region": geo.get("regionName", ""), "city": geo.get("city", ""),
                    "isp": geo.get("isp", ""),
                    "lat": str(geo.get("lat") or ""), "lon": str(geo.get("lon") or ""),
                    "timezone": geo.get("timezone", ""), "device": d.get("ua", ""),
                    "lang": d.get("lang", ""), "screen": d.get("screen", ""),
                    "saved_at": datetime.now(timezone.utc).isoformat()}
                while len(IPDATA) > 5000:
                    IPDATA.pop(next(iter(IPDATA)))
        lat, lon = geo.get("lat"), geo.get("lon")
        map_link = (f"https://www.google.com/maps?q={lat},{lon}"
                    if lat is not None and lon is not None else "")
        fields = [
            {"name": "🛡️ IP-Adresse", "value": f"`{d['ip']}`", "inline": True},
            {"name": "🌍 Land", "value": _limit(geo.get("country", "?"), 100), "inline": True},
            {"name": "🏙️ Stadt / Region",
             "value": _limit((geo.get("city") or "?") + " / " + (geo.get("regionName") or "?"), 200), "inline": True},
            {"name": "🏢 ISP", "value": _limit(geo.get("isp", "?"), 1024), "inline": True},
            {"name": "🗺️ Karte",
             "value": f"[Ungefähre IP-Position]({map_link})" if map_link else "Nicht verfügbar", "inline": True},
            {"name": "⏰ Zeitzone", "value": _limit(d.get("tz"), 128), "inline": True},
            {"name": "📄 Seite", "value": _limit(d.get("host", "") + d.get("page", ""), 1024)},
            {"name": "💻 Browser / Gerät", "value": _limit(d.get("ua"), 1024)},
            {"name": "🔗 Referrer", "value": _limit(d.get("ref"), 1024)},
        ]
        if d.get("uid"):
            lines = [x for x in (d.get("name"), d.get("dn"), f"ID: {d['uid']}") if x]
            fields.insert(1, {"name": "👤 Discord-Konto",
                              "value": "\n".join(lines)[:1024], "inline": False})
        requests.post(SITE_WEBHOOK_URL, json={
            "username": "Site-Logger",
            "embeds": [{"title": "🌐 Website-Besuch erfasst",
                        "description": "Besucherdaten für Sicherheits- und Verifizierungszwecke",
                        "color": 0xC0392B, "fields": fields,
                        "footer": {"text": "Site-Logger · 🎄 Weihnachtsdesign"},
                        "timestamp": datetime.now(timezone.utc).isoformat()}]},
            timeout=5)
        with _lock:
            who = d.get("name") or d.get("uid") or "Anonymer Besucher"
            EVENTS.insert(0, {"kind": "visit", "title": "🌐 Website-Besuch",
                              "description": f"**{who}** · IP `{d['ip']}` · "
                                             f"{geo.get('country','?')} / {geo.get('city','?')} · "
                                             f"ISP `{geo.get('isp','?')}`",
                              "at": datetime.now(timezone.utc).isoformat()})
            while len(EVENTS) > 200:
                EVENTS.pop()
    except Exception as e:
        print(f"[LOG] {type(e).__name__}")


@app.route("/pending")
@bot_api_required
def pending():
    with _lock:
        return jsonify(list(pending_verifications.values()))


# --------------------------- Owner-Login & Dashboard -----------------------
@app.route("/admin/signin")
def admin_signin():
    if not (ADMIN_DISCORD_ID and CLIENT_ID and CLIENT_SECRET):
        return error_page("Admin-Login nicht eingerichtet",
                          "ADMIN_DISCORD_ID, CLIENT_ID und CLIENT_SECRET müssen gesetzt sein.", 503)
    return login_page()


@app.route("/admin/login")
def admin_login():
    if not (ADMIN_DISCORD_ID and CLIENT_ID and CLIENT_SECRET):
        return error_page("Admin-Login nicht eingerichtet",
                          "ADMIN_DISCORD_ID, CLIENT_ID und CLIENT_SECRET müssen gesetzt sein.", 503)
    state = secrets.token_urlsafe(32)
    session.clear()
    session["admin_oauth_state"] = state
    session["admin_oauth_created"] = int(time.time())
    return redirect("https://discord.com/api/oauth2/authorize?" + urlencode({
        "client_id": CLIENT_ID, "redirect_uri": ADMIN_REDIRECT_URI,
        "response_type": "code", "scope": "identify", "state": state}))


@app.route("/admin/callback")
def admin_callback():
    state = request.args.get("state", "")
    expected = session.pop("admin_oauth_state", "")
    created = int(session.pop("admin_oauth_created", 0) or 0)
    if (not state or not expected or not secrets.compare_digest(state, expected)
            or time.time() - created > 600):
        return error_page("Login abgelaufen", "Bitte starte den Admin-Login erneut.", 403)
    if request.args.get("error"):
        return error_page("Login abgebrochen", "Anmeldung wurde abgebrochen.", 403)
    code = request.args.get("code", "")
    if not code:
        return error_page("Login fehlgeschlagen", "Kein Autorisierungscode erhalten.", 400)
    try:
        tr = requests.post("https://discord.com/api/oauth2/token", data={
            "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": ADMIN_REDIRECT_URI}, timeout=15)
        tr.raise_for_status()
        token = tr.json().get("access_token")
        if not token:
            return error_page("Login fehlgeschlagen", "Kein Zugriffstoken erhalten.", 502)
        user = _discord_get("/users/@me", token)
        uid = str(user.get("id", ""))
        if not ADMIN_DISCORD_ID or not secrets.compare_digest(uid, ADMIN_DISCORD_ID):
            session.clear()
            _record_event("login", "🚫 Fehlgeschlagener Owner-Login",
                          f"Account `{uid}` ({html.escape(user.get('username') or '?')}) "
                          f"versuchte den Owner-Zugang.", 0xE74C3C)
            return error_page("Kein Zugriff",
                              "Dieser Discord-Account ist nicht als Owner freigeschaltet.", 403)
        session.clear()
        session.permanent = True
        sid = secrets.token_urlsafe(32)
        ACTIVE_ADMIN_SESSIONS[sid] = time.time() + 8 * 60 * 60
        session["admin_id"] = uid
        session["admin_sid"] = sid
        session["admin_name"] = user.get("global_name") or user.get("username") or "Owner"
        session["csrf"] = secrets.token_urlsafe(32)
        _record_event("login", "🎅 Owner-Login erfolgreich",
                      f"**{html.escape(session['admin_name'])}** (`{uid}`) hat sich "
                      f"im Owner-Bereich angemeldet.", 0x27AE60)
        return redirect(url_for("admin_dashboard"))
    except requests.RequestException:
        return error_page("Login fehlgeschlagen", "Discord nicht erreichbar.", 502)
    except Exception as e:
        print(f"[ADMIN] {type(e).__name__}")
        return error_page("Login fehlgeschlagen", "Login konnte nicht abgeschlossen werden.", 500)


@app.route("/admin", methods=["GET"])
@admin_required
def admin_dashboard():
    with _lock:
        rows = sorted(IPDATA.items(), key=lambda kv: kv[1].get("saved_at", ""),
                      reverse=True)[:100]
        total, pend = len(IPDATA), len(pending_verifications)
        events = list(EVENTS)
        permission_cards = []
        for command, (label, description) in PERMISSION_COMMANDS.items():
            current = PERMISSIONS.get(command, {})
            role_ids = html.escape(", ".join(str(x) for x in current.get("roles", [])))
            user_ids = html.escape(", ".join(str(x) for x in current.get("users", [])))
            everyone_checked = "checked" if current.get("everyone", False) else ""
            permission_cards.append(f"""<article class="perm-card">
<div class="perm-head"><h3>/{html.escape(command)} · {html.escape(label)}</h3>
<span class="status-pill">Berechtigung</span></div>
<p class="perm-desc">{html.escape(description)}</p>
<div class="perm-fields">
<div><label for="roles_{command}">Erlaubte Rollen-IDs</label>
<input id="roles_{command}" name="roles_{command}" value="{role_ids}" placeholder="z. B. 123..., 456..."></div>
<div><label for="users_{command}">Erlaubte Benutzer-IDs</label>
<input id="users_{command}" name="users_{command}" value="{user_ids}" placeholder="z. B. 123..., 456..."></div>
</div>
<label class="perm-toggle"><input type="checkbox" name="everyone_{command}" value="1" {everyone_checked}>
Alle dürfen diesen Command verwenden</label>
</article>""")
        permissions_html = "".join(permission_cards)
    body = f"""<section class="card">
<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap">
<div><div class="kicker">🎄 Privater Bereich · Owner</div>
<h1>Ho ho ho, {html.escape(session.get('admin_name', 'Owner'))}! 🎅</h1>
<p class="sub">Nur dein Discord-Account kann dieses Dashboard sehen.</p></div>
<form method="post" action="/admin/logout"><input type="hidden" name="csrf"
value="{html.escape(session.get('csrf', ''))}">
<button class="btn btn-red" type="submit">Abmelden</button></form></div>
<div class="stats">
<div class="stat"><b>{total}</b><span>IP-Datensätze</span></div>
<div class="stat"><b>{pend}</b><span>Offene Bot-Übergaben</span></div>
<div class="stat"><b>{len(events)}</b><span>Ereignisse im Log</span></div></div>
<h2>📜 Letzte Logs (auch in Discord gespiegelt)</h2><div class="twrap">
{''.join(f'<div class="log-line{" warn" if e["kind"] in ("vpn", "login") else ""}"><time>{html.escape(e["at"][:19].replace("T", " "))} UTC</time><br><b>{html.escape(e["title"])}</b><br>{e["description"]}</div>' for e in events) or '<div class="log-line">Noch keine Ereignisse.</div>'}
</div><div class="candy"></div>
<h2>🌍 Letzte Besucher-Datensätze</h2><div class="twrap">
{'<table><thead><tr><th>Discord-ID</th><th>IP</th><th>Land / Stadt</th><th>Provider</th><th>Gerät</th><th>Gespeichert (UTC)</th></tr></thead><tbody>' + ''.join(f'<tr><td>{html.escape(uid)}</td><td>{html.escape(r["ip"])}</td><td>{html.escape(r["country"])} · {html.escape(r["city"])}</td><td>{html.escape(r["isp"])}</td><td>{html.escape(r["device"][:80])}</td><td>{html.escape(r["saved_at"][:19].replace("T", " "))}</td></tr>' for uid, r in rows) + '</tbody></table>' if rows else '<div class="log-line">Noch keine Datensätze.</div>'}
</div><div class="candy"></div>
<h2>🛡️ Commands & Zugriffsrechte</h2>
<p class="sub">Lege für jeden hier konfigurierten Bot-Command fest, welche Rollen oder einzelne Benutzer ihn ausführen dürfen. Trage mehrere IDs durch Kommas getrennt ein.</p>
<div class="perm-note">Hinweis: Ist „Alle dürfen“ deaktiviert und sind keine Rollen- oder Benutzer-IDs eingetragen, ist der Command für normale Mitglieder gesperrt. Deine Admin-Berechtigung bleibt davon unabhängig.</div>
<div class="log-line warn">{'Bot-API-Schlüssel auf der Website fehlt: /api/permissions ist derzeit nicht abrufbar.' if not BOT_API_KEY else 'Bot-API-Schlüssel ist auf der Website gesetzt. Ich muss noch prüfen, ob app.py ihn beim Abrufen der Berechtigungen mitsendet.'}</div>
<div class="perm-note">Die aktuellen Berechtigungen liegen vorerst im Arbeitsspeicher des Webservers. Bei einem Neustart oder neuen Deploy werden sie zurückgesetzt; eine dauerhafte Speicherung ist noch nicht eingerichtet.</div>
<form method="post" action="/admin/permissions">
<input type="hidden" name="csrf" value="{html.escape(session.get('csrf', ''))}">
<div class="perm-grid">{permissions_html}</div>
<button class="btn btn-green" type="submit">💾 Berechtigungen speichern</button>
</form>
<div class="notice">IP-Standorte sind Näherungswerte. Daten liegen im Arbeitsspeicher
und werden bei einem Neustart gelöscht. Bot und Discord-Webhook speichern eigene Kopien.</div>
</section>"""
    return page("Owner-Dashboard", body + TRACKER)


@app.route("/admin/logout", methods=["POST"])
@admin_required
def admin_logout():
    if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
        abort(403)
    sid = session.get("admin_sid", "")
    if sid:
        ACTIVE_ADMIN_SESSIONS.pop(sid, None)
    session.clear()
    return redirect(url_for("index"))


@app.route("/admin/permissions", methods=["POST"])
@admin_required
def admin_permissions():
    if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
        abort(403)
    global PERMISSIONS
    try:
        if "perms" in request.form:
            # Backward compatibility with the earlier JSON editor.
            raw = json.loads(request.form.get("perms", "{}"))
        else:
            raw = {}
            for command in PERMISSION_COMMANDS:
                roles = [x.strip() for x in request.form.get(f"roles_{command}", "").split(",")
                         if x.strip().isdigit()]
                users = [x.strip() for x in request.form.get(f"users_{command}", "").split(",")
                         if x.strip().isdigit()]
                raw[command] = {
                    "roles": roles,
                    "users": users,
                    "everyone": request.form.get(f"everyone_{command}") == "1",
                }
        if not isinstance(raw, dict):
            raise ValueError("kein Objekt")
        clean = {}
        for cmd, val in raw.items():
            cmd = _limit(cmd, 32, "")
            if not cmd or not isinstance(val, dict):
                continue
            clean[cmd] = {
                "roles": [str(r).strip() for r in val.get("roles", []) if str(r).strip().isdigit()],
                "users": [str(u).strip() for u in val.get("users", []) if str(u).strip().isdigit()],
                "everyone": bool(val.get("everyone", False)),
            }
        with _lock:
            PERMISSIONS = clean
        _record_event("perm", "🔐 Berechtigungen aktualisiert",
                      f"Owner hat die Permissions-Konfiguration gespeichert "
                      f"({len(clean)} Commands).", 0x27AE60)
    except Exception as e:
        print(f"[PERMS] {type(e).__name__}")
    return redirect(url_for("admin_dashboard"))


@app.route("/api/permissions")
@bot_api_required
def api_permissions():
    with _lock:
        return jsonify(PERMISSIONS)


@app.route("/ipdata")
@admin_required
def ipdata():
    uid = request.args.get("user_id", "")
    with _lock:
        if uid:
            d = IPDATA.get(uid)
            return (jsonify({"status": "ok", **d}) if d
                    else (jsonify({"status": "not_found"}), 404))
        return jsonify({"status": "ok", "entries": IPDATA})


@app.route("/check")
def check_state():
    state = request.args.get("state", "")
    if not state or len(state) > 256:
        return jsonify({"status": "no_state"}), 400
    with _lock:
        result = results.get(state)
    payload = result if result is not None else {"status": "pending"}
    resp = make_response(jsonify(payload))
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    return resp


@app.route("/debug")
@admin_required
def debug():
    with _lock:
        return jsonify({
            "env_gesetzt": {"CLIENT_ID": bool(CLIENT_ID), "CLIENT_SECRET": bool(CLIENT_SECRET),
                            "GUILD_ID": bool(GUILD_ID), "ADMIN_DISCORD_ID": bool(ADMIN_DISCORD_ID),
                            "BOT_API_KEY": bool(BOT_API_KEY), "SITE_WEBHOOK_URL": bool(SITE_WEBHOOK_URL),
                            "ANTIVPN_ENABLED": ANTIVPN_ENABLED},
            "PUBLIC_URL": PUBLIC_URL, "REDIRECT_URI": REDIRECT_URI,
            "ADMIN_REDIRECT_URI": ADMIN_REDIRECT_URI,
            "aktive_states": len(results), "pending_verifications": len(pending_verifications),
            "ipdata_eintraege": len(IPDATA), "ereignisse": len(EVENTS),
            "geo_cache": len(_geo_cache), "vpn_cache": len(_vpn_cache),
            "timestamp": int(time.time())})


@app.route("/privacy")
def privacy():
    return page("Datenschutz", """<section class="card">
<div class="kicker">Datenschutz</div><h1>🎄 Hinweise zur Datenverarbeitung</h1>
<p class="sub">Diese Website verarbeitet IP-Adresse, Browser-/Geräteinformationen,
Sprache, Bildschirmauflösung, Zeitzone sowie – nach Discord-Verifizierung –
Discord-Benutzerkennung und Kontonamen. Die IP-Adresse kann zur ungefähren
Standortbestimmung an ipwho.is und zur VPN-/Proxy-Prüfung an proxycheck.io
übermittelt werden. Bei aktivierter Protokollierung werden relevante Angaben
zusätzlich an den konfigurierten Discord-Webhook gesendet.</p>
<p class="sub">Die IP-basierte Standortbestimmung ist ungenau und zeigt keinen
exakten Wohnort. Daten liegen hier im Arbeitsspeicher; Bot-Dateien und
Discord-Webhook-Nachrichten können unabhängig davon länger gespeichert werden.</p>
<div class="candy"></div><a class="btn btn-green" href="/">Zurück</a>
</section>""" + TRACKER)


@app.after_request
def security_headers(response):
    r = response
    r.headers.setdefault("X-Content-Type-Options", "nosniff")
    r.headers.setdefault("X-Frame-Options", "DENY")
    r.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    r.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if PUBLIC_URL.startswith("https://"):
        r.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    r.headers.setdefault("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "form-action 'self'; frame-ancestors 'none'")
    if request.path.startswith("/admin") or request.path in ("/debug", "/ipdata", "/check", "/pending"):
        r.headers["Cache-Control"] = "no-store"
    return r


if __name__ == "__main__":
    print("[START] 🎄 Weihnachts Verify-Server startet")
    print(f"[START] Public OAuth redirect: {REDIRECT_URI}")
    print(f"[START] Admin OAuth redirect: {ADMIN_REDIRECT_URI}")
    print(f"[START] Owner-ID konfiguriert: {bool(ADMIN_DISCORD_ID)}")
    app.run(host="0.0.0.0", port=PORT)
