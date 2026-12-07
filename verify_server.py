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
PERMISSIONS = {c: {"roles": [], "users": [], "everyone": False} for c in
               ("ban", "kick", "timeout", "untimeout", "unban", "clear",
                "write", "dmuser", "pull")}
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
:root{color-scheme:dark;--red:#c0392b;--red2:#e74c3c;--green:#27ae60;--green2:#2ecc71;--gold:#e7c477;--white:#f6f3e7;--muted:#b8c4b8;--line:rgba(46,204,113,.22)}
*{box-sizing:border-box}html,body{margin:0;font-family:Inter,Segoe UI,system-ui,sans-serif;color:var(--white)}
body{min-height:100vh;padding:24px;overflow-x:hidden;background:
 radial-gradient(ellipse at 20% 15%,rgba(46,204,113,.16),transparent 45%),
 radial-gradient(ellipse at 80% 20%,rgba(231,76,60,.20),transparent 42%),
 linear-gradient(160deg,#101a13,#0d1410 55%,#131a14)}
body:before{content:"🎄 🎄 🎄 ✦ 🎄 🎄";position:fixed;left:0;right:0;bottom:-12px;font-size:44px;letter-spacing:1.4em;white-space:nowrap;opacity:.28;filter:blur(3px);pointer-events:none}
.garland{position:fixed;top:0;left:0;right:0;height:26px;z-index:5;pointer-events:none}
.garland .wire{position:absolute;top:8px;left:0;right:0;height:3px;background:repeating-linear-gradient(90deg,#5b3d2e 0 10px,#7a523c 10px 20px)}
.bulb{position:absolute;top:14px;width:9px;height:12px;border-radius:50% 50% 50% 50%/60% 60% 40% 40%;box-shadow:0 0 8px 2px currentColor;animation:tw 1.6s infinite alternate}
.b1{left:6%;color:#e74c3c}.b2{left:16%;color:#2ecc71;animation-delay:.3s}.b3{left:26%;color:#f6d76b;animation-delay:.6s}.b4{left:36%;color:#e74c3c;animation-delay:.9s}.b5{left:46%;color:#2ecc71;animation-delay:1.2s}.b6{left:56%;color:#f6d76b;animation-delay:.2s}.b7{left:66%;color:#e74c3c;animation-delay:.5s}.b8{left:76%;color:#2ecc71;animation-delay:.8s}.b9{left:86%;color:#f6d76b;animation-delay:1.1s}.b10{left:94%;color:#e74c3c;animation-delay:.4s}
@keyframes tw{from{opacity:.55;transform:scale(.85)}to{opacity:1;transform:scale(1.15)}}
.wrap{max-width:1000px;margin:60px auto 40px;position:relative;z-index:2}
.card{background:linear-gradient(170deg,rgba(23,33,26,.94),rgba(13,20,16,.94));border:1px solid var(--line);border-radius:18px;padding:36px 32px;box-shadow:0 18px 50px rgba(0,0,0,.55);position:relative;overflow:hidden}
.card:before{content:"";position:absolute;top:0;left:0;right:0;height:6px;background:repeating-linear-gradient(90deg,#c0392b 0 40px,#f6d76b 40px 60px,#27ae60 60px 100px)}
h1,h2,h3{margin:0 0 8px}h1{font-size:1.9em}h2{font-size:1.25em;margin-top:22px}
.sub{color:var(--muted);margin:4px 0 20px;line-height:1.6}
.candy{height:10px;margin:20px 0;border-radius:8px;background:repeating-linear-gradient(-45deg,#e74c3c 0 16px,#fff 16px 32px);opacity:.9}
.btn{display:inline-block;padding:13px 28px;border-radius:12px;text-decoration:none;font-weight:700;margin:6px 8px 6px 0;transition:.18s;border:none;cursor:pointer;font-size:1em}
.btn-discord{background:#5865F2;color:#fff}.btn-discord:hover{background:#4752c4}
.btn-green{background:#27ae60;color:#fff}.btn-green:hover{background:#2ecc71}
.btn-red{background:#c0392b;color:#fff}.btn-red:hover{background:#e74c3c}
table{width:100%;border-collapse:collapse;margin:12px 0;font-size:.9em}
th,td{padding:9px 10px;text-align:left;border-bottom:1px solid rgba(255,255,255,.07)}
th{color:var(--gold);font-size:.8em;text-transform:uppercase;letter-spacing:.06em}
tr:hover td{background:rgba(46,204,113,.05)}
.twrap{overflow:auto;max-height:430px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:16px 0}
.stat{padding:14px;border:1px solid var(--line);border-radius:13px;background:rgba(13,20,16,.7)}
.stat b{display:block;color:var(--gold);font-size:25px}.stat span{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.1em}
.log-line{padding:9px 12px;border-left:3px solid var(--green2);background:rgba(46,204,113,.06);border-radius:8px;margin:7px 0;font-size:.88em}
.log-line.warn{border-color:var(--red2);background:rgba(231,76,60,.07)}
.log-line time{color:var(--gold);font-size:.78em}
.footer{margin-top:30px;text-align:center;color:var(--muted);font-size:.85em}
.snow{position:fixed;top:-12px;z-index:1;color:#fff;opacity:.7;animation:fall linear infinite;pointer-events:none}
@keyframes fall{to{transform:translateY(105vh) rotate(360deg)}}
input{background:rgba(255,255,255,.06);border:1px solid var(--line);color:#fff;padding:10px 14px;border-radius:10px;width:100%;max-width:420px}
label{display:block;margin:12px 0 6px;font-weight:600;font-size:.88em;color:var(--gold)}
.kicker{color:var(--gold);font-size:11px;letter-spacing:.2em;text-transform:uppercase;font-weight:800;margin-bottom:14px}
.notice{border-top:1px solid rgba(255,255,255,.08);margin-top:22px;padding-top:15px;font-size:11px;color:var(--muted);line-height:1.6}.notice a{color:var(--gold)}
@media(max-width:600px){.wrap{margin-top:44px}.card{padding:24px 18px}.stats{grid-template-columns:1fr 1fr}}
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
    bulbs = "".join(f'<div class="bulb b{i}"></div>' for i in range(1, 11))
    return f"""<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} · 🎄 SecurityBot</title>{BASE_STYLE}</head>
<body><div class="garland"><div class="wire"></div>{bulbs}</div>
{_snowflakes()}<div class="wrap">{body}</div>
<div class="footer">🎄 ❄️ 🎁 Fröhliche Weihnachten · SecurityBot 🎁 ❄️ 🎄</div>
</body></html>"""


def login_page():
    return page("Owner-Login", f"""<section class="card">
<div class="kicker">🎁 Geschützter Zugang · Nur für den Owner</div>
<h1>🎄 Owner-Login</h1>
<p class="sub">Melde dich mit deinem Discord-Account an. Zugriff erhält
<strong>ausschließlich</strong> die hinterlegte Owner-Discord-ID.</p>
<div class="candy"></div>
<a class="btn btn-discord" href="/admin/login">🎅 Mit Discord anmelden</a>
<div class="notice">Aus Sicherheitsgründen werden IP-Adresse, Geräteinfos und ein
ungefährer Standort verarbeitet. <a href="/privacy">Datenschutzhinweise</a>.</div>
</section>""" + TRACKER)


def success_page():
    return page("Erfolgreich", f"""<section class="card">
<div class="kicker">🎉 Fertig!</div><h1>🎄 Verifizierung erfolgreich</h1>
<p class="sub">Dein Discord-Konto wurde bestätigt. Du kannst dieses Fenster
schließen und zu Discord zurückkehren.</p><div class="candy"></div>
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
            if request.path.startswith("/admin") or request.path in ("/ipdata", "/debug", "/check"):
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
    if ADMIN_DISCORD_ID and str(session.get("admin_id", "")) == ADMIN_DISCORD_ID:
        return redirect(url_for("admin_dashboard"))
    return login_page()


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
        perms = json.dumps(PERMISSIONS, ensure_ascii=False, indent=2)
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
<h2>🔐 Berechtigungen (Befugnisse je Command)</h2>
<p class="sub">Pro Command: erlaubte <b>Rollen-IDs</b> (kommagetrennt), erlaubte
<b>User-IDs</b> (kommagetrennt) und ob <b>everyone</b> ihn nutzen darf.
Der Bot lädt diese Einstellungen automatisch und erzwingt sie.</p>
<form method="post" action="/admin/permissions">
<input type="hidden" name="csrf" value="{html.escape(session.get('csrf', ''))}">
<label>Konfiguration (JSON)</label>
<textarea name="perms" style="width:100%;max-width:760px;min-height:260px;background:rgba(255,255,255,.06);border:1px solid var(--line);color:#fff;padding:12px;border-radius:10px;font-family:monospace;font-size:.85em">{html.escape(perms)}</textarea><br><br>
<button class="btn btn-green" type="submit">💾 Speichern</button>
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
        raw = json.loads(request.form.get("perms", "{}"))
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
@admin_required
def check_state():
    state = request.args.get("state", "")
    if not state:
        return jsonify({"status": "no_state"}), 400
    with _lock:
        r = results.get(state)
    if r is None:
        return jsonify({"status": "pending"})
    resp = make_response(jsonify(r))
    resp.headers["Cache-Control"] = "no-store"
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
