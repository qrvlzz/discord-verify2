import base64
import html
import ipaddress
import json
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlencode, urlparse

import requests
from flask import (
    Flask, abort, jsonify, make_response, redirect, render_template_string,
    request, session, url_for,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.middleware.proxy_fix import ProxyFix

# ---------------------------------------------------------------------------
# Konfiguration
# ---------------------------------------------------------------------------
CLIENT_ID = os.getenv("CLIENT_ID", "").strip()
CLIENT_SECRET = os.getenv("CLIENT_SECRET", "").strip()
GUILD_ID = os.getenv("GUILD_ID", "").strip()
PUBLIC_URL = (os.getenv("PUBLIC_URL") or os.getenv("RENDER_EXTERNAL_URL") or "http://localhost:5000").rstrip("/")
ALLOWED_SERVERS_RAW = os.getenv("ALLOWED_SERVERS", GUILD_ID)
ALLOWED_SERVERS = {x.strip() for x in ALLOWED_SERVERS_RAW.split(",") if x.strip().isdigit()}

ADMIN_DISCORD_ID = os.getenv("ADMIN_DISCORD_ID", "").strip()
BOT_API_KEY = os.getenv("BOT_API_KEY", "").strip()
SECRET_KEY = os.getenv("SECRET_KEY", "").strip()
SITE_WEBHOOK_URL = os.getenv("SITE_WEBHOOK_URL", "").strip()
ANTIVPN_ENABLED = os.getenv("ANTIVPN_ENABLED", "1") == "1"
TRUSTED_PROXY_HOPS = max(0, min(3, int(os.getenv("TRUSTED_PROXY_HOPS", "1"))))
COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "1") == "1"
PORT = int(os.getenv("PORT", "5000"))

if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY fehlt oder ist zu kurz. Bitte einen zufälligen Schlüssel mit mindestens 32 Zeichen setzen.")
if ADMIN_DISCORD_ID and not ADMIN_DISCORD_ID.isdigit():
    raise RuntimeError("ADMIN_DISCORD_ID muss eine numerische Discord-ID sein.")
if BOT_API_KEY and len(BOT_API_KEY) < 32:
    raise RuntimeError("BOT_API_KEY muss mindestens 32 Zeichen lang sein.")

REDIRECT_URI = f"{PUBLIC_URL}/callback"
ADMIN_REDIRECT_URI = f"{PUBLIC_URL}/admin/callback"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_NAME="xmas_admin_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=16 * 1024,
)

if TRUSTED_PROXY_HOPS:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXY_HOPS, x_proto=TRUSTED_PROXY_HOPS)

tracker_signer = URLSafeTimedSerializer(SECRET_KEY, salt="discord-tracker-v1")

# In-Memory-Daten
results = {}                    # state -> OAuth-Ergebnis (Owner-only /check)
pending_verifications = {}      # state -> Bot-Übergabe (via /pending)
IPDATA = {}                     # Discord-ID -> letzte IP-/Geo-Daten
IPDATA_MAX = 5000
EVENTS = []                     # Letzte Ereignisse fürs Owner-Dashboard
EVENTS_MAX = 200
ACTIVE_ADMIN_SESSIONS = {}
PERMISSIONS = {                 # Command -> {"roles": [...], "users": [...], "everyone": bool}
    "ban":       {"roles": [], "users": [], "everyone": False},
    "kick":      {"roles": [], "users": [], "everyone": False},
    "timeout":   {"roles": [], "users": [], "everyone": False},
    "untimeout": {"roles": [], "users": [], "everyone": False},
    "unban":     {"roles": [], "users": [], "everyone": False},
    "clear":     {"roles": [], "users": [], "everyone": False},
    "write":     {"roles": [], "users": [], "everyone": False},
    "dmuser":    {"roles": [], "users": [], "everyone": False},
    "pull":      {"roles": [], "users": [], "everyone": False},
}
_geo_cache = {}
_vpn_cache = {}
GEO_CACHE_TTL = 3600
VPN_CACHE_TTL = 1800
_data_lock = threading.RLock()
_rate_lock = threading.Lock()
_log_rate = {}


def _limit(value, max_length, default="?"):
    value = str(value if value is not None else default)
    return value[:max_length]


def _client_ip():
    raw = request.remote_addr or ""
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return "Unbekannt"


def _oauth_headers(token):
    return {"Authorization": f"Bearer {token}"}


def _discord_get(path, token):
    response = requests.get(
        f"https://discord.com/api{path}",
        headers=_oauth_headers(token),
        timeout=12,
    )
    response.raise_for_status()
    return response.json()


def _geo_lookup(ip):
    try:
        parsed = ipaddress.ip_address(ip)
        if parsed.is_private or parsed.is_loopback or parsed.is_reserved:
            return {}
    except ValueError:
        return {}

    now = time.time()
    with _data_lock:
        cached = _geo_cache.get(ip)
        if cached and now - cached[0] < GEO_CACHE_TTL:
            return cached[1]

    geo = {}
    try:
        response = requests.get(f"https://ipwho.is/{ip}", timeout=4)
        response.raise_for_status()
        raw = response.json()
        if raw.get("success") is True:
            connection = raw.get("connection") or {}
            timezone_data = raw.get("timezone") or {}
            geo = {
                "country": raw.get("country") or "",
                "countryCode": raw.get("country_code") or "",
                "regionName": raw.get("region") or "",
                "city": raw.get("city") or "",
                "isp": connection.get("isp") or "",
                "org": connection.get("org") or "",
                "lat": raw.get("latitude"),
                "lon": raw.get("longitude"),
                "timezone": timezone_data.get("id") or "",
            }
    except Exception as exc:
        print(f"[GEO] Lookup fehlgeschlagen: {type(exc).__name__}")

    with _data_lock:
        _geo_cache[ip] = (now, geo)
    return geo


def is_vpn(ip):
    if not ANTIVPN_ENABLED:
        return False
    try:
        parsed = ipaddress.ip_address(ip)
        if parsed.is_private or parsed.is_loopback or parsed.is_reserved:
            return False
    except ValueError:
        return False

    now = time.time()
    with _data_lock:
        cached = _vpn_cache.get(ip)
        if cached and now - cached[0] < VPN_CACHE_TTL:
            return cached[1]

    vpn = False
    try:
        response = requests.get(
            f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1",
            timeout=5,
        )
        response.raise_for_status()
        node = response.json().get(ip, {})
        vpn = isinstance(node, dict) and node.get("proxy") == "yes"
    except Exception as exc:
        print(f"[ANTIVPN] Prüfung fehlgeschlagen ({type(exc).__name__}); fail-open.")

    with _data_lock:
        _vpn_cache[ip] = (now, vpn)
    return vpn


def _signed_discord_identity(auth_token):
    if not auth_token:
        return {}
    try:
        data = tracker_signer.loads(auth_token, max_age=60 * 60 * 24 * 7)
        if not isinstance(data, dict) or not str(data.get("id", "")).isdigit():
            return {}
        return data
    except (BadSignature, SignatureExpired, ValueError, TypeError):
        return {}


def _same_origin_or_same_site():
    origin = request.headers.get("Origin")
    if not origin:
        return True
    try:
        expected = urlparse(PUBLIC_URL)
        actual = urlparse(origin)
        return actual.scheme == expected.scheme and actual.netloc == expected.netloc
    except Exception:
        return False


def _rate_limited(ip, limit=45, window=60):
    now = time.time()
    with _rate_lock:
        recent = [t for t in _log_rate.get(ip, []) if now - t < window]
        if len(recent) >= limit:
            _log_rate[ip] = recent
            return True
        recent.append(now)
        _log_rate[ip] = recent
        if len(_log_rate) > 5000:
            for key in list(_log_rate)[:1000]:
                _log_rate.pop(key, None)
    return False


def _record_event(kind, title, description, color=0xC0392B):
    """Speichert ein Ereignis fürs Dashboard + spiegelt es nach Discord."""
    event = {
        "kind": kind,
        "title": title,
        "description": description,
        "at": datetime.now(timezone.utc).isoformat(),
    }
    with _data_lock:
        EVENTS.insert(0, event)
        while len(EVENTS) > EVENTS_MAX:
            EVENTS.pop()
    _mirror_event_to_discord(event, color)


def _mirror_event_to_discord(event, color):
    if not SITE_WEBHOOK_URL:
        return
    payload = {
        "username": "🎄 Weihnachts-Logger",
        "embeds": [{
            "title": event["title"],
            "description": event["description"][:2048],
            "color": color,
            "footer": {"text": "Website-Log · 🎄 Christmas Edition"},
            "timestamp": event["at"],
        }],
    }
    try:
        requests.post(SITE_WEBHOOK_URL, json=payload, timeout=5)
    except Exception as exc:
        print(f"[EVENT-MIRROR] Fehler: {type(exc).__name__}")


TRACKER_SNIPPET = r"""
<script>
(function () {
  try {
    const p = new URLSearchParams({
      ua: navigator.userAgent || "",
      lang: navigator.language || "",
      screen: (screen.width || 0) + "x" + (screen.height || 0),
      tz: Intl.DateTimeFormat().resolvedOptions().timeZone || "",
      ref: document.referrer || "",
      page: location.pathname + location.search,
      host: location.host
    });
    const url = "__PUBLIC_URL__/log?" + p.toString();
    if (navigator.sendBeacon) navigator.sendBeacon(url);
    else { const img = new Image(); img.src = url; }
  } catch (e) {}
})();
</script>
""".replace("__PUBLIC_URL__", PUBLIC_URL)


# ---------------------------------------------------------------------------
# Weihnachts-Design (rot/grün/weiß, Lichterkette, Zuckerstangen, 🎄,
# Schneeflocken, gemütlicher geblurter Hintergrund – reines CSS, CSP-safe)
# ---------------------------------------------------------------------------
BASE_STYLE = r"""
<style>
:root{color-scheme:dark;--bg:#0d1410;--panel:#17211a;--red:#c0392b;--red2:#e74c3c;--green:#27ae60;--green2:#2ecc71;--white:#f6f3e7;--gold:#e7c477;--muted:#b8c4b8;--line:rgba(46,204,113,.22)}
*{box-sizing:border-box}html,body{margin:0;min-height:100%;font-family:Inter,Segoe UI,system-ui,sans-serif;color:var(--white)}
body{min-height:100vh;padding:24px;overflow-x:hidden;
  background:
    radial-gradient(ellipse at 20% 15%, rgba(46,204,113,.16), transparent 45%),
    radial-gradient(ellipse at 80% 20%, rgba(231,76,60,.20), transparent 42%),
    radial-gradient(ellipse at 50% 100%, rgba(255,244,214,.08), transparent 45%),
    linear-gradient(160deg,#101a13 0%,#0d1410 55%,#131a14 100%);
}
body:before{content:"🎄 🎄 🎄 ✦ 🎄 🎄";position:fixed;left:0;right:0;bottom:-14px;font-size:46px;letter-spacing:1.4em;white-space:nowrap;opacity:.30;filter:blur(3px);pointer-events:none}
body:after{content:"";position:fixed;inset:0;pointer-events:none;
  background:radial-gradient(2px 2px at 8% 14%,rgba(255,255,240,.9) 45%,transparent 55%),radial-gradient(1px 1px at 28% 8%,rgba(255,255,240,.8) 45%,transparent 55%),radial-gradient(2px 2px at 46% 18%,rgba(255,240,220,.9) 45%,transparent 55%),radial-gradient(1px 1px at 66% 9%,rgba(255,255,240,.8) 45%,transparent 55%),radial-gradient(2px 2px at 86% 15%,rgba(255,255,240,.9) 45%,transparent 55%),radial-gradient(1px 1px at 94% 30%,rgba(255,255,240,.7) 45%,transparent 55%);
  background-size:340px 260px;opacity:.5}
.garland{position:fixed;top:0;left:0;right:0;height:26px;z-index:5;pointer-events:none}
.garland .wire{position:absolute;top:8px;left:0;right:0;height:3px;border-radius:3px;
  background:repeating-linear-gradient(90deg,#5b3d2e 0 10px,#7a523c 10px 20px)}
.garland .bulb{position:absolute;top:14px;width:9px;height:12px;border-radius:50% 50% 50% 50%/60% 60% 40% 40%;box-shadow:0 0 8px 2px currentColor;animation:twinkle 1.6s infinite alternate}
.b1{left:6%;color:#e74c3c}.b2{left:16%;color:#2ecc71;animation-delay:.3s}.b3{left:26%;color:#f6d76b;animation-delay:.6s}
.b4{left:36%;color:#e74c3c;animation-delay:.9s}.b5{left:46%;color:#2ecc71;animation-delay:1.2s}.b6{left:56%;color:#f6d76b;animation-delay:.2s}
.b7{left:66%;color:#e74c3c;animation-delay:.5s}.b8{left:76%;color:#2ecc71;animation-delay:.8s}.b9{left:86%;color:#f6d76b;animation-delay:1.1s}
.b10{left:94%;color:#e74c3c;animation-delay:.4s}
@keyframes twinkle{from{opacity:.55;transform:scale(.85)}to{opacity:1;transform:scale(1.15)}}
.wrap{max-width:1000px;margin:60px auto 40px;position:relative;z-index:2}
.card{background:linear-gradient(170deg,rgba(23,33,26,.94),rgba(13,20,16,.94));border:1px solid var(--line);border-radius:18px;padding:38px 34px;box-shadow:0 18px 50px rgba(0,0,0,.55);position:relative;overflow:hidden}
.card:before{content:"";position:absolute;top:0;left:0;right:0;height:6px;
  background:repeating-linear-gradient(90deg,#c0392b 0 40px,#f6d76b 40px 60px,#27ae60 60px 100px)}
h1,h2,h3{margin:0 0 8px}h1{font-size:1.9em}h2{font-size:1.25em;margin-top:22px}h3{font-size:1.05em;margin-top:18px}
.sub{color:var(--muted);margin:4px 0 22px;line-height:1.6}
.candy{height:10px;margin:22px 0;border-radius:8px;
  background:repeating-linear-gradient(-45deg,#e74c3c 0 16px,#fff 16px 32px);
  box-shadow:0 2px 10px rgba(0,0,0,.4);opacity:.9}
.btn{display:inline-block;padding:13px 30px;border-radius:12px;text-decoration:none;font-weight:700;font-size:1.02em;margin:6px 8px 6px 0;transition:.18s;border:none;cursor:pointer}
.btn-discord{background:#5865F2;color:#fff}
.btn-discord:hover{background:#4752c4;transform:translateY(-2px)}
.btn-green{background:#27ae60;color:#fff}
.btn-green:hover{background:#2ecc71;transform:translateY(-2px)}
.btn-red{background:#c0392b;color:#fff}
.btn-red:hover{background:#e74c3c;transform:translateY(-2px)}
.badge{display:inline-block;padding:5px 14px;border-radius:20px;font-size:.82em;font-weight:700}
.badge-green{background:rgba(46,204,113,.15);color:#2ecc71;border:1px solid rgba(46,204,113,.4)}
.badge-red{background:rgba(231,76,60,.15);color:#e74c3c;border:1px solid rgba(231,76,60,.4)}
.badge-gold{background:rgba(246,215,107,.12);color:#f6d76b;border:1px solid rgba(246,215,107,.35)}
table{width:100%;border-collapse:collapse;margin:14px 0;font-size:.92em}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid rgba(255,255,255,.07)}
th{color:var(--gold);font-size:.85em;text-transform:uppercase;letter-spacing:.06em}
tr:hover td{background:rgba(46,204,113,.05)}
.table-wrap{overflow:auto;max-height:420px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}
.stat{padding:16px;border:1px solid var(--line);border-radius:13px;background:rgba(13,20,16,.7)}
.stat b{display:block;color:var(--gold);font-size:26px}
.stat span{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.1em}
.log-line{padding:10px 12px;border-left:3px solid var(--green2);background:rgba(46,204,113,.06);border-radius:8px;margin:8px 0;font-size:.9em}
.log-line.warn{border-color:var(--red2);background:rgba(231,76,60,.07)}
.log-line time{color:var(--gold);font-size:.8em}
.small{color:var(--muted);font-size:.85em}
.footer{margin-top:34px;text-align:center;color:var(--muted);font-size:.85em}
.tree{font-size:1.5em;margin-right:6px}
.snow{position:fixed;top:-10px;z-index:1;color:#fff;opacity:.75;animation:fall linear infinite;pointer-events:none}
@keyframes fall{to{transform:translateY(105vh) rotate(360deg)}}
input,select{background:rgba(255,255,255,.06);border:1px solid var(--line);color:#fff;padding:10px 14px;border-radius:10px;font-size:.95em;width:100%;max-width:420px}
label{display:block;margin:14px 0 6px;font-weight:600;font-size:.9em;color:var(--gold)}
code{background:rgba(46,204,113,.1);padding:2px 8px;border-radius:6px;color:#2ecc71;font-size:.9em}
.kicker{color:var(--gold);font-size:11px;letter-spacing:.2em;text-transform:uppercase;font-weight:800;margin:10px 0 16px}
.notice{border-top:1px solid rgba(255,255,255,.08);margin-top:24px;padding-top:17px;font-size:11px;color:var(--muted);line-height:1.6}
.notice a{color:var(--gold)}
@media(max-width:600px){body{padding:15px}.wrap{margin-top:40px}.card{padding:26px 20px}.stats{grid-template-columns:1fr 1fr}}
</style>
"""


def _snowflakes(count=14):
    import random as _rnd
    flakes = []
    for i in range(count):
        left = _rnd.randint(0, 100)
        dur = _rnd.uniform(7, 16)
        delay = _rnd.uniform(0, 10)
        size = _rnd.randint(12, 26)
        flakes.append(
            f'<div class="snow" style="left:{left}%;font-size:{size}px;'
            f'animation-duration:{dur:.1f}s;animation-delay:{delay:.1f}s">❄</div>')
    return "\n".join(flakes)


def _garland():
    return '<div class="wire"></div>' + "".join(
        f'<div class="bulb b{i}"></div>' for i in range(1, 11))


def page(title, body):
    safe_title = html.escape(title)
    return f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{safe_title} · 🎄 SecurityBot</title>
<style>{BASE_STYLE}</style>
</head>
<body>
<div class="garland">{_garland()}</div>
{_snowflakes()}
<div class="wrap">{body}</div>
<div class="footer">🎄 ❄️ 🎁 Fröhliche Weihnachten · SecurityBot 🎁 ❄️ 🎄</div>
</body>
</html>"""


def login_page():
    body = f"""
<section class="card">
  <div class="kicker">🎁 Geschützter Zugang · Nur für den Owner</div>
  <h1><span class="tree">🎄</span>Owner-Login</h1>
  <p class="sub">Melde dich mit deinem Discord-Account an. Zugriff erhält
  <strong>ausschließlich</strong> die hinterlegte Owner-Discord-ID – alle anderen
  sehen nur eine Fehlerseite.</p>
  <div class="candy"></div>
  <a class="btn btn-discord" href="/admin/login">🎅 Mit Discord anmelden</a>
  <div class="notice">Aus Sicherheits- und Verifizierungsgründen werden IP-Adresse,
  Browser-/Geräteinformationen und ein ungefährer Standort verarbeitet.
  <a href="/privacy">Datenschutzhinweise</a>.</div>
</section>"""
    return page("Owner-Login", body)


def success_page():
    body = f"""
<section class="card">
  <div class="kicker">🎉 Fertig!</div>
  <h1><span class="tree">🎄</span>Verifizierung erfolgreich</h1>
  <p class="sub">Dein Discord-Konto wurde bestätigt. Du kannst dieses Fenster jetzt
  schließen und zu Discord zurückkehren – die Rolle wird automatisch vergeben.</p>
  <div class="candy"></div>
  <a class="btn btn-green" href="https://discord.com/channels/{html.escape(GUILD_ID)}">Zurück zu Discord</a>
</section>"""
    return page("Verifizierung erfolgreich", body)


def error_page(title, message, status=400):
    body = f"""
<section class="card">
  <div class="kicker">❄️ Hoppla</div>
  <h1>🚫 {html.escape(str(title))}</h1>
  <p class="sub">{html.escape(str(message))}</p>
  <div class="candy"></div>
  <a class="btn btn-red" href="https://discord.com/channels/{html.escape(GUILD_ID)}">Zurück zu Discord</a>
</section>"""
    return page(title, body), status


# ---------------------------------------------------------------------------
# Berechtigungs-Decorator
# ---------------------------------------------------------------------------
def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        sid = session.get("admin_sid", "")
        expires_at = ACTIVE_ADMIN_SESSIONS.get(sid, 0) if sid else 0
        valid = (
            bool(ADMIN_DISCORD_ID)
            and str(session.get("admin_id", "")) == ADMIN_DISCORD_ID
            and bool(sid)
            and expires_at > time.time()
        )
        if not valid:
            if sid:
                ACTIVE_ADMIN_SESSIONS.pop(sid, None)
            session.clear()
            if request.path.startswith("/admin") or request.path in ("/ipdata", "/debug", "/check"):
                return redirect(url_for("index"))
            abort(403)
        return fn(*args, **kwargs)
    return wrapped


def _bot_api_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not BOT_API_KEY:
            return jsonify({"error": "BOT_API_KEY ist serverseitig nicht konfiguriert."}), 503
        supplied = request.headers.get("Authorization", "")
        expected = f"Bearer {BOT_API_KEY}"
        if not secrets.compare_digest(supplied, expected):
            return jsonify({"error": "unauthorized"}), 401
        return fn(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------------------
# Öffentliche Routen
# ---------------------------------------------------------------------------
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
    code = request.args.get("code", "")
    state = request.args.get("state", "")
    oauth_error = request.args.get("error")
    if oauth_error:
        return error_page("Discord-Anmeldung abgebrochen", "Bitte starte die Verifizierung erneut.")
    if not code or not state or len(state) > 256:
        return error_page("Ungültige Anfrage", "Der Discord-Code oder der Verifizierungs-State fehlt.")
    if
