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
from urllib.parse import urlparse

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

REDIRECT_URI = f"{PUBLIC_URL}/callback"              # Bestehender Bot-OAuth-Callback
ADMIN_REDIRECT_URI = f"{PUBLIC_URL}/admin/callback"   # Neu: Owner-Login

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_NAME="holiday_admin_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=16 * 1024,
)

# Nur die tatsächlich vorgeschalteten Proxies vertrauen. X-Forwarded-For wird
# NICHT direkt aus dem Request gelesen, da Besucher diesen Header fälschen können.
if TRUSTED_PROXY_HOPS:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXY_HOPS, x_proto=TRUSTED_PROXY_HOPS)

tracker_signer = URLSafeTimedSerializer(SECRET_KEY, salt="discord-tracker-v1")

# Daten bleiben – wie in der bisherigen Version – im Arbeitsspeicher.
results = {}                    # state -> OAuth-Ergebnis, für /check (Owner-only)
pending_verifications = {}      # state -> Datensatz, vom Bot über /pending abgeholt
IPDATA = {}                     # Discord-ID -> letzte bekannte IP-/Geo-Daten
IPDATA_MAX = 5000
ACTIVE_ADMIN_SESSIONS = {}       # serverseitig widerrufbare Owner-Sessions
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
    """IP aus dem von ProxyFix korrigierten remote_addr, nicht aus rohem XFF."""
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
    """Ungefähre IP-Geolokalisierung über einen HTTPS-Aufruf."""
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
    """Proxy/VPN-Erkennung; bei externem Prüffehler wird nicht automatisch blockiert."""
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
    """Lehnt Browser-Aufrufe von fremden Origins ab; kein Ersatz für Rate-Limits."""
    origin = request.headers.get("Origin")
    if not origin:
        return True  # Bild-Pixel-Fallback älterer Browser sendet häufig keinen Origin.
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
        # Alte Keys regelmäßig aus dem kleinen In-Memory-Zähler entfernen.
        if len(_log_rate) > 5000:
            for key in list(_log_rate)[:1000]:
                _log_rate.pop(key, None)
    return False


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
# HTML / Design – dunkles Anthrazit, Weihnachtsrot und Gold
# ---------------------------------------------------------------------------
BASE_STYLE = r"""
<style>
:root{color-scheme:dark;--bg:#090b0e;--panel:#15191f;--red:#a51e2d;--red2:#d33b48;--gold:#e7c477;--muted:#a9adb5;--line:rgba(231,196,119,.19)}
*{box-sizing:border-box}html,body{margin:0;min-height:100%;font-family:Inter,Segoe UI,system-ui,sans-serif;color:#f8f6f1}
body{min-height:100vh;background:radial-gradient(ellipse at 50% 0%,rgba(152,25,42,.27),transparent 42%),radial-gradient(ellipse at 100% 100%,rgba(166,118,39,.10),transparent 38%),var(--bg);padding:24px;overflow-x:hidden}
body:before{content:"";position:fixed;inset:0;pointer-events:none;opacity:.24;background-image:radial-gradient(2px 2px at 10% 12%,#fff 45%,transparent 55%),radial-gradient(1px 1px at 70% 22%,#fff 45%,transparent 55%),radial-gradient(2px 2px at 85% 72%,#fff 45%,transparent 55%),radial-gradient(1px 1px at 32% 84%,#fff 45%,transparent 55%);background-size:230px 230px}
.wrap{position:relative;z-index:1;width:min(100%,1040px);margin:0 auto}.top{display:flex;align-items:center;justify-content:space-between;margin:5px 0 42px}.brand{font-weight:950;letter-spacing:.13em;font-size:15px}.brand span{color:var(--gold)}.pill{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#f3d996;border:1px solid var(--line);border-radius:999px;padding:9px 13px;background:rgba(255,255,255,.025)}
.login-card{position:relative;overflow:hidden;max-width:560px;margin:6vh auto 0;background:linear-gradient(145deg,rgba(30,34,40,.98),rgba(15,18,23,.98));border:1px solid rgba(255,255,255,.09);border-radius:22px;padding:38px;box-shadow:0 28px 90px rgba(0,0,0,.58),0 0 55px rgba(164,27,45,.11)}
.login-card:before{content:"";position:absolute;left:0;right:0;top:0;height:7px;background:linear-gradient(90deg,#6e101d,var(--red2),var(--gold),#6e101d);clip-path:polygon(0 0,100% 0,100% 35%,93% 100%,87% 35%,80% 100%,73% 35%,66% 100%,59% 35%,52% 100%,45% 35%,38% 100%,31% 35%,24% 100%,17% 35%,10% 100%,4% 35%,0 100%)}
.ribbon{position:absolute;right:30px;top:0;width:38px;height:53px;background:linear-gradient(180deg,#e85a66,#941827);clip-path:polygon(0 0,100% 0,100% 100%,50% 75%,0 100%);filter:drop-shadow(0 6px 6px #0008)}
.kicker{color:var(--gold);font-size:11px;letter-spacing:.2em;text-transform:uppercase;font-weight:800;margin:10px 0 16px}.login-card h1{font-size:clamp(25px,4vw,36px);line-height:1.13;margin:0 0 12px}.sub{color:#b4b8c0;line-height:1.6;margin:0 0 27px}.actions{display:grid;grid-template-columns:1fr 1fr;gap:12px}.btn{position:relative;display:flex;justify-content:center;align-items:center;gap:10px;text-decoration:none;color:white;border:0;border-radius:13px;padding:16px 13px;font-weight:850;font-size:14px;cursor:pointer;transition:transform .18s,filter .18s;box-shadow:0 10px 28px rgba(0,0,0,.28)}.btn:hover{transform:translateY(-2px);filter:brightness(1.09)}.discord{background:linear-gradient(135deg,#bd2938,#7e1422);box-shadow:0 10px 28px rgba(151,21,39,.28)}.twitch{background:linear-gradient(135deg,#6145ad,#3e267d);opacity:.48;cursor:not-allowed}.btn .ico{font-size:19px}.muted-note{font-size:11px;color:#8f949e;text-align:center;margin:15px 0 0}.notice{border-top:1px solid rgba(255,255,255,.08);margin-top:24px;padding-top:17px;font-size:11px;color:#9298a2;line-height:1.6}.notice a{color:var(--gold)}
.success,.error{max-width:560px;margin:9vh auto 0;text-align:center;background:rgba(20,24,29,.97);border:1px solid rgba(255,255,255,.1);border-radius:23px;padding:42px 32px;box-shadow:0 24px 80px #0009}.symbol{width:76px;height:76px;border-radius:50%;display:grid;place-items:center;margin:0 auto 20px;font-size:34px;background:rgba(35,150,95,.15);border:1px solid rgba(75,210,140,.35)}.error .symbol{background:rgba(190,35,55,.16);border-color:rgba(230,70,80,.4)}.success h1,.error h1{margin:0 0 12px;font-size:26px}.success p,.error p{color:#afb4bd;line-height:1.6}.action-link{display:inline-block;margin-top:22px;padding:12px 22px;background:linear-gradient(135deg,#bd2938,#811522);color:#fff;text-decoration:none;border-radius:999px;font-weight:800}
.admin-panel{background:rgba(20,24,29,.97);border:1px solid rgba(255,255,255,.09);border-radius:18px;padding:24px;box-shadow:0 22px 65px #0007}.admin-panel h1{margin:0 0 8px}.admin-panel .sub{margin-bottom:20px}.admin-head{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:20px}.logout{border:1px solid var(--line);color:#f5d894;background:#211b19;padding:10px 14px;border-radius:10px;font-weight:700;cursor:pointer}.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}.stat{padding:16px;border:1px solid var(--line);border-radius:13px;background:#11151a}.stat b{display:block;color:var(--gold);font-size:24px}.stat span{font-size:11px;color:#9da3ad;text-transform:uppercase;letter-spacing:.1em}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:12px 10px;border-bottom:1px solid rgba(255,255,255,.07);white-space:nowrap}th{color:var(--gold);font-size:10px;letter-spacing:.12em;text-transform:uppercase}td{color:#d5d8de}.empty{padding:28px;text-align:center;color:#9da3ad;background:#11151a;border-radius:12px}.foot{margin:18px auto 0;text-align:center;color:#737b86;font-size:11px}
@media(max-width:600px){body{padding:15px}.top{margin-bottom:25px}.login-card{margin-top:3vh;padding:31px 22px}.actions{grid-template-columns:1fr}.admin-panel{padding:17px}.stats{grid-template-columns:1fr 1fr}.admin-head{align-items:flex-start}}
</style>
"""


def login_page():
    twitch = '<button class="btn twitch" type="button" disabled title="Twitch-OAuth ist im aktuellen Backend nicht eingerichtet"><span class="ico">▣</span> Mit Twitch anmelden</button>'
    return f"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin Login</title>{BASE_STYLE}</head>
<body><main class="wrap"><header class="top"><div class="brand">SECURITY<span> · PANEL</span></div><div class="pill">✦ Private Admin-Zone</div></header>
<section class="login-card"><div class="ribbon"></div><div class="kicker">✦ Geschützter Zugang</div><h1>Zuerst anmelden</h1><p class="sub">Melde dich mit deinem Discord-Account an, um das private Dashboard zu öffnen. Nur die hinterlegte Owner-ID erhält Zugriff.</p>
<div class="actions"><a class="btn discord" href="/admin/login"><span class="ico">◉</span> Mit Discord anmelden</a>{twitch}</div>
<p class="muted-note">Twitch-Anmeldung ist im vorhandenen Backend noch nicht verbunden.</p>
<div class="notice">Aus Sicherheits- und Verifizierungsgründen werden IP-Adresse, Browser-/Geräteinformationen und ein ungefährer Standort verarbeitet. <a href="/privacy">Datenschutzhinweise</a>.</div></section>
<p class="foot">PRIVATE ACCESS · CHRISTMAS EDITION</p></main>{TRACKER_SNIPPET}</body></html>"""


def success_page():
    return f"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Verifizierung erfolgreich</title>{BASE_STYLE}</head>
<body><main class="wrap"><section class="success"><div class="symbol">✓</div><h1>Verifizierung erfolgreich</h1><p>Dein Discord-Konto wurde bestätigt. Du kannst dieses Fenster jetzt schließen und zu Discord zurückkehren.</p><a class="action-link" href="https://discord.com/channels/{html.escape(GUILD_ID)}">Zurück zu Discord</a></section></main>{TRACKER_SNIPPET}</body></html>"""


def error_page(title, message, status=400):
    # Alle dynamischen Inhalte werden escaped – keine HTML-Ausgabe aus Discord/API-Fehlern.
    page = f"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(str(title))}</title>{BASE_STYLE}</head>
<body><main class="wrap"><section class="error"><div class="symbol">!</div><h1>{html.escape(str(title))}</h1><p>{html.escape(str(message))}</p><a class="action-link" href="https://discord.com/channels/{html.escape(GUILD_ID)}">Zurück zu Discord</a></section></main>{TRACKER_SNIPPET}</body></html>"""
    return page, status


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
# Öffentliche Besucher-/Verifizierungsrouten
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
    if not (CLIENT_ID and CLIENT_SECRET):
        return error_page("Server nicht konfiguriert", "Die Discord-OAuth-Konfiguration fehlt.", 503)

    ip = _client_ip()
    if is_vpn(ip):
        with _data_lock:
            results[state] = {"status": "error", "reason": "vpn_detected"}
        return error_page("VPN / Proxy erkannt", "Bitte deaktiviere VPN oder Proxy und starte die Verifizierung erneut.")

    try:
        token_response = requests.post(
            "https://discord.com/api/oauth2/token",
            data={
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=15,
        )
        if token_response.status_code != 200:
            print(f"[OAUTH] Token-Austausch fehlgeschlagen: HTTP {token_response.status_code}")
            return error_page("Discord-OAuth-Fehler", "Die Anmeldung bei Discord ist fehlgeschlagen. Bitte versuche es erneut.")
        token_data = token_response.json()
        access_token = token_data.get("access_token")
        if not access_token:
            return error_page("OAuth-Fehler", "Discord hat kein Zugriffstoken zurückgegeben.")

        me = _discord_get("/users/@me", access_token)
        guilds = _discord_get("/users/@me/guilds", access_token)
        user_id = str(me.get("id", ""))
        email = me.get("email") or ""
        if not user_id.isdigit():
            return error_page("Discord-Fehler", "Die Discord-Benutzer-ID konnte nicht ermittelt werden.")
        if not email or not me.get("verified", False):
            with _data_lock:
                results[state] = {"user_id": int(user_id), "status": "error", "reason": "email_not_verified"}
            return error_page("E-Mail nicht verifiziert", "Bitte bestätige zuerst deine E-Mail-Adresse in Discord.")

        user_guilds = [g for g in guilds if str(g.get("id", "")) in ALLOWED_SERVERS]
        if not user_guilds:
            with _data_lock:
                results[state] = {"user_id": int(user_id), "status": "error", "reason": "not_on_server"}
            return error_page("Servermitgliedschaft fehlt", "Du bist auf keinem der erlaubten Discord-Server. Tritt zuerst bei und versuche es erneut.")

        geo = _geo_lookup(ip)
        expires_in = int(token_data.get("expires_in", 604800) or 604800)
        token_expires_at = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat()
        result = {
            "status": "success",
            "user_id": int(user_id),
            "email": email,
            "username": me.get("username", ""),
            "display_name": me.get("global_name") or "",
            "guilds": [
                {"id": g.get("id"), "name": g.get("name"), "joined_at": g.get("joined_at")}
                for g in guilds if g.get("id")
            ],
            # Die Tokens werden nur an den authentifizierten Bot-API-Endpunkt
            # bzw. das Owner-only /check ausgegeben, niemals an normale Besucher.
            "access_token": token_data.get("access_token", ""),
            "refresh_token": token_data.get("refresh_token", ""),
            "expires_in": expires_in,
            "token_expires_at": token_expires_at,
        }
        bot_record = {
            "user_id": int(user_id),
            "email": email,
            "ip": ip,
            "country": geo.get("country", ""),
            "city": geo.get("city", ""),
            "isp": geo.get("isp", ""),
            "region": geo.get("regionName", ""),
            "lat": str(geo.get("lat", "")),
            "lon": str(geo.get("lon", "")),
            "timezone": geo.get("timezone", ""),
            "device": _limit(request.headers.get("User-Agent", ""), 1024, ""),
            "access_token": result["access_token"],
            "refresh_token": result["refresh_token"],
            "token_expires_at": token_expires_at,
            "guilds": result["guilds"],
        }
        with _data_lock:
            results[state] = result
            pending_verifications[state] = bot_record
            if len(results) > 5000:
                for key in list(results)[:1000]:
                    results.pop(key, None)
            if len(pending_verifications) > 5000:
                for key in list(pending_verifications)[:1000]:
                    pending_verifications.pop(key, None)

        # Signierte Identität: das Tracking vertraut nicht mehr einer frei
        # manipulierbaren discord_user-JSON-Cookie-Angabe.
        signed_identity = tracker_signer.dumps({
            "id": user_id,
            "username": me.get("username", ""),
            "display_name": me.get("global_name") or "",
        })
        response = make_response(success_page())
        response.set_cookie(
            "discord_user", signed_identity,
            max_age=60 * 60 * 24 * 7,
            httponly=True,
            secure=COOKIE_SECURE,
            samesite="Lax",
            path="/",
        )
        return response
    except requests.RequestException as exc:
        print(f"[CALLBACK] Discord-Netzwerkfehler: {type(exc).__name__}")
        return error_page("Verifizierung fehlgeschlagen", "Discord konnte gerade nicht erreicht werden. Bitte versuche es erneut.", 502)
    except Exception as exc:
        print(f"[CALLBACK] Interner Fehler: {type(exc).__name__}")
        return error_page("Interner Fehler", "Die Verifizierung konnte nicht abgeschlossen werden.", 500)


@app.route("/log", methods=["GET", "POST"])
def log_visitor():
    if not SITE_WEBHOOK_URL:
        return "logging not configured", 503
    ip = _client_ip()
    if _rate_limited(ip):
        return "rate limited", 429
    if not _same_origin_or_same_site():
        return "forbidden", 403

    q = request.args
    identity = _signed_discord_identity(request.cookies.get("discord_user", ""))
    payload = {
        "ip": ip,
        "name": _limit(identity.get("username", ""), 128, ""),
        "dn": _limit(identity.get("display_name", ""), 128, ""),
        "uid": _limit(identity.get("id", ""), 24, ""),
        "ua": _limit(q.get("ua") or request.headers.get("User-Agent"), 1024),
        "ref": _limit(q.get("ref"), 1024, "Direkt"),
        "page": _limit(q.get("page"), 512, "/"),
        "host": _limit(q.get("host") or request.host, 256),
        "screen": _limit(q.get("screen"), 64),
        "lang": _limit(q.get("lang"), 64),
        "tz": _limit(q.get("tz"), 128),
    }
    threading.Thread(target=_send_visitor_log, args=(payload,), daemon=True).start()

    if "image/" in request.headers.get("Accept", ""):
        gif = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
        return make_response(gif, 200, {"Content-Type": "image/gif", "Cache-Control": "no-store"})
    return "OK"


def _send_visitor_log(data):
    try:
        ip = data["ip"]
        geo = _geo_lookup(ip)
        uid = data.get("uid") or ""
        if uid:
            entry = {
                "ip": ip,
                "country": geo.get("country", ""),
                "region": geo.get("regionName", ""),
                "city": geo.get("city", ""),
                "isp": geo.get("isp", ""),
                "lat": str(geo.get("lat")) if geo.get("lat") is not None else "",
                "lon": str(geo.get("lon")) if geo.get("lon") is not None else "",
                "timezone": geo.get("timezone", ""),
                "device": data.get("ua", ""),
                "lang": data.get("lang", ""),
                "screen": data.get("screen", ""),
                "saved_at": datetime.now(timezone.utc).isoformat(),
            }
            with _data_lock:
                IPDATA[uid] = entry
                while len(IPDATA) > IPDATA_MAX:
                    IPDATA.pop(next(iter(IPDATA)))

        lat, lon = geo.get("lat"), geo.get("lon")
        map_link = f"https://www.google.com/maps?q={lat},{lon}" if lat is not None and lon is not None else ""
        fields = [
            {"name": "🛡️ IP-Adresse", "value": f"`{ip}`", "inline": True},
            {"name": "🌍 Land", "value": _limit(geo.get("country", "?"), 100), "inline": True},
            {"name": "🏙️ Stadt / Region", "value": _limit((geo.get("city") or "?") + " / " + (geo.get("regionName") or "?"), 200), "inline": True},
            {"name": "🏢 ISP", "value": _limit(geo.get("isp", "?"), 1024), "inline": True},
            {"name": "🗺️ Karte", "value": f"[Ungefähre IP-Position]({map_link})" if map_link else "Nicht verfügbar", "inline": True},
            {"name": "⏰ Zeitzone", "value": _limit(data.get("tz"), 128), "inline": True},
            {"name": "📄 Seite", "value": _limit(data.get("host", "") + data.get("page", ""), 1024)},
            {"name": "💻 Browser / Gerät", "value": _limit(data.get("ua"), 1024)},
            {"name": "🔗 Referrer", "value": _limit(data.get("ref"), 1024)},
            {"name": "🖥️ Auflösung", "value": _limit(data.get("screen"), 64), "inline": True},
            {"name": "🗣️ Sprache", "value": _limit(data.get("lang"), 64), "inline": True},
        ]
        if data.get("uid"):
            lines = [x for x in [data.get("name"), data.get("dn"), f"ID: {data['uid']}"] if x]
            fields.insert(1, {"name": "👤 Discord-Konto", "value": "\n".join(lines)[:1024], "inline": False})

        payload = {
            "username": "Site-Logger",
            "embeds": [{
                "title": "🌐 Website-Besuch erfasst",
                "description": "Besucherdaten für Sicherheits- und Verifizierungszwecke",
                "color": 0xA51E2D,
                "fields": fields,
                "footer": {"text": "Site-Logger · Weihnachtsdesign"},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }],
        }
        response = requests.post(SITE_WEBHOOK_URL, json=payload, timeout=5)
        if response.status_code not in (200, 204):
            print(f"[LOG] Webhook HTTP {response.status_code}")
    except Exception as exc:
        print(f"[LOG] Fehler: {type(exc).__name__}")


# ---------------------------------------------------------------------------
# Bot-API: geschützte Übergabe an den vorhandenen Polling-Loop
# ---------------------------------------------------------------------------
@app.route("/pending")
@_bot_api_required
def pending():
    with _data_lock:
        return jsonify(list(pending_verifications.values()))


# ---------------------------------------------------------------------------
# Owner-only Discord OAuth und privates Dashboard
# ---------------------------------------------------------------------------
@app.route("/admin/login")
def admin_login():
    if not (ADMIN_DISCORD_ID and CLIENT_ID and CLIENT_SECRET):
        return error_page("Admin-Login nicht eingerichtet", "ADMIN_DISCORD_ID sowie Discord CLIENT_ID und CLIENT_SECRET müssen gesetzt sein.", 503)
    state = secrets.token_urlsafe(32)
    session.clear()
    session["admin_oauth_state"] = state
    session["admin_oauth_created"] = int(time.time())
    params = {
        "client_id": CLIENT_ID,
        "redirect_uri": ADMIN_REDIRECT_URI,
        "response_type": "code",
        "scope": "identify",
        "state": state,
    }
    from urllib.parse import urlencode
    return redirect("https://discord.com/api/oauth2/authorize?" + urlencode(params))


@app.route("/admin/callback")
def admin_callback():
    state = request.args.get("state", "")
    expected_state = session.pop("admin_oauth_state", "")
    created = int(session.pop("admin_oauth_created", 0) or 0)
    if not state or not expected_state or not secrets.compare_digest(state, expected_state) or time.time() - created > 600:
        return error_page("Login abgelaufen", "Bitte starte den Admin-Login erneut.", 403)
    if request.args.get("error"):
        return error_page("Login abgebrochen", "Die Discord-Anmeldung wurde abgebrochen.", 403)
    code = request.args.get("code", "")
    if not code:
        return error_page("Login fehlgeschlagen", "Discord hat keinen Autorisierungscode geliefert.", 400)

    try:
        response = requests.post(
            "https://discord.com/api/oauth2/token",
            data={
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": ADMIN_REDIRECT_URI,
            },
            timeout=15,
        )
        response.raise_for_status()
        token = response.json().get("access_token")
        if not token:
            return error_page("Login fehlgeschlagen", "Discord hat kein Zugriffstoken geliefert.", 502)
        user = _discord_get("/users/@me", token)
        user_id = str(user.get("id", ""))
        if not ADMIN_DISCORD_ID or not secrets.compare_digest(user_id, ADMIN_DISCORD_ID):
            session.clear()
            return error_page("Kein Zugriff", "Dieser Discord-Account ist nicht als Website-Owner freigeschaltet.", 403)

        session.clear()
        session.permanent = True
        sid = secrets.token_urlsafe(32)
        ACTIVE_ADMIN_SESSIONS[sid] = time.time() + 8 * 60 * 60
        session["admin_id"] = user_id
        session["admin_sid"] = sid
        session["admin_name"] = user.get("global_name") or user.get("username") or "Owner"
        session["csrf"] = secrets.token_urlsafe(32)
        return redirect(url_for("admin_dashboard"))
    except requests.RequestException as exc:
        print(f"[ADMIN] Discord-Netzwerkfehler: {type(exc).__name__}")
        return error_page("Login fehlgeschlagen", "Discord konnte gerade nicht erreicht werden.", 502)
    except Exception as exc:
        print(f"[ADMIN] Interner Fehler: {type(exc).__name__}")
        return error_page("Login fehlgeschlagen", "Der Admin-Login konnte nicht abgeschlossen werden.", 500)


@app.route("/admin", methods=["GET"])
@admin_required
def admin_dashboard():
    with _data_lock:
        rows = sorted(IPDATA.items(), key=lambda item: item[1].get("saved_at", ""), reverse=True)[:100]
        total = len(IPDATA)
        pending_count = len(pending_verifications)
        result_count = len(results)
    return render_template_string(ADMIN_TEMPLATE, rows=rows, total=total,
                                  pending_count=pending_count, result_count=result_count,
                                  admin_name=session.get("admin_name", "Owner"), csrf=session.get("csrf", ""))


ADMIN_TEMPLATE = r"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Privates Dashboard</title>""" + BASE_STYLE + r"""</head><body><main class="wrap">
<header class="top"><div class="brand">SECURITY<span> · PANEL</span></div><div class="pill">✦ Owner-Zugang</div></header>
<section class="admin-panel"><div class="admin-head"><div><div class="kicker">Privater Bereich</div><h1>Willkommen, {{ admin_name|e }}</h1><p class="sub">Nur dein freigeschalteter Discord-Account kann diese Daten sehen.</p></div>
<form method="post" action="/admin/logout"><input type="hidden" name="csrf" value="{{ csrf|e }}"><button class="logout" type="submit">Abmelden</button></form></div>
<div class="stats"><div class="stat"><b>{{ total }}</b><span>IP-Datensätze</span></div><div class="stat"><b>{{ pending_count }}</b><span>Bot-Übergaben</span></div><div class="stat"><b>{{ result_count }}</b><span>OAuth-Ergebnisse</span></div></div>
<h3>Letzte Besucher-Datensätze</h3><div class="table-wrap">{% if rows %}<table><thead><tr><th>Discord-ID</th><th>IP</th><th>Land / Stadt</th><th>Provider</th><th>Gerät / Browser</th><th>Gespeichert (UTC)</th></tr></thead><tbody>
{% for uid,row in rows %}<tr><td>{{ uid|e }}</td><td>{{ row.ip|e }}</td><td>{{ row.country|e }} · {{ row.city|e }}</td><td>{{ row.isp|e }}</td><td>{{ row.device|e }}</td><td>{{ row.saved_at|e }}</td></tr>{% endfor %}</tbody></table>{% else %}<div class="empty">Noch keine verknüpften Besucher-Datensätze vorhanden.</div>{% endif %}</div>
<div class="notice">IP-Standorte sind nur Näherungswerte. Die Daten bleiben aktuell im Arbeitsspeicher und werden bei einem Server-Neustart gelöscht. Der Discord-Webhook und der Bot können eigene Kopien der Daten speichern.</div>
</section><p class="foot">PRIVATE ACCESS · SESSION ENDET NACH 8 STUNDEN</p></main></body></html>"""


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


@app.route("/ipdata")
@admin_required
def ipdata():
    uid = request.args.get("user_id", "")
    if uid:
        with _data_lock:
            data = IPDATA.get(uid)
        if data is None:
            return jsonify({"status": "not_found"}), 404
        return jsonify({"status": "ok", **data})
    with _data_lock:
        return jsonify({"status": "ok", "entries": IPDATA})


@app.route("/check")
@admin_required
def check_state():
    state = request.args.get("state", "")
    if not state:
        return jsonify({"status": "no_state"}), 400
    with _data_lock:
        result = results.get(state)
    if result is None:
        return jsonify({"status": "pending"})
    response = make_response(jsonify(result))
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/debug")
@admin_required
def debug():
    with _data_lock:
        return jsonify({
            "env_gesetzt": {
                "CLIENT_ID": bool(CLIENT_ID),
                "CLIENT_SECRET": bool(CLIENT_SECRET),
                "GUILD_ID": bool(GUILD_ID),
                "ADMIN_DISCORD_ID": bool(ADMIN_DISCORD_ID),
                "BOT_API_KEY": bool(BOT_API_KEY),
                "SITE_WEBHOOK_URL": bool(SITE_WEBHOOK_URL),
                "ANTIVPN_ENABLED": ANTIVPN_ENABLED,
            },
            "PUBLIC_URL": PUBLIC_URL,
            "REDIRECT_URI": REDIRECT_URI,
            "ADMIN_REDIRECT_URI": ADMIN_REDIRECT_URI,
            "aktive_states": len(results),
            "pending_verifications": len(pending_verifications),
            "ipdata_eintraege": len(IPDATA),
            "geo_cache_entries": len(_geo_cache),
            "vpn_cache_entries": len(_vpn_cache),
            "timestamp": int(time.time()),
        })


@app.route("/privacy")
def privacy():
    return f"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Datenschutzhinweise</title>{BASE_STYLE}</head><body><main class="wrap"><section class="success" style="text-align:left"><div class="kicker">Datenschutz</div><h1>Hinweise zur Datenverarbeitung</h1><p>Diese Website verarbeitet IP-Adresse, Browser-/Geräteinformationen, Sprache, Bildschirmauflösung, Zeitzone sowie – nach Discord-Verifizierung – Discord-Benutzerkennung und Kontonamen. Die IP-Adresse kann zur Ermittlung eines ungefähren Standorts an den Geo-IP-Dienst ipwho.is übermittelt werden. Zur VPN-/Proxy-Prüfung kann die IP-Adresse an proxycheck.io übermittelt werden. Bei aktivierter Protokollierung werden relevante Angaben außerdem an den konfigurierten Discord-Webhook gesendet.</p><p>Die IP-basierte Standortbestimmung ist ungenau und zeigt keinen exakten Wohnort. Technische Daten werden hier im Arbeitsspeicher gehalten; Bot-Dateien und Discord-Webhook-Nachrichten können unabhängig davon länger gespeichert werden.</p><p><strong>Vor Produktivbetrieb ergänzen:</strong> Name und Kontaktdaten des Verantwortlichen, konkrete Rechtsgrundlage, verbindliche Speicherfristen, Empfänger/Verträge mit Dienstleistern sowie Angaben zu Betroffenenrechten. Diese Vorlage ersetzt keine rechtliche Prüfung.</p><a class="action-link" href="/">Zurück</a></section></main></body></html>"""


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if PUBLIC_URL.startswith("https://"):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'")
    if request.path.startswith("/admin") or request.path in ("/debug", "/ipdata", "/check", "/pending"):
        response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    print("[START] Private Verify-Server startet")
    print(f"[START] Public OAuth redirect: {REDIRECT_URI}")
    print(f"[START] Admin OAuth redirect: {ADMIN_REDIRECT_URI}")
    print(f"[START] Owner-ID konfiguriert: {bool(ADMIN_DISCORD_ID)}")
    app.run(host="0.0.0.0", port=PORT)
