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
from urllib.parse import urlparse, urlencode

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

REDIRECT_URI = f"{PUBLIC_URL}/callback"              # Bot-OAuth-Callback (Verifizierung)
ADMIN_REDIRECT_URI = f"{PUBLIC_URL}/admin/callback"   # Owner-Login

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

# Daten bleiben im Arbeitsspeicher.
results = {}                    # state -> OAuth-Ergebnis (Owner-only /check-Kompatibilität)
pending_verifications = {}      # state -> Datensatz, vom Bot über /pending abgeholt
IPDATA = {}                     # Discord-ID -> letzte bekannte IP-/Geo-Daten
IPDATA_MAX = 5000
EVENTS = []                     # Letzte Ereignisse für das Owner-Dashboard
EVENTS_MAX = 200
ACTIVE_ADMIN_SESSIONS = {}      # serverseitig widerrufbare Owner-Sessions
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
        if len(_log_rate) > 5000:
            for key in list(_log_rate)[:1000]:
                _log_rate.pop(key, None)
    return False


def _record_event(kind, title, description, color):
    """Speichert ein Ereignis für das Dashboard und spiegelt es an Discord."""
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
    """Spiegelt ein Website-Ereignis in den konfigurierten Discord-Webhook."""
    if not SITE_WEBHOOK_URL:
        return
    payload = {
        "username": "🎄 Holiday-Logger",
        "embeds": [{
            "title": event["title"],
            "description": event["description"][:2048],
            "color": color,
            "footer": {"text": "Website-Log · Christmas Edition"},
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
# HTML / Design – gemütliche Weihnachtsstube: Rot, Grün, Weiß,
# Lichterketten, Zuckerstangen, Tannen. Warmer, geblurter Hintergrund.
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
/* Weich geblurter, gemütlicher Hintergrund mit Weihnachtsbaum-Silhouetten */
body:before{content:"🎄 🎄 🎄 ✦ 🎄 🎄";position:fixed;left:0;right:0;bottom:-14px;font-size:46px;letter-spacing:1.4em;white-space:nowrap;opacity:.30;filter:blur(3px);pointer-events:none}
body:after{content:"";position:fixed;inset:0;pointer-events:none;
  background:radial-gradient(2px 2px at 8% 14%,rgba(255,255,240,.9) 45%,transparent 55%),radial-gradient(1px 1px at 28% 8%,rgba(255,255,240,.8) 45%,transparent 55%),radial-gradient(2px 2px at 46% 18%,rgba(255,240,220,.9) 45%,transparent 55%),radial-gradient(1px 1px at 66% 9%,rgba(255,255,240,.8) 45%,transparent 55%),radial-gradient(2px 2px at 86% 15%,rgba(255,255,240,.9) 45%,transparent 55%),radial-gradient(1px 1px at 94% 30%,rgba(255,255,240,.7) 45%,transparent 55%);
  background-size:340px 260px;opacity:.5}
/* Lichterkette oben mit sanften Leuchtpunkten */
.garland{position:fixed;top:0;left:0;right:0;height:26px;z-index:5;pointer-events:none;
  background:
    radial
