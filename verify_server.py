# -*- coding: utf-8 -*-
"""Verify-Server – Weihnachts-Edition (rot/grün/weiß)
Owner-Bereich (nur eigene Discord-ID), Log-Dashboard, Discord-Spiegelung,
Permissions-Verwaltung für den Bot."""
import base64, html, ipaddress, json, os, re, secrets, threading, time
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
PROXYCHECK_API_KEY = os.getenv("PROXYCHECK_API_KEY", "").strip()
MULLVAD_RELAY_URL = "https://api.mullvad.net/www/relays/all/"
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
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=0,
                            x_proto=TRUSTED_PROXY_HOPS)

tracker_signer = URLSafeTimedSerializer(SECRET_KEY, salt="discord-tracker-v1")

results = {}                # state -> OAuth-Ergebnis (Owner-only /check)
pending_verifications = {}  # state -> Bot-Übergabe (via /pending)
IPDATA = {}                 # Discord-ID -> IP-/Geo-Daten
EVENTS = []                 # Ereignisse fürs Owner-Dashboard (neueste zuerst)
PAGE_VISITS = []             # Öffentliche Website-Aufrufe (max. 5000, nur RAM)
ADMIN_VISITS = []            # Aufrufe des geschützten Admin-Panels (max. 2000, nur RAM)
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


def _valid_public_ip(value):
    try:
        parsed = ipaddress.ip_address(str(value).strip())
        return str(parsed) if parsed.is_global else None
    except (ValueError, TypeError):
        return None


def _client_ip_info():
    # Render traffic passes through Cloudflare. Prefer its single-value visitor header.
    for header in ("CF-Connecting-IP", "CF-Connecting-IPv6"):
        candidate = _valid_public_ip(request.headers.get(header, ""))
        if candidate:
            return candidate, header

    # Render documents X-Forwarded-For as the fallback source.
    forwarded = request.headers.get("X-Forwarded-For", "")
    for value in forwarded.split(","):
        candidate = _valid_public_ip(value)
        if candidate:
            return candidate, "X-Forwarded-For"

    candidate = _valid_public_ip(request.remote_addr or "")
    if candidate:
        return candidate, "REMOTE_ADDR"
    return "Unbekannt", "nicht verfügbar"


def _client_ip():
    return _client_ip_info()[0]


_IP_TEXT_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f:.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9A-Fa-f:.])"
    r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)


def _ip_reveal(value):
    safe = html.escape(_limit(value, 64, "Unbekannt"))
    if safe == "Unbekannt":
        return safe
    return (f'<span class="ip-reveal" tabindex="0" '
            f'title="Mit der Maus darüberfahren oder antippen, um die IP anzuzeigen">{safe}</span>')


def _blur_ip_text(value):
    safe = html.escape(str(value or ""))

    def replace_match(match):
        candidate = match.group(0)
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            return candidate
        return (f'<span class="ip-reveal" tabindex="0" '
                f'title="Mit der Maus darüberfahren oder antippen, um die IP anzuzeigen">{candidate}</span>')

    return _IP_TEXT_PATTERN.sub(replace_match, safe)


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
                   "city": raw.get("city", ""), "isp": conn.get("isp", ""), "org": conn.get("org", ""),
                   "asn": conn.get("asn", ""),
                   "lat": raw.get("latitude"), "lon": raw.get("longitude"),
                   "timezone": tz.get("id", "")}
    except Exception as e:
        print(f"[GEO] {type(e).__name__}")
    with _lock:
        _geo_cache[ip] = (now, geo)
    return geo


_MULLVAD_CACHE = {"expires": 0.0, "ips": set()}
MULLVAD_CACHE_TTL = 6 * 60 * 60
VPN_PROVIDER_NAMES = (
    "mullvad", "nordvpn", "protonvpn", "expressvpn", "surfshark",
    "cyberghost", "private internet access", "windscribe", "ivpn",
    "ovpn", "torguard", "hide.me", "purevpn", "ipvanish", "vyprvpn",
    "tunnelbear", "airvpn", "perfect privacy", "strongvpn",
    "hotspot shield", "privado vpn", "vpn unlimited", "astrill",
)
VPN_PROVIDER_LABELS = {
    "mullvad": "Mullvad VPN",
    "nordvpn": "NordVPN",
    "protonvpn": "Proton VPN",
    "expressvpn": "ExpressVPN",
    "surfshark": "Surfshark",
    "cyberghost": "CyberGhost",
    "private internet access": "Private Internet Access",
    "windscribe": "Windscribe",
    "ivpn": "IVPN",
    "ovpn": "OVPN",
    "torguard": "TorGuard",
    "hide.me": "hide.me",
    "purevpn": "PureVPN",
    "ipvanish": "IPVanish",
    "vyprvpn": "VyprVPN",
    "tunnelbear": "TunnelBear",
    "airvpn": "AirVPN",
    "perfect privacy": "Perfect Privacy",
    "strongvpn": "StrongVPN",
    "hotspot shield": "Hotspot Shield",
    "privado vpn": "PrivadoVPN",
    "vpn unlimited": "VPN Unlimited",
    "astrill": "Astrill VPN",
}


def _known_vpn_provider(*values):
    text = " ".join(str(value or "") for value in values).lower()
    for brand in VPN_PROVIDER_NAMES:
        if brand in text:
            return VPN_PROVIDER_LABELS.get(brand, brand)
    return ""


def _mullvad_relay_ips():
    now = time.time()
    with _lock:
        if now < _MULLVAD_CACHE["expires"]:
            return _MULLVAD_CACHE["ips"]

    found = set()
    cache_for = MULLVAD_CACHE_TTL
    try:
        response = requests.get(MULLVAD_RELAY_URL, timeout=8,
                                headers={"User-Agent": "SecurityBot-IP-Check/1.0"})
        response.raise_for_status()
        data = response.json()

        # Mullvad's response is nested: wireguard.relays and bridge.relays.
        # Walk the JSON tree so minor API layout changes do not silently empty the list.
        pending_nodes = [data]
        while pending_nodes:
            node = pending_nodes.pop()
            if isinstance(node, dict):
                if ("ipv4_addr_in" in node or "ipv6_addr_in" in node):
                    if node.get("active") is not False:
                        for field in ("ipv4_addr_in", "ipv6_addr_in"):
                            candidate = _valid_public_ip(node.get(field))
                            if candidate:
                                found.add(candidate)
                for value in node.values():
                    if isinstance(value, (dict, list)):
                        pending_nodes.append(value)
            elif isinstance(node, list):
                pending_nodes.extend(node)

        if not found:
            cache_for = 300
            print("[ANTIVPN] Mullvad-Relaisliste geladen, aber keine aktiven IPs gefunden; erneuter Versuch in 5 Minuten.")
    except Exception as e:
        cache_for = 300
        print(f"[ANTIVPN] Mullvad-Relaisliste nicht erreichbar: {type(e).__name__}")

    with _lock:
        _MULLVAD_CACHE["ips"] = found
        _MULLVAD_CACHE["expires"] = now + cache_for
    return found


def detect_vpn(ip):
    """Erkennt bekannte VPN-, Proxy- und Tor-Ausgänge; None bedeutet unauffällig."""
    if not ANTIVPN_ENABLED:
        return None
    public_ip = _valid_public_ip(ip)
    if not public_ip:
        return None

    now = time.time()
    with _lock:
        cached = _vpn_cache.get(public_ip)
        if cached and now - cached[0] < VPN_TTL:
            return dict(cached[1]) if cached[1] else None

    detection = None
    provider_error = False

    # Mullvad publishes its own active relay inventory; exact IP matching avoids
    # blocking an entire provider subnet or unrelated hosting customers.
    try:
        if public_ip in _mullvad_relay_ips():
            detection = {"provider": "Mullvad VPN", "source": "Mullvad-Relaisliste",
                         "category": "VPN"}
    except Exception as e:
        provider_error = True
        print(f"[ANTIVPN] Mullvad-Abgleich fehlgeschlagen: {type(e).__name__}")

    # ProxyCheck v3 is the general database check for VPN, proxy and Tor exits.
    if detection is None:
        try:
            params = {"tag": "0"}  # Do not store positive IP queries in the provider dashboard.
            if PROXYCHECK_API_KEY:
                params["key"] = PROXYCHECK_API_KEY
            response = requests.get(f"https://proxycheck.io/v3/{public_ip}",
                                    params=params, timeout=7)
            response.raise_for_status()
            payload = response.json()
            node = payload.get(public_ip) if isinstance(payload, dict) else None
            if not isinstance(node, dict) and isinstance(payload, dict):
                node = payload.get("data")

            if isinstance(node, dict):
                flags = node.get("detections") or {}
                operator = node.get("operator") or {}
                network = node.get("network") or {}
                services = [str(x).lower() for x in (operator.get("services") or [])]
                additional_operators = operator.get("additional_operators") or []
                extra_names = []
                if isinstance(additional_operators, list):
                    extra_names = [
                        str(item.get("name") or "")
                        for item in additional_operators if isinstance(item, dict)
                    ]

                provider = (operator.get("name") or network.get("provider")
                            or network.get("organisation") or "")
                provider_match = _known_vpn_provider(provider, *extra_names)
                detected_flags = [
                    name for name in ("anonymous", "vpn", "proxy", "tor")
                    if flags.get(name) is True
                ]
                vpn_services = [
                    name for name in services
                    if "vpn" in name or "proxy" in name
                ]

                if detected_flags or vpn_services or provider_match:
                    category = ", ".join(detected_flags or vpn_services) or "VPN-Anbieter"
                    detection = {
                        "provider": provider_match or provider or "VPN/Proxy-Dienst",
                        "source": "ProxyCheck",
                        "category": category,
                    }
        except Exception as e:
            provider_error = True
            print(f"[ANTIVPN] ProxyCheck-Abfrage fehlgeschlagen: {type(e).__name__}")

    # Secondary ISP/organisation-name check is still attempted if the main API fails.
    if detection is None:
        try:
            geo = _geo_lookup(public_ip)
            provider_match = _known_vpn_provider(geo.get("isp"), geo.get("org"))
            if provider_match:
                detection = {
                    "provider": provider_match,
                    "source": "Netzbetreiber-Daten",
                    "category": "VPN-Anbieter",
                }
        except Exception as e:
            provider_error = True
            print(f"[ANTIVPN] ISP-Prüfung fehlgeschlagen: {type(e).__name__}")

    with _lock:
        # A provider outage should not cache an "allowed" result for the full 30 minutes.
        cache_ttl = 120 if provider_error and detection is None else VPN_TTL
        _vpn_cache[public_ip] = (time.time(), detection)
    return dict(detection) if detection else None

def is_vpn(ip):
    """Compatibility helper for any existing callers."""
    return detect_vpn(ip) is not None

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

/* ------------------------- FESTIVE WINTER REDESIGN ---------------------- */
:root{
 --bg:#080d0b;--panel:rgba(15,27,22,.92);--panel2:rgba(24,38,30,.9);
 --text:#f7f3e8;--muted:#b9c4b8;--line:rgba(218,184,111,.23);
 --red:#d93443;--red2:#ff6975;--cyan:#d7e8d6;--violet:#b8d5b5;
 --green:#77d69b;--gold:#e7bd69;
}
html{scroll-behavior:smooth;scroll-padding-top:100px}
body{
 padding:18px clamp(14px,3vw,42px);
 background:
  radial-gradient(ellipse at 82% 18%,rgba(139,35,43,.22),transparent 35%),
  radial-gradient(ellipse at 12% 65%,rgba(28,92,55,.24),transparent 37%),
  linear-gradient(145deg,#070b09 0%,#101a14 48%,#080d0b 100%);
}
body:before{
 opacity:.1;
 background-image:radial-gradient(rgba(242,211,145,.65) .7px,transparent .7px);
 background-size:34px 34px;
 mask-image:linear-gradient(to bottom,black,transparent 82%);
}
.wrap{width:min(1280px,100%);margin:28px auto 72px}
.site-top{width:min(1360px,100%);margin:0 auto;position:relative;z-index:5}
.garland{
 height:35px;display:flex;align-items:flex-start;justify-content:space-around;
 position:relative;padding:0 2.5%;overflow:hidden;
}
.garland:before{
 content:"";position:absolute;left:1%;right:1%;top:-19px;height:40px;
 border:2px solid rgba(198,180,139,.55);border-color:rgba(198,180,139,.55) transparent transparent;
 border-radius:50%;
}
.bulb{position:relative;z-index:1;display:block;width:9px;height:12px;margin-top:8px;
 border-radius:50% 50% 45% 45%;background:#df4d4d;
 box-shadow:0 0 7px 2px currentColor;animation:bulbGlow 2.2s ease-in-out infinite alternate}
.bulb:before{content:"";position:absolute;top:-3px;left:3px;width:3px;height:4px;background:#a89c83}
.bulb-0{color:#ff6666;background:#e4474c}
.bulb-1{color:#f6d477;background:#f2ca65;animation-delay:.45s}
.bulb-2{color:#8ce0a7;background:#54c982;animation-delay:.9s}
.bulb-3{color:#e7f2dc;background:#e7f2dc;animation-delay:1.35s}
@keyframes bulbGlow{from{filter:brightness(.72);opacity:.72}to{filter:brightness(1.3);opacity:1}}
.site-nav{
 display:flex;align-items:center;justify-content:space-between;gap:22px;
 min-height:78px;padding:12px 20px;border:1px solid rgba(231,189,105,.18);
 border-radius:20px;background:rgba(8,14,10,.78);backdrop-filter:blur(18px);
 box-shadow:0 12px 36px rgba(0,0,0,.24),inset 0 1px rgba(255,255,255,.04);
}
.brand{display:flex;align-items:center;gap:12px;text-decoration:none;color:var(--text);min-width:220px}
.brand-icon{width:43px;height:43px;display:grid;place-items:center;border-radius:14px;
 color:#f7d88e;font-size:23px;background:linear-gradient(145deg,#842b32,#254b32);
 box-shadow:0 0 22px rgba(231,189,105,.2);border:1px solid rgba(231,189,105,.34)}
.brand-name{display:block;font-weight:950;letter-spacing:.08em;font-size:15px}
.brand-name span{color:#e8c477}
.brand-tag{display:block;margin-top:3px;color:#91a392;font-size:9px;letter-spacing:.2em;font-weight:800}
.site-links{display:flex;align-items:center;justify-content:center;gap:clamp(12px,2.2vw,34px);flex:1}
.site-links a{color:#c6cec3;text-decoration:none;font-size:13px;font-weight:750;transition:color .18s}
.site-links a:hover{color:#f1ce7b}
.ip-reveal{display:inline-block;filter:blur(4px);transition:filter .18s ease;cursor:help;user-select:none;white-space:nowrap}
.ip-reveal:hover,.ip-reveal:focus{filter:blur(0);user-select:text;outline:1px dashed rgba(231,189,105,.45);outline-offset:3px}
.vpn-block-card{max-width:760px;margin:6vh auto;border-color:rgba(255,87,97,.42);background:linear-gradient(145deg,rgba(49,17,23,.96),rgba(17,12,17,.98));text-align:center}
.vpn-emblem{width:88px;height:88px;margin:0 auto 22px;display:grid;place-items:center;border-radius:26px;background:rgba(218,52,67,.16);border:1px solid rgba(255,103,112,.5);color:#ff737c;font-size:42px;box-shadow:0 0 34px rgba(220,57,72,.19)}
.vpn-title{color:#ff737c;font-size:clamp(2rem,5vw,3.3rem);letter-spacing:.05em;text-shadow:0 0 24px rgba(255,80,92,.2)}
.vpn-message{max-width:600px;margin:14px auto 22px;color:#e3d1d0;line-height:1.75}
.vpn-provider{display:inline-flex;margin:0 auto 16px;padding:8px 13px;border-radius:99px;background:rgba(255,95,104,.09);border:1px solid rgba(255,95,104,.27);color:#ffb5b8;font-size:12px;font-weight:800}
.site-links .tab-link{
 border:0;background:transparent;color:#c6cec3;padding:11px 13px;border-radius:12px;
 font:inherit;font-size:13px;font-weight:800;white-space:nowrap;cursor:pointer;
 transition:background .18s,color .18s,box-shadow .18s;
}
.site-links .tab-link:hover{color:#f1ce7b;background:rgba(231,189,105,.07)}
.site-links .tab-link.active{
 color:#f5d78f;background:linear-gradient(145deg,rgba(142,47,54,.36),rgba(40,91,55,.28));
 border:1px solid rgba(231,189,105,.28);box-shadow:inset 0 1px rgba(255,255,255,.05),0 0 18px rgba(231,189,105,.08);
}
.tab-panel{display:none;animation:tabEnter .24s ease}
.tab-panel.active{display:block}
.tab-panel[hidden],.perm-card[hidden]{display:none!important}
@keyframes tabEnter{from{opacity:.55;transform:translateY(5px)}to{opacity:1;transform:translateY(0)}}
.overview-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;margin-top:18px}
.overview-tile{padding:20px;border-radius:18px;border:1px solid rgba(231,189,105,.18);background:linear-gradient(145deg,rgba(34,53,37,.62),rgba(12,21,15,.8))}
.overview-tile b{display:block;color:#f0d18a;font-size:1.04rem;margin-bottom:7px}
.overview-tile p{color:#bdc9bc;font-size:.86rem;line-height:1.55;margin:0}
.tab-heading{display:flex;align-items:flex-end;justify-content:space-between;gap:15px;flex-wrap:wrap;margin:28px 0 18px}
.tab-heading h1{font-size:clamp(1.7rem,3vw,2.4rem);margin:0;color:#f5efdf}
.tab-heading p{margin:8px 0 0;color:#b9c7b7;line-height:1.55}
.data-panel{padding:clamp(17px,2.8vw,28px);margin:16px 0;border-radius:20px;border:1px solid rgba(231,189,105,.18);background:linear-gradient(145deg,rgba(24,38,28,.76),rgba(11,19,14,.86))}
.data-panel h2{margin:0 0 8px;color:#f0d18a;font-size:1.28rem}
.data-panel .perm-note{margin:0 0 15px}
.data-panel .twrap{max-height:62vh}
.data-table{min-width:650px}
.data-table th{position:sticky;top:0;background:#142319;z-index:1}
.data-table td{overflow-wrap:anywhere}
.activity-feed{max-height:72vh!important;padding:4px}
.activity-feed .log-line{padding:19px 20px;margin:12px 4px;font-size:.98rem;border-radius:14px}
.activity-feed .log-meta{font-size:.82rem}
.activity-feed .log-line strong{font-size:1.04rem}
.perm-search-wrap{margin:20px 0 14px;padding:17px;border-radius:16px;background:rgba(5,12,8,.45);border:1px solid rgba(231,189,105,.21)}
.perm-search-wrap label{margin:0 0 8px}
.perm-search{display:block;width:100%;max-width:620px;font-size:1rem;padding:14px 16px}
.perm-search-hint{margin:8px 0 0;color:#aebcae;font-size:.78rem}
.perm-clear-one{display:inline-flex;align-items:center;justify-content:center;width:36px;height:36px;flex:0 0 36px;border-radius:11px;border:1px solid rgba(255,91,99,.42);background:rgba(194,43,54,.13);color:#ff858a;font-size:17px;cursor:pointer;transition:transform .18s,background .18s,box-shadow .18s}
.perm-clear-one:hover{transform:translateY(-1px);background:rgba(194,43,54,.27);box-shadow:0 0 16px rgba(255,75,85,.18)}
.perm-clear-one:disabled,.clear-all:disabled{opacity:.55;cursor:wait;transform:none}
.clear-all{display:inline-flex;align-items:center;gap:9px;margin:12px 0 4px;padding:12px 17px;border-radius:12px;border:1px solid rgba(255,102,112,.58);background:linear-gradient(110deg,#8f1e2d,#dc3948);color:#fff;font-weight:900;letter-spacing:.035em;cursor:pointer;box-shadow:0 8px 20px rgba(170,35,48,.2);transition:transform .18s,filter .18s}
.clear-all:hover{transform:translateY(-1px);filter:brightness(1.12)}
@media(max-width:900px){.site-links .tab-link{padding:10px 9px;font-size:12px}}
@media(max-width:680px){
 .site-links{order:3;flex-basis:100%;justify-content:flex-start;padding:8px 0 3px;overflow-x:auto}
 .site-links .tab-link{padding:9px 10px}
 .overview-grid{grid-template-columns:1fr}
 .tab-heading{margin-top:20px}
 .data-panel{padding:14px}
 .activity-feed .log-line{padding:15px}
}
.nav-right{display:flex;align-items:center;gap:10px}
.nav-pill{display:inline-flex;align-items:center;gap:8px;padding:9px 13px;border-radius:99px;
 color:#e7d5a5;border:1px solid rgba(231,189,105,.28);background:rgba(231,189,105,.07);
 font-size:10px;font-weight:900;letter-spacing:.1em;white-space:nowrap}
.nav-pill .dot{width:7px;height:7px;border-radius:50%;background:#77d69b;box-shadow:0 0 10px #77d69b}
.nav-locale{color:#d9ded5;font-size:11px;font-weight:800;border:1px solid rgba(255,255,255,.13);
 border-radius:99px;padding:9px 12px;white-space:nowrap}
.hero-banner{
 display:grid;grid-template-columns:minmax(0,1.2fr) minmax(260px,.8fr);align-items:center;
 gap:24px;min-height:360px;margin:26px 0 24px;padding:clamp(28px,5vw,58px);
 position:relative;overflow:hidden;border-radius:28px;
 border:1px solid rgba(231,189,105,.3);
 background:
  radial-gradient(ellipse at 80% 35%,rgba(168,55,51,.24),transparent 39%),
  radial-gradient(ellipse at 94% 95%,rgba(47,113,67,.25),transparent 45%),
  linear-gradient(112deg,rgba(8,15,11,.98),rgba(22,31,23,.94) 56%,rgba(15,26,19,.96));
 box-shadow:0 28px 80px rgba(0,0,0,.38),inset 0 1px rgba(255,255,255,.05);
}
.hero-banner:after{content:"";position:absolute;inset:0;pointer-events:none;opacity:.13;
 background-image:radial-gradient(#f4dca7 1px,transparent 1px);background-size:27px 27px;
 mask-image:linear-gradient(90deg,transparent 10%,black 100%)}
.hero-copy{position:relative;z-index:2;max-width:720px}
.hero-badge{display:inline-flex;align-items:center;gap:10px;padding:10px 15px;margin-bottom:22px;
 color:#f2d48e;border:1px solid rgba(231,189,105,.46);border-radius:99px;
 background:rgba(231,189,105,.09);font-size:10px;font-weight:900;letter-spacing:.19em;text-transform:uppercase;
 box-shadow:0 0 22px rgba(231,189,105,.09)}
.hero-badge span{font-size:15px}
.hero-banner h1{font-size:clamp(2.35rem,5.6vw,5.1rem);line-height:.98;letter-spacing:-.055em;
 font-weight:1000;margin:0 0 16px;text-transform:uppercase;text-shadow:0 7px 28px rgba(0,0,0,.35)}
.hero-banner h1 span{display:block;color:#f0ca78;margin-top:8px;font-size:.73em;letter-spacing:-.04em}
.hero-copy .sub{font-size:15px;max-width:620px;margin:0 0 23px;color:#c0cabe}
.hero-tags{display:flex;flex-wrap:wrap;gap:9px}
.hero-tags span{padding:8px 11px;border-radius:9px;color:#d9e3d6;background:rgba(255,255,255,.055);
 border:1px solid rgba(255,255,255,.1);font-size:10px;font-weight:850;letter-spacing:.08em}
.hero-ornament{height:270px;position:relative;z-index:2;display:grid;place-items:center}
.tree-glow{position:absolute;width:270px;height:250px;border-radius:50%;
 background:radial-gradient(circle,rgba(214,165,83,.19),transparent 68%);filter:blur(10px)}
.tree-star{position:absolute;top:3px;color:#f5d17b;font-size:35px;text-shadow:0 0 25px #f5d17b;z-index:3}
.tree-layer{position:absolute;width:0;height:0;border-left:76px solid transparent;border-right:76px solid transparent;
 border-bottom:102px solid #28543a;filter:drop-shadow(0 10px 18px rgba(0,0,0,.3))}
.tree-one{top:48px;border-left-width:54px;border-right-width:54px;border-bottom-width:78px;border-bottom-color:#39734a}
.tree-two{top:92px;border-left-width:78px;border-right-width:78px;border-bottom-width:100px;border-bottom-color:#28583b}
.tree-three{top:144px;border-left-width:104px;border-right-width:104px;border-bottom-width:115px;border-bottom-color:#1d472f}
.tree-trunk{position:absolute;top:240px;width:30px;height:26px;background:#805333;border-radius:3px}
.tree-light{position:absolute;z-index:3;width:9px;height:9px;border-radius:50%;box-shadow:0 0 13px currentColor}
.tree-light.red{top:120px;left:calc(50% - 24px);color:#ff7373;background:#ff7373}
.tree-light.gold{top:167px;left:calc(50% + 28px);color:#f5d477;background:#f5d477}
.tree-light.green{top:198px;left:calc(50% - 49px);color:#81e4a6;background:#81e4a6}
.tree-light.ice{top:92px;left:calc(50% + 26px);color:#e9f3dd;background:#e9f3dd}
.gift{position:absolute;bottom:0;width:58px;height:46px;border-radius:5px;background:#a72e3c;
 box-shadow:0 12px 20px rgba(0,0,0,.25)}
.gift:before{content:"";position:absolute;left:24px;top:0;width:10px;height:100%;background:#e8c477}
.gift:after{content:"";position:absolute;left:16px;top:-12px;width:26px;height:14px;
 border:5px solid #e8c477;border-bottom:0;border-radius:15px 15px 0 0}
.gift-a{left:calc(50% - 102px);transform:scale(.84);background:#a62e3b}
.gift-b{left:calc(50% + 45px);transform:scale(.72);background:#245c3b}
.card.dashboard-card{padding:clamp(18px,3vw,34px);border-color:rgba(231,189,105,.2)}
.dashboard-head{display:flex;align-items:flex-start;justify-content:space-between;gap:20px;flex-wrap:wrap}
.dashboard-head h2{margin:0;font-size:clamp(1.45rem,2.7vw,2rem);color:#f5efdf}
.dashboard-head .sub{margin:7px 0 0;font-size:13px}
.dashboard-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:18px;margin-top:20px}
.panel{min-width:0;padding:22px;border-radius:20px;border:1px solid rgba(216,194,145,.16);
 background:linear-gradient(145deg,rgba(24,38,28,.76),rgba(11,19,14,.86));box-shadow:inset 0 1px rgba(255,255,255,.035)}
.panel h2{margin:0 0 14px;font-size:1.12rem;color:#f0d18a}
.panel-wide{grid-column:1/-1}
.stats{gap:14px;margin:22px 0 18px}
.stat{border-color:rgba(231,189,105,.2);background:linear-gradient(145deg,rgba(39,60,42,.58),rgba(15,25,18,.84))}
.stat b{color:#f1ce7c;text-shadow:0 0 18px rgba(241,206,124,.25)}
.stat span{color:#b4c0b1}
.log-line{border-color:rgba(122,184,133,.18);border-left-color:#77bd83;background:rgba(93,143,93,.07)}
.log-line.warn{border-color:rgba(218,75,82,.35);border-left-color:#e35b62;background:rgba(218,75,82,.07)}
.log-line strong{color:#f2e8ce}
.log-line p{margin:7px 0 0;color:#bdc9bc;line-height:1.5;overflow-wrap:anywhere}
.log-meta{color:#dabb78;font-size:.75rem;margin-bottom:5px;letter-spacing:.04em}
.twrap{max-height:390px;border-color:rgba(231,189,105,.15)}
table{font-size:.82rem}
th{color:#e5c477}
td{color:#d9e0d5}
.perm-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:13px}
.perm-card{border-color:rgba(231,189,105,.2);background:linear-gradient(145deg,rgba(34,53,37,.62),rgba(12,21,15,.8))}
.perm-head h3{color:#f5efdf}
.perm-desc{color:#b9c7b7}
.perm-note{color:#bfccbc}
.api-status{display:flex;align-items:center;gap:10px;margin:14px 0 4px;padding:12px 14px;border:1px solid rgba(119,214,155,.24);border-radius:12px;background:rgba(70,133,81,.09);color:#c7e7c9;font-size:.82rem}
.api-dot{width:8px;height:8px;flex:0 0 8px;border-radius:50%;background:#77d69b;box-shadow:0 0 12px #77d69b}
label{color:#e8c87d}
input,textarea{background:rgba(4,10,7,.55);border-color:rgba(231,189,105,.24)}
.btn-green{background:linear-gradient(110deg,#3b9c62,#8bd49b);color:#08130b;box-shadow:0 0 22px rgba(109,203,133,.2)}
.btn-red{background:linear-gradient(110deg,#9e2938,#dc4d59)}
.status-pill{color:#a7e4b2;border-color:rgba(119,214,155,.32);background:rgba(119,214,155,.08)}
.notice{border-color:rgba(231,189,105,.17);color:#aebcae}
.footer{color:#879687}
@media(max-width:900px){
 .site-nav{flex-wrap:wrap}.site-links{order:3;flex-basis:100%;justify-content:flex-start;padding:8px 2px 3px}
 .hero-banner{grid-template-columns:1fr .65fr}.hero-ornament{transform:scale(.86)}
}
@media(max-width:680px){
 body{padding:12px}.wrap{margin:18px auto 42px}.garland{height:28px}
 .site-nav{padding:12px 14px;min-height:65px}.brand{min-width:0}.brand-icon{width:38px;height:38px}
 .nav-pill{display:none}.site-links{gap:16px;overflow:auto}.site-links a{white-space:nowrap;font-size:12px}
 .hero-banner{grid-template-columns:1fr;min-height:0;padding:28px 22px}.hero-ornament{height:195px;transform:scale(.78);margin-top:-5px}
 .dashboard-grid{grid-template-columns:1fr}.panel-wide{grid-column:auto}
 .stats{grid-template-columns:1fr 1fr}.stats .stat:last-child{grid-column:1/-1}
 .card.dashboard-card{padding:16px}.panel{padding:16px}.perm-grid{grid-template-columns:1fr}
}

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
    is_dashboard = request.path == "/admin"
    if is_dashboard:
        nav_links = (
            '<button type="button" class="tab-link active" data-tab-target="overview" aria-selected="true">Übersicht</button>'
            '<button type="button" class="tab-link" data-tab-target="visits" aria-selected="false">Seitenbesuche</button>'
            '<button type="button" class="tab-link" data-tab-target="activity" aria-selected="false">Aktivitäten</button>'
            '<button type="button" class="tab-link" data-tab-target="permissions" aria-selected="false">Berechtigungen</button>'
        )
    else:
        nav_links = (
            '<a href="/">Startseite</a>'
            '<a href="/privacy">Datenschutz</a>'
            '<a href="https://discord.com" target="_blank" rel="noopener">Discord</a>'
        )
    bulbs = "".join(
        f'<span class="bulb bulb-{i % 4}"></span>' for i in range(20)
    )
    site_header = f"""<div class="site-top">
<div class="garland" aria-hidden="true">{bulbs}</div>
<header class="site-nav">
<a class="brand" href="/" aria-label="SecurityBot Startseite">
<span class="brand-icon">✦</span>
<span><span class="brand-name">SECURITY<span>BOT</span></span>
<span class="brand-tag">WINTER SECURITY EDITION</span></span>
</a>
<nav class="site-links">{nav_links}</nav>
<div class="nav-right">
<span class="nav-pill"><i class="dot"></i> FESTTAGS-MODUS</span>
<span class="nav-locale">❄ DE</span>
</div>
</header>
</div>"""
    tab_script = """<script>
(function(){
  const buttons = Array.from(document.querySelectorAll("[data-tab-target]"));
  const panels = Array.from(document.querySelectorAll("[data-tab-panel]"));
  function activate(name){
    buttons.forEach(button => {
      const active = button.dataset.tabTarget === name;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
    });
    panels.forEach(panel => {
      const active = panel.dataset.tabPanel === name;
      panel.classList.toggle("active", active);
      panel.hidden = !active;
    });
  }
  buttons.forEach(button => button.addEventListener("click", () => activate(button.dataset.tabTarget)));
  activate(location.hash === "#permissions" ? "permissions" : "overview");
  const search = document.getElementById("permission-search");
  if(search){
    const cards = Array.from(document.querySelectorAll(".perm-card"));
    const empty = document.getElementById("permission-no-results");
    search.addEventListener("input", () => {
      const query = search.value.trim().toLocaleLowerCase();
      let shown = 0;
      cards.forEach(card => {
        const searchable = card.textContent + " " + Array.from(card.querySelectorAll("input")).map(input => input.value).join(" ");
        const match = searchable.toLocaleLowerCase().includes(query);
        card.hidden = !match;
        if(match) shown++;
      });
      if(empty) empty.hidden = shown !== 0;
    });
  }
  async function clearPermission(command, button){
    const all = command === "all";
    const message = all
      ? "Wirklich ALLE Berechtigungen für sämtliche Commands entfernen? Alle Benutzer-IDs, Rollen-IDs und „Alle dürfen“-Freigaben werden zurückgesetzt."
      : "Wirklich alle Benutzer- und Rollen-Freigaben für /" + command + " entfernen?";
    if(!window.confirm(message)) return;
    const form = document.getElementById("permission-form");
    const csrfInput = form && form.querySelector('input[name="csrf"]');
    if(!csrfInput){ window.alert("Sicherheits-Token fehlt. Bitte lade die Seite neu."); return; }
    button.disabled = true;
    try{
      const payload = new URLSearchParams({csrf: csrfInput.value, command: command});
      const response = await fetch("/admin/permissions/clear", {
        method: "POST", credentials: "same-origin",
        headers: {"Content-Type":"application/x-www-form-urlencoded"}, body: payload
      });
      if(!response.ok) throw new Error("HTTP " + response.status);
      location.hash = "#permissions";
      location.reload();
    }catch(error){
      button.disabled = false;
      window.alert("Die Berechtigungen konnten nicht entfernt werden. Bitte versuche es erneut.");
    }
  }
  document.querySelectorAll("[data-clear-command]").forEach(button => {
    button.addEventListener("click", () => clearPermission(button.dataset.clearCommand, button));
  });
  const clearAll = document.querySelector("[data-clear-all]");
  if(clearAll) clearAll.addEventListener("click", () => clearPermission("all", clearAll));
})();
</script>""" if is_dashboard else ""
    return f"""<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#080d0b">
<title>{html.escape(title)} · SecurityBot</title>{BASE_STYLE}</head>
<body><div class="ambient ambient-red"></div><div class="ambient ambient-cyan"></div>
{site_header}
<main class="wrap">{body}</main>
{tab_script}
<div class="footer">✦ SECURITYBOT · FESTIVE WINTER EDITION · DISCORD ACCESS CONTROL ✦</div>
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



def vpn_block_page(detection=None):
    detection = detection or {}
    provider = html.escape(str(detection.get("provider") or "VPN / Proxy"))
    return (page("VPN erkannt", f"""<section class="card vpn-block-card">
<div class="vpn-emblem">🛡</div>
<div class="kicker" style="color:#ff9aa0">SICHERHEITSPRÜFUNG · DISCORD</div>
<h1 class="vpn-title">VPN ERKANNT</h1>
<p class="vpn-message">Unsere Sicherheitsprüfung hat eine VPN-, Proxy- oder Tor-Verbindung erkannt. Bitte schalte deinen VPN-Dienst aus und starte die Verifizierung anschließend erneut.</p>
<div class="vpn-provider">Erkannt: {provider}</div>
<p class="sub" style="margin:8px auto 20px">Falls du kein VPN verwendest, deaktiviere testweise Proxy-Erweiterungen oder andere Anonymisierungsdienste. Bei einem Fehlalarm wende dich bitte an den Server-Owner.</p>
<a class="btn btn-red" href="https://discord.com/channels/{html.escape(GUILD_ID)}">Zurück zu Discord und erneut versuchen</a>
<div class="notice">Die Prüfung erfolgt anhand der erkannten Verbindungs-IP und aktueller VPN-/Proxy-Datenbanken.</div>
</section>""" + TRACKER), 403)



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
    vpn_detection = detect_vpn(ip)
    if vpn_detection:
        with _lock:
            results[state] = {"status": "error", "reason": "vpn_detected",
                              "provider": vpn_detection.get("provider", "")}
        _record_event("vpn", "🚫 VPN ERKANNT",
                      f"IP {ip} wurde als {vpn_detection.get('provider', 'VPN/Proxy')} erkannt "
                      f"(Quelle: {vpn_detection.get('source', 'unbekannt')}). Verifizierung abgelehnt.",
                      0xE74C3C)
        return vpn_block_page(vpn_detection)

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


@app.route("/log", methods=["GET", "POST"])
def log_visitor():
    ip = _client_ip()
    limited = _rate_limited(ip)
    if limited or not _same_origin():
        return ("rate limited", 429) if limited else ("forbidden", 403)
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
        geo = _geo_lookup(d["ip"]) if (d.get("uid") or SITE_WEBHOOK_URL) else {}
        page_path = _limit(d.get("page") or "/", 512, "/")
        # Admin-Aufrufe werden separat direkt in admin_dashboard erfasst.
        if not page_path.startswith("/admin"):
            visit = {
                "uid": _limit(d.get("uid", ""), 24, ""),
                "name": _limit(d.get("name") or d.get("dn") or "", 128, ""),
                "ip": _limit(d.get("ip", ""), 64, ""),
                "page": page_path,
                "at": datetime.now(timezone.utc).isoformat(),
            }
            with _lock:
                PAGE_VISITS.insert(0, visit)
                while len(PAGE_VISITS) > 5000:
                    PAGE_VISITS.pop()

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
            {"name": "📄 Seite", "value": _limit(d.get("host", "") + page_path, 1024)},
            {"name": "💻 Browser / Gerät", "value": _limit(d.get("ua"), 1024)},
            {"name": "🔗 Referrer", "value": _limit(d.get("ref"), 1024)},
        ]
        if d.get("uid"):
            lines = [x for x in (d.get("name"), d.get("dn"), f"ID: {d['uid']}") if x]
            fields.insert(1, {"name": "👤 Discord-Konto",
                              "value": "\n".join(lines)[:1024], "inline": False})

        if SITE_WEBHOOK_URL:
            try:
                requests.post(SITE_WEBHOOK_URL, json={
                    "username": "Site-Logger",
                    "embeds": [{"title": "🌐 Website-Besuch erfasst",
                                "description": "Besucherdaten für Sicherheits- und Verifizierungszwecke",
                                "color": 0xC0392B, "fields": fields,
                                "footer": {"text": "Site-Logger · 🎄 Weihnachtsdesign"},
                                "timestamp": datetime.now(timezone.utc).isoformat()}]},
                    timeout=5)
            except Exception as e:
                print(f"[MIRROR] {type(e).__name__}")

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
    # Jeden erfolgreichen Aufruf des geschützten Dashboards protokollieren.
    admin_visit = {
        "uid": _limit(session.get("admin_id", ""), 24, ""),
        "name": _limit(session.get("admin_name", "Owner"), 128, "Owner"),
        "ip": _client_ip(),
        "at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        ADMIN_VISITS.insert(0, admin_visit)
        while len(ADMIN_VISITS) > 2000:
            ADMIN_VISITS.pop()

        page_visits = list(PAGE_VISITS)
        admin_visits = list(ADMIN_VISITS)
        rows = sorted(IPDATA.items(), key=lambda kv: kv[1].get("saved_at", ""),
                      reverse=True)[:100]
        total, pend = len(IPDATA), len(pending_verifications)
        events = [e for e in EVENTS if e.get("kind") != "visit"]

        visitor_summary = {}
        for visit in page_visits:
            uid = str(visit.get("uid") or "")
            ip = str(visit.get("ip") or "Unbekannt")
            key = ("discord", uid) if uid else ("ip", ip)
            if key not in visitor_summary:
                visitor_summary[key] = {
                    "uid": uid,
                    "name": visit.get("name") or ("Nicht verifiziert" if not uid else uid),
                    "ip": ip,
                    "count": 0,
                    "last": visit.get("at", ""),
                }
            visitor_summary[key]["count"] += 1

        visitor_summary_rows = []
        for v in visitor_summary.values():
            visitor_summary_rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><strong>{}</strong></td><td>{} UTC</td></tr>".format(
                    html.escape(v["name"]),
                    html.escape(v["uid"] or "—"),
                    _ip_reveal(v["ip"]),
                    v["count"],
                    html.escape(v["last"][:19].replace("T", " ")),
                )
            )
        visitor_summary_html = "".join(visitor_summary_rows) or (
            '<tr><td colspan="5">Noch keine öffentlichen Seitenbesuche erfasst.</td></tr>'
        )

        recent_page_rows = []
        for v in page_visits[:100]:
            recent_page_rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{} UTC</td></tr>".format(
                    html.escape(v.get("name") or "Nicht verifiziert"),
                    html.escape(v.get("page") or "/"),
                    _ip_reveal(v.get("ip") or "Unbekannt"),
                    html.escape(v.get("at", "")[:19].replace("T", " ")),
                )
            )
        recent_page_html = "".join(recent_page_rows) or (
            '<tr><td colspan="4">Noch keine Seitenaufrufe vorhanden.</td></tr>'
        )

        admin_visit_rows = []
        for v in admin_visits[:200]:
            admin_visit_rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{} UTC</td></tr>".format(
                    html.escape(v["name"]),
                    html.escape(v["uid"]),
                    _ip_reveal(v["ip"]),
                    html.escape(v["at"][:19].replace("T", " ")),
                )
            )
        admin_visit_html = "".join(admin_visit_rows) or (
            '<tr><td colspan="4">Noch keine Admin-Aufrufe protokolliert.</td></tr>'
        )

        permission_cards = []
        for command, (label, description) in PERMISSION_COMMANDS.items():
            current = PERMISSIONS.get(command, {})
            role_ids = html.escape(", ".join(str(x) for x in current.get("roles", [])))
            user_ids = html.escape(", ".join(str(x) for x in current.get("users", [])))
            everyone_checked = "checked" if current.get("everyone", False) else ""
            search_text = html.escape((command + " " + label + " " + description).lower())
            permission_cards.append(f"""<article class="perm-card" data-search="{search_text}">
<div class="perm-head"><h3>/{html.escape(command)} · {html.escape(label)}</h3>
<div style="display:flex;align-items:center;gap:9px"><span class="status-pill">Zugriff</span>
<button type="button" class="perm-clear-one" data-clear-command="{html.escape(command)}" title="Berechtigungen für /{html.escape(command)} entfernen" aria-label="Berechtigungen für /{html.escape(command)} entfernen">🗑</button></div></div>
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

    logs_html = "".join(
        f'<article class="log-line{" warn" if e["kind"] in ("vpn", "login") else ""}">'
        f'<div class="log-meta">{html.escape(e["at"][:19].replace("T", " "))} UTC</div>'
        f'<strong>{html.escape(e["title"])}</strong>'
        f'<p>{_blur_ip_text(e["description"])}</p></article>'
        for e in events
    ) or '<div class="log-line">Noch keine Ereignisse vorhanden.</div>'

    owner_name = html.escape(session.get("admin_name", "Owner"))
    csrf_token = html.escape(session.get("csrf", ""))
    api_status = (
        '<div class="api-status"><span class="api-dot"></span>'
        'Geschützte Verbindung zum Bot ist auf der Website konfiguriert.</div>'
        if BOT_API_KEY else
        '<div class="log-line warn">BOT_API_KEY fehlt auf der Website. Der Bot kann die Berechtigungen nicht abrufen.</div>'
    )

    body = f"""<section class="tab-panel active" id="tab-overview" data-tab-panel="overview">
<section class="hero-banner" id="top">
<div class="hero-copy">
<div class="hero-badge"><span>✦</span> OFFIZIELLE WEBSITE · SECURITYBOT</div>
<h1>SECURITYBOT<span>WEIHNACHTS CONTROL CENTER</span></h1>
<p class="sub">Dein Server. Deine Regeln. Ein festlicher Überblick über Sicherheit, Aktivitäten und Zugriffsrechte.</p>
<div class="hero-tags">
<span>❄ OWNER PANEL</span><span>🎄 WINTER EDITION</span><span>🛡 DISCORD SECURITY</span>
</div>
</div>
<div class="hero-ornament" aria-hidden="true">
<div class="tree-glow"></div><div class="tree-star">✦</div>
<div class="tree-layer tree-one"></div><div class="tree-layer tree-two"></div>
<div class="tree-layer tree-three"></div><div class="tree-trunk"></div>
<div class="tree-light red"></div><div class="tree-light gold"></div>
<div class="tree-light green"></div><div class="tree-light ice"></div>
<div class="gift gift-a"></div><div class="gift gift-b"></div>
</div>
</section>

<section class="card dashboard-card">
<div class="dashboard-head">
<div><div class="kicker">🎄 PRIVATER BEREICH · OWNER</div>
<h2>Willkommen zurück, {owner_name}!</h2>
<p class="sub">Dies ist deine Start-Übersicht. Nutze die Reiter oben, um zwischen den Bereichen zu wechseln.</p></div>
<form method="post" action="/admin/logout">
<input type="hidden" name="csrf" value="{csrf_token}">
<button class="btn btn-red" type="submit">Abmelden</button></form>
</div>
<div class="stats">
<div class="stat"><b>{len(page_visits)}</b><span>Öffentliche Seitenaufrufe</span></div>
<div class="stat"><b>{len(visitor_summary)}</b><span>Erkannte Besucher</span></div>
<div class="stat"><b>{len(admin_visits)}</b><span>Admin-Aufrufe</span></div>
</div>
<div class="overview-grid">
<article class="overview-tile"><b>🎄 Seitenbesuche</b><p>Sieh, wie häufig die öffentliche Website besucht wurde, welche IPs zugeordnet sind und wann zuletzt ein Aufruf stattfand.</p></article>
<article class="overview-tile"><b>📜 Aktivitäten</b><p>Alle erfassten Sicherheits-, Login- und Verifizierungsereignisse übersichtlich in einer eigenen Ansicht.</p></article>
<article class="overview-tile"><b>🛡 Berechtigungen</b><p>Suche Slash-Commands und verwalte Benutzer-IDs, Rollen-IDs und den Zugriff für alle.</p></article>
</div>
<div class="notice">Besucher werden nur dann einem Discord-Konto zugeordnet, wenn ein gültiges Verifizierungs-Cookie vorhanden ist. Andernfalls erfolgt die Zusammenfassung nach IP-Adresse.</div>
</section>
</section>

<section class="tab-panel" id="tab-visits" data-tab-panel="visits" hidden>
<div class="tab-heading"><div><div class="kicker">🎄 BESUCHER-ANALYTIK</div>
<h1>Seitenbesuche</h1><p>Öffentliche Website-Aufrufe und Zugriffe auf das geschützte Admin-Panel.</p></div>
<span class="nav-pill"><i class="dot"></i> LIVE IM ARBEITSSPEICHER</span></div>
<section class="data-panel">
<h2>🌐 Öffentliche Website · Besucherhäufigkeit</h2>
<p class="perm-note">Zusammengefasst nach Discord-Konto, wenn verifiziert; sonst nach IP-Adresse. „Aufrufe“ zählt die erfassten Seitenaufrufe.</p>
<div class="twrap"><table class="data-table"><thead><tr>
<th>Besucher</th><th>Discord-ID</th><th>Zuletzt erkannte IP</th><th>Aufrufe</th><th>Zuletzt gesehen (UTC)</th>
</tr></thead><tbody>{visitor_summary_html}</tbody></table></div>
</section>
<section class="data-panel">
<h2>🕘 Letzte öffentliche Seitenaufrufe</h2>
<p class="perm-note">Die letzten 100 Aufrufe mit Seite, IP-Adresse und Zeitpunkt.</p>
<div class="twrap"><table class="data-table"><thead><tr>
<th>Besucher</th><th>Seite</th><th>IP-Adresse</th><th>Zeitpunkt (UTC)</th>
</tr></thead><tbody>{recent_page_html}</tbody></table></div>
</section>
<section class="data-panel">
<h2>🔐 Admin-Seitenaufrufe</h2>
<p class="perm-note">Jeder erfolgreiche Aufruf des Admin-Dashboards wird mit Owner-Konto, Discord-ID, IP und Zeitpunkt protokolliert.</p>
<div class="twrap"><table class="data-table"><thead><tr>
<th>Admin</th><th>Discord-ID</th><th>IP-Adresse</th><th>Zeitpunkt (UTC)</th>
</tr></thead><tbody>{admin_visit_html}</tbody></table></div>
</section>
</section>

<section class="tab-panel" id="tab-activity" data-tab-panel="activity" hidden>
<div class="tab-heading"><div><div class="kicker">🛡 SICHERHEIT & SYSTEM</div>
<h1>Aktivitäten</h1><p>Die letzten erfassten Ereignisse, jeweils mit Zeitpunkt und Details.</p></div></div>
<section class="data-panel"><div class="activity-feed">{logs_html}</div></section>
</section>

<section class="tab-panel" id="tab-permissions" data-tab-panel="permissions" hidden>
<div class="tab-heading"><div><div class="kicker">🛡 ACCESS CONTROL</div>
<h1>Commands & Berechtigungen</h1><p>Verwalte gezielt, welche Benutzer und Rollen die Slash-Commands verwenden dürfen.</p></div></div>
<section class="data-panel">
<div class="dashboard-head"><div><h2>🔎 Befehl suchen & filtern</h2>
<p class="perm-note">Suche nach Command-Namen, Bezeichnung, Beschreibung oder einer eingetragenen ID.</p></div>
<span class="nav-pill"><i class="dot"></i> PERMISSION CENTER</span></div>
<div class="perm-search-wrap">
<label for="permission-search">Berechtigungen durchsuchen</label>
<input class="perm-search" id="permission-search" type="search" placeholder="z. B. /ban, timeout, Benutzer-ID oder Rolle …" autocomplete="off">
<p class="perm-search-hint">Die Liste wird während der Eingabe gefiltert.</p>
</div>
{api_status}
<div class="perm-note" style="margin-top:10px">Mehrere IDs kannst du durch Kommas trennen. Ist „Alle dürfen“ deaktiviert und sind keine IDs eingetragen, bleibt der Command für normale Mitglieder gesperrt. Deine Owner-Berechtigung bleibt davon unabhängig.</div>
<div class="perm-note" style="margin-top:8px">Die Berechtigungen liegen derzeit im Arbeitsspeicher des Webservers. Bei einem Neustart oder neuen Deploy werden sie zurückgesetzt; eine dauerhafte Speicherung ist noch nicht eingerichtet.</div>
<form id="permission-form" method="post" action="/admin/permissions">
<input type="hidden" name="csrf" value="{csrf_token}">
<button type="button" class="clear-all" data-clear-all>🗑 ALLE BERECHTIGUNGEN ENTFERNEN</button>
<div class="perm-grid">{permissions_html}</div>
<div class="perm-note" id="permission-no-results" hidden>Keine passenden Befehle gefunden.</div>
<button class="btn btn-green" type="submit">💾 Änderungen speichern</button>
</form>
</section>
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


@app.route("/admin/permissions/clear", methods=["POST"])
@admin_required
def admin_clear_permissions():
    if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
        abort(403)
    command = request.form.get("command", "").strip()
    global PERMISSIONS
    with _lock:
        if command == "all":
            PERMISSIONS = {name: {"roles": [], "users": [], "everyone": False}
                          for name in PERMISSION_COMMANDS}
            cleared = len(PERMISSION_COMMANDS)
            event_title = "🗑️ Alle Berechtigungen entfernt"
            event_text = f"Owner hat alle Freigaben für {cleared} Commands zurückgesetzt."
        elif command in PERMISSION_COMMANDS:
            PERMISSIONS[command] = {"roles": [], "users": [], "everyone": False}
            cleared = 1
            event_title = f"🗑️ Berechtigungen für /{command} entfernt"
            event_text = f"Owner hat sämtliche Benutzer- und Rollenfreigaben für /{command} zurückgesetzt."
        else:
            abort(400)
    _record_event("perm", event_title, event_text, 0xC0392B)
    return redirect(url_for("admin_dashboard") + "#permissions")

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
    client_ip, client_ip_source = _client_ip_info()
    with _lock:
        return jsonify({
            "env_gesetzt": {"CLIENT_ID": bool(CLIENT_ID), "CLIENT_SECRET": bool(CLIENT_SECRET),
                            "GUILD_ID": bool(GUILD_ID), "ADMIN_DISCORD_ID": bool(ADMIN_DISCORD_ID),
                            "BOT_API_KEY": bool(BOT_API_KEY), "SITE_WEBHOOK_URL": bool(SITE_WEBHOOK_URL),
                            "ANTIVPN_ENABLED": ANTIVPN_ENABLED, "PROXYCHECK_API_KEY": bool(PROXYCHECK_API_KEY)},
            "PUBLIC_URL": PUBLIC_URL, "REDIRECT_URI": REDIRECT_URI,
            "client_ip": client_ip,
            "client_ip_source": client_ip_source,
            "ADMIN_REDIRECT_URI": ADMIN_REDIRECT_URI,
            "aktive_states": len(results), "pending_verifications": len(pending_verifications),
            "ipdata_eintraege": len(IPDATA), "ereignisse": len(EVENTS),
            "seitenbesuche": len(PAGE_VISITS), "admin_aufrufe": len(ADMIN_VISITS),
            "geo_cache": len(_geo_cache), "vpn_cache": len(_vpn_cache),
            "timestamp": int(time.time())})


@app.route("/privacy")
def privacy():
    return page("Datenschutz", """<section class="card">
<div class="kicker">Datenschutz</div><h1>🎄 Hinweise zur Datenverarbeitung</h1>
<p class="sub">Diese Website verarbeitet IP-Adresse, Browser-/Geräteinformationen,
Sprache, Bildschirmauflösung, Zeitzone sowie – nach Discord-Verifizierung –
Discord-Benutzerkennung und Kontonamen. Für die Besucherübersicht werden öffentliche
Seitenaufrufe mit IP-Adresse und Zeitpunkt gezählt; nach erfolgreicher Verifizierung
können Aufrufe einem Discord-Konto zugeordnet werden. Erfolgreiche Aufrufe des
geschützten Admin-Dashboards werden zusätzlich mit Owner-Konto, IP-Adresse und
Zeitpunkt protokolliert. Bei der Verifizierung wird die Verbindungs-IP gegen
VPN-/Proxy-Datenbanken und die veröffentlichte Mullvad-Relaisliste geprüft.
Für ungefähre Standortdaten kann die IP an ipwho.is und zur VPN-/Proxy-Prüfung
an proxycheck.io übermittelt werden. Bei aktivierter Protokollierung werden
relevante Angaben zusätzlich an den konfigurierten Discord-Webhook gesendet.</p>
<p class="sub">Die IP-basierte Standortbestimmung ist ungenau und zeigt keinen
exakten Wohnort. Die lokalen Besuchs- und Admin-Aufzeichnungen liegen derzeit
im Arbeitsspeicher und werden bei einem Neustart oder neuen Deploy gelöscht.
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
