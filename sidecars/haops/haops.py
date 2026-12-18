#!/usr/bin/env python3
"""haops — Hermes' only path to Home Assistant.

An HA token can do everything (restart HA, edit automations,
open Zigbee pairing, call rest_command/shell_command), so Hermes never gets one. haops fetches the
token of the non-admin HA user "Hermes" from Bitwarden Secrets Manager (`bws`, token in
/bws/bws_token), keeps it in memory, and exposes verbs instead of the API:
  - reads: devices by room, one device, recent history, areas — never GPS coordinates, entity
    pictures or anything named like a token
  - service calls from a fixed table: lights, allowlisted plugs, the fan, the thermostat (bounded),
    the vacuum, allowlisted speakers/TVs, existing scenes, allowlisted scripts
  - Hermes' own scenes (data/haops/scenes.json): save from a description or from the current state,
    apply with HA's scene.apply (fades), retire (never deleted: every version is in
    scenes_history.jsonl)
  - undo: put the lights/plugs/fan the last action touched back the way they were
  - music: Music Assistant play_media on allowlisted players (search by name)
  - party mode: haops itself cycles the lights' colors (≥0.5 s per change, ≤3 h), optionally with
    music, and puts every light back afterwards — one action instead of hundreds
  - refused: every other domain or service (homeassistant.*, automation, input_*, lock, cover,
    alarm_control_panel, rest_command, shell_command, python_script, notify, zigbee pairing …)
Every action needs a reason, is rate-limited and is appended to /state/actions.jsonl with the
before-state of what it touched.

Every request needs X-Homeops-Token (the homeops token). Stdlib only (+ the bws binary).
"""
import base64
import colorsys
import datetime as dt
import http.server
import json
import os
import random
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from zoneinfo import ZoneInfo

TOKEN = os.environ.get("HOMEOPS_TOKEN", "")
BIND = os.environ.get("HAOPS_BIND", "127.0.0.1")
PORT = int(os.environ.get("HAOPS_PORT", "8655"))
HA = os.environ.get("HA_URL", "http://127.0.0.1:8123").rstrip("/")
STATE = os.environ.get("HAOPS_STATE_DIR", "/state")
BWS_DIR = os.environ.get("HAOPS_BWS_DIR", "/bws")
BWS_SERVER = os.environ.get("BWS_SERVER_URL", "https://vault.bitwarden.com")
KEY_SECRET = os.environ.get("HAOPS_KEY_SECRET", "HA_HERMES_TOKEN")
KEY_TTL = 600
MAX_ACTIONS_PER_HOUR = int(os.environ.get("HAOPS_MAX_ACTIONS_PER_HOUR", "120"))
TZ = ZoneInfo(os.environ.get("TZ") or "America/New_York")


def _csv(name, default):
    return frozenset(x.strip() for x in os.environ.get(name, default).split(",") if x.strip())


# Plugs Hermes may switch. Other switches (device settings, pairing, charging) stay read-only.
SWITCHES = _csv("HAOPS_SWITCHES", "switch.bedroom_fan_plug,switch.bedlamp_plug,switch.humidifier_plug,"
                "switch.lamp_power")
# Real speakers/TVs (browser and app players are left out).
MEDIA = _csv("HAOPS_MEDIA", "media_player.main_bedroom,media_player.main_bedroom_2,media_player.projector,"
             "media_player.projector_3,media_player.soundbar_desktop,media_player.soundbar_desktop_2,"
             "media_player.hallway")
# Music Assistant players (music_assistant.play_media); a subset of MEDIA.
MA_PLAYERS = _csv("HAOPS_MA_PLAYERS", "media_player.main_bedroom_2,media_player.projector_3,"
                  "media_player.soundbar_desktop,media_player.soundbar_desktop_2,media_player.hallway")
# Party mode: seconds between color changes. Never under 0.5 s (no strobe: photosensitivity, and the
# Matter bulbs can't keep up anyway).
SPEEDS = {"slow": 3.0, "medium": 1.5, "fast": 0.7}
MIN_INTERVAL = 0.5
PARTY_MAX_MIN = 180
# Scripts Hermes may run. Anything not listed is refused.
SCRIPTS = _csv("HAOPS_SCRIPTS", "script.all_lights_off,script.vacuum_bedroom,script.vacuum_living_room,"
               "script.vacuum_kitchen,script.vacuum_bathroom,script.vacuum_clean_rooms")
VACUUM_AREAS = _csv("HAOPS_VACUUM_AREAS", "bedroom,living_room,kitchen,bathroom")
VACUUM_MODE_SELECT = os.environ.get("HAOPS_VACUUM_MODE_SELECT", "select.vacuum_cleaning_mode")
TEMP_F = (float(os.environ.get("HAOPS_TEMP_MIN_F", "60")), float(os.environ.get("HAOPS_TEMP_MAX_F", "80")))
CLIMATE_CONFIRM_S = float(os.environ.get("HAOPS_CLIMATE_CONFIRM_S", "20"))  # a cloud thermostat reports back late
CLIMATE_POLL_S = 1.0
CLIMATE_TOLERANCE = 0.5             # HA rounds Celsius setpoints for display
MAX_TRANSITION = 1800               # seconds — a 30-minute sunrise
HIDDEN_ATTRS = re.compile(r"(?i)(latitude|longitude|gps|entity_picture|token|password|secret|api_key|^location)")
ID_RX = re.compile(r"[a-z_]+\.[a-z0-9_]+")
NAME_RX = re.compile(r"[a-z0-9][a-z0-9 _-]{0,39}")
# Readable domains (states). Everything else stays out of `list`; `state` of an unlisted domain is refused.
READ_DOMAINS = {"light", "switch", "fan", "climate", "vacuum", "media_player", "scene", "script", "sensor",
                "binary_sensor", "person", "weather", "sun", "input_boolean", "select", "automation", "remote"}
SCENE_DOMAINS = {"light", "switch", "fan"}
COLORS = {"red": (255, 0, 0), "orange": (255, 120, 0), "amber": (255, 170, 30), "yellow": (255, 220, 0),
          "green": (0, 255, 60), "teal": (0, 200, 160), "cyan": (0, 220, 255), "blue": (0, 60, 255),
          "purple": (140, 0, 255), "violet": (170, 80, 255), "magenta": (255, 0, 200), "pink": (255, 90, 160),
          "white": (255, 255, 255)}

_lock = threading.Lock()
_actions: deque = deque()
_key = {"value": None, "at": 0.0}
_areas = {"map": None, "at": 0.0}
_last_before = {}
_party = {"thread": None, "stop": None, "info": None}


class Upstream(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def log(msg):
    print(f"[haops] {msg}", flush=True)


def now_local():
    return dt.datetime.now(TZ)


def append_jsonl(name, entry):
    entry = {"ts": now_local().strftime("%Y-%m-%dT%H:%M:%S%z"), **entry}
    try:
        with open(os.path.join(STATE, name), "a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as e:
        log(f"{name} write failed: {e}")


def load_json(name, default):
    try:
        with open(os.path.join(STATE, name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(name, data):
    path = os.path.join(STATE, name)
    with open(path + ".tmp", "w") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
    os.replace(path + ".tmp", path)


def take_budget():
    t = time.time()
    with _lock:
        while _actions and t - _actions[0] > 3600:
            _actions.popleft()
        if len(_actions) >= MAX_ACTIONS_PER_HOUR:
            raise PermissionError(f"haops: {MAX_ACTIONS_PER_HOUR} actions/hour limit reached — escalate to the owner")
        _actions.append(t)


# ---- the token: from the vault, memory only ----
def vault_key():
    try:
        with open(os.path.join(BWS_DIR, "bws_token")) as f:
            tok = f.read().strip()
    except OSError as e:
        raise Upstream(503, f"no Bitwarden access token at {BWS_DIR}/bws_token ({e.strerror})") from None
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": "/tmp",
           "BWS_ACCESS_TOKEN": tok, "BWS_SERVER_URL": BWS_SERVER}
    try:
        r = subprocess.run(["bws", "--output", "json", "--color", "no", "secret", "list"],
                           env=env, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Upstream(503, f"bws failed: {type(e).__name__}") from None
    if r.returncode != 0:
        err = (r.stderr or r.stdout).replace(tok, "<token>").strip().splitlines()
        raise Upstream(503, f"bws secret list failed: {err[-1][:200] if err else r.returncode}")
    value = next((s.get("value") for s in json.loads(r.stdout or "[]") if s.get("key") == KEY_SECRET), None)
    if not value:
        raise Upstream(503, f"{KEY_SECRET} is not in the vault yet (Home Assistant user 'Hermes' → long-lived token)")
    return value.strip()


def api_key(fresh=False):
    with _lock:
        if not fresh and _key["value"] and time.time() - _key["at"] < KEY_TTL:
            return _key["value"]
    value = vault_key()
    with _lock:
        _key.update(value=value, at=time.time())
    return value


# ---- Home Assistant ----
def _http(method, url, headers, data=None, timeout=30):
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, TimeoutError) as e:
        raise Upstream(503, f"Home Assistant unreachable at {HA}: {getattr(e, 'reason', e)}") from None


def ha(method, path, body=None, raw=False):
    data = json.dumps(body).encode() if body is not None else None
    for attempt in (0, 1):
        headers = {"Authorization": "Bearer " + api_key(fresh=bool(attempt)), "Content-Type": "application/json"}
        status, out = _http(method, f"{HA}/api{path}", headers, data)
        if status != 401 or attempt:
            break                   # a 401 once = the token was rotated in the vault: refetch and retry
    if status >= 400:
        msg = out[:300].decode("utf-8", "replace")
        try:
            msg = json.loads(out).get("message", msg)
        except (ValueError, AttributeError):
            pass
        raise Upstream(404 if status == 404 else (400 if status == 400 else 502), f"Home Assistant {method} {path.split('?')[0]} -> {status}: {msg}")
    if raw:
        return out.decode("utf-8", "replace")
    return json.loads(out) if out.strip() else None


def clean_attrs(attrs):
    return {k: v for k, v in (attrs or {}).items() if not HIDDEN_ATTRS.search(k)}


def states():
    return {s["entity_id"]: s for s in ha("GET", "/states") or []}


def ws_calls(cmds):
    """Run WebSocket commands -> {command: result}. The registry lists are open to non-admin users
    (the template API, which would be simpler, is admin-only). Minimal RFC 6455 client, stdlib only."""
    u = urllib.parse.urlparse(HA)
    s = socket.create_connection((u.hostname, u.port or 8123), timeout=20)
    buf = bytearray()

    def recv_exact(n):
        while len(buf) < n:
            chunk = s.recv(65536)
            if not chunk:
                raise Upstream(502, "Home Assistant closed the WebSocket")
            buf.extend(chunk)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    def recv_msg():
        data = b""
        while True:
            b1, b2 = recv_exact(2)
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", recv_exact(8))[0]
            payload = recv_exact(n)
            if b1 & 0x0F in (0x8, 0x9, 0xA):    # close / ping / pong: not expected mid-exchange
                if b1 & 0x0F == 0x8:
                    raise Upstream(502, "Home Assistant closed the WebSocket")
                continue
            data += payload
            if b1 & 0x80:
                return json.loads(data)

    def send(obj):
        p, mask = json.dumps(obj).encode(), os.urandom(4)
        n = len(p)
        head = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack(">H", n))
        s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(p)))

    try:
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall((f"GET /api/websocket HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                raise Upstream(502, "Home Assistant refused the WebSocket")
            buf.extend(chunk)
        head = bytes(buf[:buf.index(b"\r\n\r\n")])
        del buf[:len(head) + 4]
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise Upstream(502, f"WebSocket upgrade failed: {head[:80]!r}")
        recv_msg()                                  # auth_required
        send({"type": "auth", "access_token": api_key()})
        if recv_msg().get("type") != "auth_ok":
            with _lock:
                _key.update(value=None, at=0.0)
            raise Upstream(502, "Home Assistant rejected the token on the WebSocket")
        out = {}
        for i, cmd in enumerate(cmds, 1):
            send({"id": i, "type": cmd})
            r = recv_msg()
            if not r.get("success"):
                raise Upstream(502, f"{cmd}: {r.get('error')}")
            out[cmd] = r["result"]
        return out
    except OSError as e:
        raise Upstream(503, f"Home Assistant WebSocket: {e}") from None
    finally:
        s.close()


def area_map(fresh=False):
    """{entity_id: area name} from the area/device/entity registries (cached 5 min)."""
    with _lock:
        if not fresh and _areas["map"] is not None and time.time() - _areas["at"] < 300:
            return _areas["map"]
    try:
        r = ws_calls(["config/area_registry/list", "config/device_registry/list",
                      "config/entity_registry/list_for_display"])
    except Upstream as e:
        log(f"area lookup failed: {e}")
        return _areas["map"] or {}
    names = {a["area_id"]: a["name"] for a in r["config/area_registry/list"]}
    dev_area = {d["id"]: d.get("area_id") for d in r["config/device_registry/list"]}
    out = {}
    for e in r["config/entity_registry/list_for_display"].get("entities") or []:
        area = e.get("ai") or dev_area.get(e.get("di"))     # the entity's own area wins over its device's
        if area in names:
            out[e["ei"]] = names[area]
    with _lock:
        _areas.update(map=out, at=time.time())
    return out


def brightness_pct(b):
    return None if b is None else round(int(b) * 100 / 255)


def summary(s, areas):
    eid, a = s["entity_id"], s.get("attributes") or {}
    dom = eid.split(".")[0]
    out = {"id": eid, "name": a.get("friendly_name", eid), "state": s["state"], "area": areas.get(eid)}
    if dom == "light" and s["state"] == "on":
        out["brightness_pct"] = brightness_pct(a.get("brightness"))
        if a.get("color_mode") == "color_temp":
            out["kelvin"] = a.get("color_temp_kelvin")
        elif a.get("rgb_color"):
            out["rgb"] = a.get("rgb_color")
    elif dom == "climate":
        out.update({k: a.get(k) for k in ("current_temperature", "temperature", "target_temp_low", "target_temp_high",
                                           "hvac_action", "current_humidity") if a.get(k) is not None})
    elif dom == "media_player":
        out.update({k: a.get(k) for k in ("volume_level", "media_title", "media_artist", "source") if a.get(k) is not None})
    elif dom == "fan" and a.get("percentage") is not None:
        out["percentage"] = a.get("percentage")
    elif dom == "vacuum":
        out.update({k: a.get(k) for k in ("battery_level", "status") if a.get(k) is not None})
    elif dom in ("sensor", "binary_sensor") and a.get("unit_of_measurement"):
        out["unit"] = a["unit_of_measurement"]
    return out


def controllable(eid):
    dom = eid.split(".")[0]
    return (dom in ("light", "fan", "climate", "vacuum", "scene") or eid in SWITCHES or eid in MEDIA or eid in SCRIPTS)


def list_entities(q):
    st, areas = states(), area_map()
    dom, area = (q.get("domain") or "").strip(), (q.get("area") or "").strip().lower()
    out = []
    for eid, s in sorted(st.items()):
        d = eid.split(".")[0]
        if d not in READ_DOMAINS or (dom and d != dom):
            continue
        if area and (areas.get(eid) or "").lower() != area:
            continue
        if not dom and not q.get("all") and not controllable(eid):
            continue                # the default list is what Hermes can act on; --all / --domain for the rest
        if d == "media_player" and eid not in MEDIA:
            continue
        row = summary(s, areas)
        row["control"] = controllable(eid)
        out.append(row)
    return {"entities": out, "count": len(out)}


def state(eid):
    if not ID_RX.fullmatch(eid) or eid.split(".")[0] not in READ_DOMAINS:
        raise PermissionError(f"{eid}: not a readable entity")
    s = ha("GET", f"/states/{eid}")
    return {"id": eid, "state": s["state"], "area": area_map().get(eid), "attributes": clean_attrs(s.get("attributes")),
            "last_changed": s.get("last_changed"), "control": controllable(eid)}


def history(eid, q):
    if not ID_RX.fullmatch(eid) or eid.split(".")[0] not in READ_DOMAINS:
        raise PermissionError(f"{eid}: not a readable entity")
    hours = max(1, min(int(q.get("hours") or 24), 168))
    start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    rows = ha("GET", f"/history/period/{urllib.parse.quote(start)}?filter_entity_id={eid}&minimal_response&no_attributes") or [[]]
    pts = [{"at": dt.datetime.fromisoformat(r["last_changed"]).astimezone(TZ).strftime("%Y-%m-%d %H:%M"), "state": r["state"]}
           for r in (rows[0] if rows else [])][-500:]
    return {"id": eid, "hours": hours, "changes": pts}


def areas_list():
    m = area_map(fresh=True)
    out = {}
    for eid, a in sorted(m.items()):
        if controllable(eid) or eid.split(".")[0] in ("sensor", "binary_sensor"):
            out.setdefault(a, []).append(eid)
    return out


def ha_status():
    cfg = ha("GET", "/config")
    return {"ok": True, "home_assistant": cfg.get("version"), "unit": (cfg.get("unit_system") or {}).get("temperature"),
            "time_zone": cfg.get("time_zone"), "actions_last_hour": len(_actions), "limit_per_hour": MAX_ACTIONS_PER_HOUR,
            "scenes": sorted(load_json("scenes.json", {}))}


# ---- validation ----
def num(v, lo, hi, what):
    try:
        x = float(v)
    except (TypeError, ValueError):
        raise ValueError(f"{what} must be a number") from None
    if not lo <= x <= hi:
        raise ValueError(f"{what} must be {lo:g}–{hi:g}")
    return x


def rgb(value):
    if isinstance(value, str):
        v = value.strip().lower()
        if v in COLORS:
            return list(COLORS[v])
        m = re.fullmatch(r"#?([0-9a-f]{6})", v)
        if m:
            h = m.group(1)
            return [int(h[i:i + 2], 16) for i in (0, 2, 4)]
        raise ValueError(f"color {value!r}: use #rrggbb, [r,g,b] or one of {', '.join(sorted(COLORS))}")
    if isinstance(value, list) and len(value) == 3:
        return [int(num(x, 0, 255, "rgb")) for x in value]
    raise ValueError("color must be #rrggbb, [r,g,b] or a name")


def light_data(d, service):
    out = {}
    for k, v in (d or {}).items():
        if k == "transition":
            out[k] = num(v, 0, MAX_TRANSITION, "transition (s)")
        elif service == "turn_off":
            raise ValueError(f"turn_off takes only transition, not {k}")
        elif k == "brightness_pct":
            out[k] = num(v, 0, 100, "brightness_pct")
        elif k == "brightness":
            out[k] = int(num(v, 0, 255, "brightness"))
        elif k in ("color_temp_kelvin", "kelvin"):
            out["color_temp_kelvin"] = int(num(v, 1500, 6535, "kelvin"))
        elif k in ("rgb_color", "color"):
            out["rgb_color"] = rgb(v)
        elif k == "hs_color":
            out[k] = [num(v[0], 0, 360, "hue"), num(v[1], 0, 100, "saturation")]
        elif k == "flash" and v in ("short", "long"):
            out[k] = v
        else:
            raise ValueError(f"light: {k!r} is not allowed (brightness_pct, kelvin, color, hs_color, transition, flash)")
    if service != "turn_on" and set(out) - {"transition"}:
        raise ValueError(f"{service} takes only transition")
    return out


def temp_bounds(unit):
    lo, hi = TEMP_F
    return (lo, hi) if unit != "°C" else (round((lo - 32) / 1.8, 1), round((hi - 32) / 1.8, 1))


def climate_data(d, service, s):
    a = s.get("attributes") or {}
    unit = ha("GET", "/config").get("unit_system", {}).get("temperature")
    lo, hi = temp_bounds(unit)
    out = {}
    for k, v in (d or {}).items():
        if k in ("temperature", "target_temp_low", "target_temp_high") and service == "set_temperature":
            out[k] = num(v, lo, hi, f"{k} ({unit})")
        elif k == "hvac_mode" and service in ("set_hvac_mode", "set_temperature"):
            if v not in (a.get("hvac_modes") or []):
                raise ValueError(f"hvac_mode must be one of {a.get('hvac_modes')}")
            out[k] = v
        else:
            raise ValueError(f"climate.{service}: {k!r} is not allowed")
    if service == "set_temperature" and not ({"temperature", "target_temp_low"} & set(out)):
        raise ValueError("set_temperature needs temperature (or target_temp_low + target_temp_high)")
    if service == "set_hvac_mode" and "hvac_mode" not in out:
        raise ValueError("set_hvac_mode needs hvac_mode")
    if service == "set_temperature":
        low, high = out.get("target_temp_low"), out.get("target_temp_high")
        if out.get("hvac_mode", s.get("state")) == "heat_cool" and ("temperature" in out or low is None or high is None):
            raise ValueError("the thermostat is in auto (heat_cool), which needs a low and a high: home climate range "
                             f"LOW HIGH (now low {a.get('target_temp_low')}, high {a.get('target_temp_high')})")
        if low is not None and high is not None and low >= high:
            raise ValueError("target_temp_low must be below target_temp_high")
    return out


def climate_matches(s, data):
    if "hvac_mode" in data and s.get("state") != data["hvac_mode"]:
        return False
    a = s.get("attributes") or {}
    for k in ("temperature", "target_temp_low", "target_temp_high"):
        if k in data and (not isinstance(a.get(k), (int, float)) or abs(a[k] - data[k]) > CLIMATE_TOLERANCE):
            return False
    return True


def confirm_climate(ids, data):
    """HA can accept a thermostat call that changes nothing, so success means the device reads it back."""
    deadline = time.monotonic() + CLIMATE_CONFIRM_S
    seen = {}
    while True:
        for eid in ids:
            try:
                seen[eid] = ha("GET", f"/states/{eid}")
            except (Upstream, OSError):
                seen.pop(eid, None)
        if len(seen) == len(ids) and all(climate_matches(s, data) for s in seen.values()):
            return
        if time.monotonic() >= deadline:
            break
        time.sleep(CLIMATE_POLL_S)
    reads = {eid: {"mode": s.get("state"), **{k: (s.get("attributes") or {}).get(k)
                   for k in ("temperature", "target_temp_low", "target_temp_high")}} for eid, s in seen.items()}
    raise Upstream(502, f"thermostat not confirmed after {CLIMATE_CONFIRM_S:g} s: asked for {data}, it reads {reads}. "
                        "It may still be applying; check `home state` before saying it worked")


def media_data(d, service):
    out = {}
    for k, v in (d or {}).items():
        if k == "volume_level" and service == "volume_set":
            out[k] = num(v, 0, 1, "volume_level (0–1)")
        elif k == "is_volume_muted" and service == "volume_mute":
            out[k] = bool(v)
        else:
            raise ValueError(f"media_player.{service}: {k!r} is not allowed")
    return out


def script_data(d, eid, st):
    d = d or {}
    if eid != "script.vacuum_clean_rooms":
        if d:
            raise ValueError(f"{eid} takes no options")
        return {}
    areas = d.get("areas")
    if not (isinstance(areas, list) and areas and set(areas) <= VACUUM_AREAS):
        raise ValueError(f"areas must be a list from {sorted(VACUUM_AREAS)}")
    out = {"areas": areas}
    if d.get("mode") is not None:
        opts = ((st.get(VACUUM_MODE_SELECT) or {}).get("attributes") or {}).get("options") or []
        if d["mode"] not in opts:
            raise ValueError(f"mode must be one of {opts}")
        out["mode"] = d["mode"]
    if set(d) - {"areas", "mode"}:
        raise ValueError("vacuum_clean_rooms takes areas and mode only")
    return {"variables": out}


SERVICES = {
    "light": {"turn_on", "turn_off", "toggle"},
    "switch": {"turn_on", "turn_off", "toggle"},
    "fan": {"turn_on", "turn_off", "toggle", "set_percentage"},
    "climate": {"set_temperature", "set_hvac_mode", "turn_on", "turn_off"},
    "vacuum": {"start", "pause", "stop", "return_to_base", "locate"},
    "media_player": {"media_play", "media_pause", "media_play_pause", "media_stop", "media_next_track",
                     "media_previous_track", "volume_set", "volume_mute", "turn_on", "turn_off", "unjoin"},
    "scene": {"turn_on"},
    "script": {"turn_on"},
}


def targets(body, domain, st):
    ids = body.get("entity_id") or []
    if isinstance(ids, str):
        ids = [ids]
    area = str(body.get("area") or "").strip().lower()
    if area:
        if domain != "light":
            raise ValueError("area targets are for lights only; name the device")
        amap = area_map()
        ids = [e for e, a in amap.items() if a.lower() == area and e.startswith("light.")]
        if not ids:
            raise LookupError(f"no lights in area {body.get('area')!r} — `home areas` lists them")
    if not ids or len(ids) > 20:
        raise ValueError("name 1–20 entities (entity_id) or an area")
    for e in ids:
        if not ID_RX.fullmatch(e) or e.split(".")[0] != domain:
            raise ValueError(f"{e}: not a {domain} entity")
        if not controllable(e):
            raise PermissionError(f"{e}: Hermes may not control it (not on the allowlist)")
        if e not in st:
            raise LookupError(f"{e}: no such entity in Home Assistant")
    return sorted(set(ids))


def snapshot(ids, st):
    """Restorable state of the lights/plugs/fan among ids (for undo and the audit log)."""
    out = {}
    for e in ids:
        s = st.get(e)
        if not s or e.split(".")[0] not in SCENE_DOMAINS or s["state"] not in ("on", "off"):
            continue
        a, entry = s.get("attributes") or {}, {"state": s["state"]}
        if e.startswith("light.") and s["state"] == "on":
            if a.get("brightness") is not None:
                entry["brightness"] = a["brightness"]
            mode = a.get("color_mode")
            if mode == "color_temp" and a.get("color_temp_kelvin"):
                entry["color_temp_kelvin"] = a["color_temp_kelvin"]
            elif mode in ("hs", "xy", "rgb") and a.get("hs_color"):
                entry["hs_color"] = a["hs_color"]
        if e.startswith("fan.") and s["state"] == "on" and a.get("percentage") is not None:
            entry["percentage"] = a["percentage"]
        out[e] = entry
    return out


def act(action, reason, detail, before, fn):
    take_budget()
    try:
        out = fn()
    except Exception as e:
        append_jsonl("actions.jsonl", {"action": action, "reason": reason, "ok": False, "error": str(e)[:300], **detail})
        raise
    append_jsonl("actions.jsonl", {"action": action, "reason": reason, "ok": True, **detail, "before": before})
    if before:
        with _lock:
            _last_before.clear()
            _last_before.update(action=action, at=now_local().strftime("%H:%M"), states=before)
    log(f"{action} — {reason}")
    return out


def call(body, reason):
    domain, service = str(body.get("domain") or ""), str(body.get("service") or "")
    if domain not in SERVICES or service not in SERVICES[domain]:
        raise PermissionError(f"{domain}.{service} is not a haops action")
    st = states()
    ids = targets(body, domain, st)
    data = body.get("data") or {}
    if not isinstance(data, dict):
        raise ValueError("data must be an object")
    if domain == "light":
        data = light_data(data, service)
    elif domain == "climate":
        data = climate_data(data, service, st[ids[0]])
    elif domain == "media_player":
        data = media_data(data, service)
    elif domain == "fan" and service == "set_percentage":
        data = {"percentage": int(num(data.get("percentage"), 0, 100, "percentage"))}
    elif domain == "scene":
        data = {"transition": num(data["transition"], 0, MAX_TRANSITION, "transition")} if data.get("transition") is not None else {}
    elif domain == "script":
        if len(ids) != 1:
            raise ValueError("run one script at a time")
        data = script_data(data, ids[0], st)
    elif data:
        raise ValueError(f"{domain}.{service} takes no options")
    before = snapshot(ids, st)

    def go():
        ha("POST", f"/services/{domain}/{service}", {"entity_id": ids, **data})
        if domain == "climate" and service in ("set_temperature", "set_hvac_mode"):
            confirm_climate(ids, data)
        return {"ok": True, "called": f"{domain}.{service}", "entities": ids, "data": data,
                "undo": bool(before)}
    return act("call", reason, {"service": f"{domain}.{service}", "entities": ids, "data": data}, before, go)


# ---- Hermes' scenes ----
def scene_name(name):
    name = str(name or "").strip().lower()
    if not NAME_RX.fullmatch(name):
        raise ValueError("scene names are 1–40 characters: letters, digits, space, - or _")
    return name


def scene_entry(eid, spec):
    """A scene entry from Hermes' spec ('off', or {state, brightness_pct, kelvin, color, percentage})."""
    if spec in ("on", "off"):
        spec = {"state": spec}
    if not isinstance(spec, dict):
        raise ValueError(f"{eid}: give 'on', 'off' or an object")
    st = spec.get("state", "on")
    if st not in ("on", "off"):
        raise ValueError(f"{eid}: state must be on or off")
    out = {"state": st}
    rest = {k: v for k, v in spec.items() if k != "state"}
    if st == "off" or not rest:
        return out
    if eid.startswith("light."):
        if "brightness_pct" in rest:
            out["brightness"] = round(num(rest.pop("brightness_pct"), 1, 100, "brightness_pct") * 255 / 100)
        if "brightness" in rest:
            out["brightness"] = int(num(rest.pop("brightness"), 1, 255, "brightness"))
        for k in ("kelvin", "color_temp_kelvin"):
            if k in rest:
                out["color_temp_kelvin"] = int(num(rest.pop(k), 1500, 6535, "kelvin"))
        for k in ("color", "rgb_color"):
            if k in rest:
                r, g, b = rgb(rest.pop(k))
                h, s, _ = colorsys.rgb_to_hsv(r / 255, g / 255, b / 255)
                out["hs_color"] = [round(h * 360, 1), round(s * 100, 1)]
        if "hs_color" in rest:
            hs = rest.pop("hs_color")
            out["hs_color"] = [num(hs[0], 0, 360, "hue"), num(hs[1], 0, 100, "saturation")]
        if "color_temp_kelvin" in out and "hs_color" in out:
            raise ValueError(f"{eid}: either a white (kelvin) or a color, not both")
    elif eid.startswith("fan.") and "percentage" in rest:
        out["percentage"] = int(num(rest.pop("percentage"), 0, 100, "percentage"))
    if rest:
        raise ValueError(f"{eid}: {', '.join(rest)} not allowed in a scene")
    return out


def scene_save(body, reason):
    name = scene_name(body.get("name"))
    scenes = load_json("scenes.json", {})
    st = states()
    if body.get("from_current"):
        ids = body.get("entity_id") or []
        if body.get("area"):
            area = str(body["area"]).lower()
            ids = [e for e, a in area_map().items() if a.lower() == area and e.split(".")[0] in SCENE_DOMAINS and controllable(e)]
        if not ids:
            raise ValueError("from_current needs an area or entity_id list")
        for e in ids:
            if not controllable(e) or e.split(".")[0] not in SCENE_DOMAINS:
                raise PermissionError(f"{e}: not something a scene may set")
        entities = snapshot(ids, st)
        if not entities:
            raise LookupError("none of those are on/off right now (unavailable?) — nothing to save")
    else:
        spec = body.get("entities")
        if not isinstance(spec, dict) or not spec or len(spec) > 30:
            raise ValueError("entities must be an object of 1–30 {entity_id: spec}")
        entities = {}
        for e, s in spec.items():
            if not ID_RX.fullmatch(e) or e.split(".")[0] not in SCENE_DOMAINS or not controllable(e):
                raise PermissionError(f"{e}: scenes may set lights, the fan and the allowlisted plugs only")
            if e not in st:
                raise LookupError(f"{e}: no such entity")
            entities[e] = scene_entry(e, s)
    transition = num(body.get("transition", 2), 0, MAX_TRANSITION, "transition")
    entry = {"entities": entities, "transition": transition, "note": str(body.get("note") or "")[:300],
             "updated": now_local().strftime("%Y-%m-%d %H:%M"),
             "created": (scenes.get(name) or {}).get("created") or now_local().strftime("%Y-%m-%d %H:%M")}

    def go():
        if name in scenes:
            append_jsonl("scenes_history.jsonl", {"event": "replaced", "name": name, "old": scenes[name]})
        scenes[name] = entry
        save_json("scenes.json", scenes)
        append_jsonl("scenes_history.jsonl", {"event": "saved", "name": name, "new": entry})
        return {"ok": True, "scene": name, **entry}
    return act("scene-save", reason, {"scene": name, "entities": entities}, {}, go)


def scene_apply(body, reason):
    name = scene_name(body.get("name"))
    scenes = load_json("scenes.json", {})
    if name not in scenes:
        raise LookupError(f"no scene {name!r} — `home scene list`")
    sc = scenes[name]
    transition = num(body["transition"], 0, MAX_TRANSITION, "transition") if body.get("transition") is not None else sc.get("transition", 2)
    st = states()
    ents = {e: v for e, v in sc["entities"].items() if controllable(e)}      # an allowlist change wins over a saved scene
    gone = sorted(set(sc["entities"]) - set(ents) | {e for e in ents if e not in st})
    ents = {e: v for e, v in ents.items() if e in st}
    if not ents:
        raise LookupError(f"scene {name!r}: none of its devices exist any more")
    unavailable = sorted(e for e in ents if st[e]["state"] == "unavailable")
    before = snapshot(list(ents), st)

    def go():
        ha("POST", "/services/scene/apply", {"entities": ents, "transition": transition})
        return {"ok": True, "scene": name, "entities": sorted(ents), "transition": transition,
                "skipped": gone, "unavailable": unavailable, "undo": bool(before)}
    return act("scene-apply", reason, {"scene": name, "transition": transition}, before, go)


def scene_retire(body, reason):
    name = scene_name(body.get("name"))
    scenes = load_json("scenes.json", {})
    if name not in scenes:
        raise LookupError(f"no scene {name!r}")

    def go():
        append_jsonl("scenes_history.jsonl", {"event": "retired", "name": name, "old": scenes.pop(name)})
        save_json("scenes.json", scenes)
        return {"ok": True, "retired": name, "kept_in": "scenes_history.jsonl"}
    return act("scene-retire", reason, {"scene": name}, {}, go)


def undo(body, reason):
    with _lock:
        last = dict(_last_before)
    if not last:
        raise LookupError("nothing to undo since haops started")
    st = states()
    ents = {e: v for e, v in last["states"].items() if e in st and controllable(e)}
    if not ents:
        raise LookupError("the devices of the last action are gone")
    before = snapshot(list(ents), st)

    def go():
        ha("POST", "/services/scene/apply", {"entities": ents, "transition": num(body.get("transition", 1), 0, 60, "transition")})
        return {"ok": True, "restored": sorted(ents), "from_action": f"{last['action']} at {last['at']}"}
    return act("undo", reason, {"restored": sorted(ents)}, before, go)


# ---- music (Music Assistant) ----
MEDIA_TYPES = {"track", "album", "artist", "playlist", "radio"}


def music_body(m, st):
    """-> (players, play_media data, volume 0–1 or None). players: one, several, or "all" (the available ones)."""
    want = m.get("players") or m.get("player") or "media_player.main_bedroom_2"
    if want == "all" or want == ["all"]:
        players = sorted(e for e in MA_PLAYERS if st.get(e, {}).get("state") not in (None, "unavailable"))
        if not players:
            raise LookupError("no speaker is available right now")
    else:
        players = [want] if isinstance(want, str) else list(want)
        if not 1 <= len(players) <= len(MA_PLAYERS):
            raise ValueError("name 1 or more speakers, or all")
        for e in players:
            if e not in MA_PLAYERS:
                raise PermissionError(f"{e}: not a Music Assistant player Hermes may use ({', '.join(sorted(MA_PLAYERS))})")
            if e not in st:
                raise LookupError(f"{e}: no such player")
            if st[e]["state"] == "unavailable":
                raise LookupError(f"{e} is unavailable (offline / not connected) — pick another speaker")
        players = list(dict.fromkeys(players))
    query = str(m.get("query") or "").strip()
    if not 1 <= len(query) <= 200:
        raise ValueError("music needs a query (what to play), up to 200 characters")
    data = {"media_id": query}
    if m.get("artist"):
        data["artist"] = str(m["artist"])[:100]
    if m.get("album"):
        data["album"] = str(m["album"])[:100]
    mtype = m.get("media_type") or ("track" if m.get("artist") else None)
    if mtype:
        if mtype not in MEDIA_TYPES:
            raise ValueError(f"media_type must be one of {sorted(MEDIA_TYPES)}")
        data["media_type"] = mtype
    if m.get("radio") is not None:
        data["radio_mode"] = bool(m["radio"])       # keep playing similar music after it
    data["enqueue"] = "replace"
    volume = None
    if m.get("volume") is not None:
        volume = num(m["volume"], 0, 100, "volume (0–100)") / 100
    return players, data, volume


def start_music(players, data, volume):
    """Several speakers are grouped first (Music Assistant keeps a group in sync, even AirPlay +
    Bluetooth), then the leader plays. -> {leader, members, synced}."""
    leader = "media_player.soundbar_desktop_2" if "media_player.soundbar_desktop_2" in players else players[0]
    members = [p for p in players if p != leader]
    if volume is not None:
        ha("POST", "/services/media_player/volume_set", {"entity_id": players, "volume_level": volume})
    synced = True
    if members:
        try:
            ha("POST", "/services/media_player/join", {"entity_id": leader, "group_members": members})
        except Upstream as e:
            log(f"join failed, playing on each speaker separately: {e}")
            synced = False
    targets_ = [leader] if synced else players
    ha("POST", "/services/music_assistant/play_media", {"entity_id": targets_, **data})
    return {"leader": leader, "members": members, "synced": synced}


def stop_music(music):
    ha("POST", "/services/media_player/media_pause", {"entity_id": music["leader"] if music["synced"] else [music["leader"], *music["members"]]})
    for m in music["members"]:
        ha("POST", "/services/media_player/unjoin", {"entity_id": m})


def play(body, reason):
    st = states()
    players, data, volume = music_body(body, st)

    def go():
        how = start_music(players, data, volume)
        return {"ok": True, "players": players, "playing": data, "volume": volume, **how}
    return act("play", reason, {"players": players, "music": data, "volume": volume}, {}, go)


# ---- party mode: color animation run by haops itself (one action, not hundreds) ----
def hue_rgb(h, v=1.0):
    r, g, b = colorsys.hsv_to_rgb((h % 360) / 360, 1.0, v)
    return [round(r * 255), round(g * 255), round(b * 255)]


def party_frames(style, n, colors=None, rnd=random.Random()):
    """Endless iterator of per-light (rgb, brightness_pct) lists."""
    tick, last = 0, [0.0] * n
    while True:
        if style == "rainbow":
            base = tick * 40
            frame = [(hue_rgb(base + i * 360 / max(n, 1)), None) for i in range(n)]
        elif style == "random":
            hues = []
            for i in range(n):
                h = rnd.uniform(0, 360)
                while abs((h - last[i] + 180) % 360 - 180) < 60:
                    h = rnd.uniform(0, 360)
                hues.append(h)
            last = hues
            frame = [(hue_rgb(h), None) for h in hues]
        elif style == "pulse":
            frame = [(hue_rgb(tick * 55), 100 if tick % 2 == 0 else 25) for _ in range(n)]
        else:                                       # two-tone
            a, b = colors
            frame = [((a if (i + tick) % 2 == 0 else b), None) for i in range(n)]
        yield frame
        tick += 1


def party_loop(ids, style, interval, brightness, colors, deadline, stop, info, before, music):
    pool = ThreadPoolExecutor(max_workers=len(ids))
    fails = {e: 0 for e in ids}
    live = list(ids)
    frames = party_frames(style, len(ids), colors)
    lat = []
    try:
        while not stop.is_set() and time.time() < deadline and live:
            t0 = time.time()
            frame = next(frames)

            def send(i_e):
                i, e = i_e
                rgb_, bri = frame[i]
                data = {"entity_id": e, "rgb_color": rgb_, "transition": 0,
                        "brightness_pct": bri if bri is not None else brightness}
                try:
                    ha("POST", "/services/light/turn_on", data)
                    fails[e] = 0
                except Exception as ex:  # noqa: BLE001 — one flaky bulb must not stop the party
                    fails[e] += 1
                    info["last_error"] = f"{e}: {str(ex)[:120]}"
            list(pool.map(send, [(ids.index(e), e) for e in live]))
            live = [e for e in live if fails[e] < 5]
            took = time.time() - t0
            lat.append(took)
            info.update(ticks=info["ticks"] + 1, avg_tick_s=round(sum(lat[-20:]) / len(lat[-20:]), 2),
                        dropped=sorted(set(ids) - set(live)))
            stop.wait(max(0.0, interval - took))
    finally:
        pool.shutdown(wait=True)
        why = "stopped" if stop.is_set() else ("time up" if time.time() >= deadline else "every light failed")
        try:
            if before:
                # twice: the Matter bulbs process commands slowly, so a party color still queued in a bulb
                # could land after the first restore.
                ha("POST", "/services/scene/apply", {"entities": before, "transition": 1})
                time.sleep(3)
                ha("POST", "/services/scene/apply", {"entities": before, "transition": 0})
            if music and info.get("stop_music", True):
                stop_music(music)
        except Exception as ex:  # noqa: BLE001
            info["restore_error"] = str(ex)[:200]
        info.update(running=False, ended=now_local().strftime("%H:%M:%S"), why=why)
        append_jsonl("actions.jsonl", {"action": "party-end", "ok": "restore_error" not in info,
                                       **{k: info.get(k) for k in ("why", "ticks", "avg_tick_s", "dropped", "restore_error")}})
        log(f"party ended ({why}) after {info['ticks']} ticks")


def party_stop_running(keep_music=False):
    with _lock:
        th, stop, info = _party["thread"], _party["stop"], _party["info"]
    if th and th.is_alive():
        if info is not None and keep_music:
            info["stop_music"] = False
        stop.set()
        th.join(timeout=30)
        return True
    return False


def party(body, reason):
    action = body.get("action") or "start"
    if action == "status":
        with _lock:
            info = dict(_party["info"] or {})
        return {"party": info or None}
    if action == "stop":
        def go_stop():
            was = party_stop_running(keep_music=bool(body.get("keep_music")))
            with _lock:
                info = dict(_party["info"] or {})
            return {"ok": True, "was_running": was, "party": info}
        return act("party-stop", reason, {}, {}, go_stop)
    if action != "start":
        raise ValueError("party action must be start, stop or status")
    st = states()
    if body.get("area") or body.get("entity_id"):
        ids = targets({k: body.get(k) for k in ("area", "entity_id")}, "light", st)
    else:
        ids = sorted(e for e in st if e.startswith("light.") and controllable(e))
    areas = [a.strip() for a in (body.get("areas") or []) if a.strip()]
    if areas:
        amap = area_map()
        ids = sorted({e for e, a in amap.items() if e.startswith("light.") and a.lower() in {x.lower() for x in areas}})
        if not ids:
            raise LookupError(f"no lights in {areas}")
    ids = [e for e in ids if st.get(e, {}).get("state") != "unavailable"]
    if not ids:
        raise LookupError("no available lights to party with")
    style = body.get("style") or "rainbow"
    if style not in ("rainbow", "random", "pulse", "two-tone"):
        raise ValueError("style must be rainbow, random, pulse or two-tone")
    colors = None
    if style == "two-tone":
        cs = body.get("colors") or ["purple", "cyan"]
        if not (isinstance(cs, list) and len(cs) == 2):
            raise ValueError("two-tone needs two colors")
        colors = [rgb(c) for c in cs]
    speed = body.get("speed") or "medium"
    interval = SPEEDS.get(speed) if isinstance(speed, str) else None
    if interval is None:
        interval = num(speed, MIN_INTERVAL, 10, "speed (seconds between changes)")
    minutes = num(body.get("minutes", 30), 1, PARTY_MAX_MIN, "minutes")
    brightness = num(body.get("brightness_pct", 100), 10, 100, "brightness_pct")
    music = music_body(body["music"], st) if body.get("music") else None

    def go():
        party_stop_running(keep_music=bool(music))       # a new party replaces the old one
        st2 = states()
        before = snapshot(ids, st2)
        how = start_music(*music) if music else None
        stop = threading.Event()
        info = {"running": True, "style": style, "interval_s": interval, "lights": ids, "minutes": minutes,
                "started": now_local().strftime("%H:%M:%S"), "until": (now_local() + dt.timedelta(minutes=minutes)).strftime("%H:%M"),
                "ticks": 0, "music": ({"players": music[0], **music[1], **how} if music else None)}
        th = threading.Thread(target=party_loop, daemon=True, name="party",
                              args=(ids, style, interval, brightness, colors, time.time() + minutes * 60, stop, info,
                                    before, how))
        with _lock:
            _party.update(thread=th, stop=stop, info=info)
        th.start()
        return {"ok": True, **info}
    return act("party-start", reason, {"style": style, "interval_s": interval, "lights": ids, "minutes": minutes,
                                       "music": body.get("music")}, {}, go)


WRITES = {"call": call, "scene-save": scene_save, "scene-apply": scene_apply, "scene-retire": scene_retire, "undo": undo,
          "play": play, "party": party}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, payload):
        body = json.dumps(payload, indent=1, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self, method):
        if not TOKEN or self.headers.get("X-Homeops-Token") != TOKEN:
            return self._send(401, {"error": "bad token"})
        u = urllib.parse.urlparse(self.path)
        q = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query).items()}
        parts = [p for p in u.path.strip("/").split("/") if p]
        body = {}
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            if n > 64 * 1024:
                return self._send(413, {"error": "body too large"})
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._send(400, {"error": "body must be JSON"})
            if not isinstance(body, dict):
                return self._send(400, {"error": "body must be a JSON object"})
        try:
            if parts == ["health"]:
                return self._send(200, {"ok": True})
            if method == "GET":
                if parts == ["status"]:
                    return self._send(200, ha_status())
                if parts == ["list"]:
                    return self._send(200, list_entities(q))
                if parts == ["areas"]:
                    return self._send(200, areas_list())
                if parts == ["party"]:
                    with _lock:
                        return self._send(200, {"party": dict(_party["info"] or {}) or None})
                if parts == ["scenes"]:
                    return self._send(200, load_json("scenes.json", {}))
                if len(parts) == 2 and parts[0] == "state":
                    return self._send(200, state(parts[1]))
                if len(parts) == 2 and parts[0] == "history":
                    return self._send(200, history(parts[1], q))
            elif len(parts) == 1 and parts[0] in WRITES:
                reason = str(body.get("reason") or "").strip()
                if not reason:
                    raise ValueError("actions need a reason")
                return self._send(200, WRITES[parts[0]](body, reason))
            raise PermissionError(f"{method} /{'/'.join(parts)} is not a haops verb")
        except PermissionError as e:
            return self._send(403, {"error": str(e)})
        except (LookupError, ValueError, KeyError, TypeError) as e:
            return self._send(400, {"error": str(e)})
        except Upstream as e:
            return self._send(e.status if e.status in (400, 404, 503) else 502, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 — report, never crash the server
            log(f"error on {method} {u.path}: {e!r}")
            return self._send(502, {"error": repr(e)})

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("HOMEOPS_TOKEN is not set")
    os.makedirs(STATE, exist_ok=True)
    log(f"listening on {BIND}:{PORT}; Home Assistant at {HA}")
    http.server.ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
