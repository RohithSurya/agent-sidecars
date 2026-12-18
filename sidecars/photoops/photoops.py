"""photoops — Hermes' only path to Immich (the owner's photo library).

The Immich API key never reaches the agent. photoops fetches it
from Bitwarden Secrets Manager (`bws`, token in /bws/bws_token), keeps it in memory only, and exposes verbs instead of the API:
  - reads (the whole library):
    search (smart / text-in-photo / dates / album / person), one asset's metadata, Immich's OCR
    rebuilt into text rows, albums, people, and `fetch`, which writes an upright JPEG of the
    original (+ zoomed bands of the text area, for receipts and documents) under /state/img/
  - writes: create an album, add photos to an album, upload ONE file from Hermes' attachment cache,
    create a public share link (always with an expiry, never with location/EXIF)
  - nothing deletes, trashes, edits or archives a photo; no admin, user or API-key calls
Every write needs a reason, is rate-limited and is appended to /state/actions.jsonl.

Every request needs X-Homeops-Token (the homeops token). Stdlib + Pillow/pillow-heif (the phone's
photos are HEIC) + the bws binary.
"""
import datetime as dt
import http.server
import io
import json
import math
import mimetypes
import os
import re
import secrets
import statistics
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from zoneinfo import ZoneInfo

TOKEN = os.environ["HOMEOPS_TOKEN"]
BIND = os.environ.get("PHOTOOPS_BIND", "127.0.0.1")
PORT = int(os.environ.get("PHOTOOPS_PORT", "8653"))
IMMICH = os.environ.get("IMMICH_URL", "http://127.0.0.1:2283").rstrip("/") + "/api"
PUBLIC_URL = os.environ.get("PHOTOOPS_PUBLIC_URL", "https://photos.example.com").rstrip("/")
STATE = os.environ.get("PHOTOOPS_STATE_DIR", "/state")
AUDIT_LOG = os.path.join(STATE, "actions.jsonl")
IMG_DIR = os.path.join(STATE, "img")
HERMES_STATE = os.environ.get("PHOTOOPS_HERMES_STATE", "/opt/data/photoops")    # the same dir, as Hermes sees it
UPLOAD_ROOT = os.environ.get("PHOTOOPS_UPLOAD_ROOT", "/hermes-cache")          # ./data/cache, read-only
HERMES_UPLOAD_ROOT = os.environ.get("PHOTOOPS_HERMES_UPLOAD_ROOT", "/opt/data/cache")
BWS_DIR = os.environ.get("PHOTOOPS_BWS_DIR", "/bws")
BWS_SERVER = os.environ.get("BWS_SERVER_URL", "https://vault.bitwarden.com")
KEY_SECRET = os.environ.get("PHOTOOPS_KEY_SECRET", "IMMICH_API_KEY")
KEY_TTL = 600                       # seconds the key stays in memory; a 401 refetches at once
MAX_WRITES_PER_HOUR = int(os.environ.get("PHOTOOPS_MAX_WRITES_PER_HOUR", "30"))
MAX_SHARE_DAYS = 90
MAX_UPLOAD = 100 * 1024 * 1024
MAX_FETCH_IDS = 6
MAX_BODY = 64 * 1024
TZ = ZoneInfo(os.environ.get("TZ") or "America/New_York")
UUID_RX = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
DAY_RX = re.compile(r"\d{4}-\d{2}-\d{2}")
UPLOAD_EXT = {".jpg", ".jpeg", ".png", ".heic", ".heif", ".webp", ".gif", ".tif", ".tiff", ".dng",
              ".mov", ".mp4", ".m4v"}
# Bands: the text area of a photo, cut into overlapping strips a vision model can read at full
# resolution (Hermes' vision shrinks anything over 1568 px on the long side).
BAND_W, BAND_H, BAND_OVERLAP = 1500, 1100, 160

_writes: deque = deque()
_lock = threading.Lock()
_img_lock = threading.Lock()        # one decode at a time: a 48 MP HEIC is ~150 MB of pixels
_key = {"value": None, "at": 0.0}


class Upstream(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def log(msg):
    print(f"[photoops] {msg}", flush=True)


def audit(entry):
    entry["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    try:
        with open(AUDIT_LOG, "a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as e:
        log(f"audit write failed: {e}")


def take_budget():
    now = time.time()
    with _lock:
        while _writes and now - _writes[0] > 3600:
            _writes.popleft()
        if len(_writes) >= MAX_WRITES_PER_HOUR:
            raise PermissionError(f"photoops writes: {MAX_WRITES_PER_HOUR}/hour limit reached — escalate to the owner")
        _writes.append(now)


def check_ids(ids, limit=200):
    if not (isinstance(ids, list) and ids and len(ids) <= limit
            and all(isinstance(i, str) and UUID_RX.fullmatch(i) for i in ids)):
        raise ValueError(f"ids must be 1–{limit} full Immich asset ids (uuid)")
    return ids


# ---- the key: from the vault, memory only ----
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
        raise Upstream(503, f"bws secret list failed: {err[-1] if err else r.returncode}")
    value = next((s.get("value") for s in json.loads(r.stdout or "[]") if s.get("key") == KEY_SECRET), None)
    if not value:
        raise Upstream(503, f"{KEY_SECRET} is not in the vault")
    return value.strip()


def api_key(fresh=False):
    with _lock:
        if not fresh and _key["value"] and time.time() - _key["at"] < KEY_TTL:
            return _key["value"]
    value = vault_key()
    with _lock:
        _key.update(value=value, at=time.time())
    return value


# ---- Immich ----
def _http(method, url, headers, data=None, timeout=120):
    """-> (status, body bytes, content type). Never raises on an HTTP status."""
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), r.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers.get("Content-Type", "")


def immich(method, path, query=None, body=None, raw=False, data=None, content_type=None):
    url = f"{IMMICH}{path}"
    if query:
        url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
    if body is not None:
        data, content_type = json.dumps(body).encode(), "application/json"
    for attempt in (0, 1):
        headers = {"x-api-key": api_key(fresh=bool(attempt)), "Accept": "*/*" if raw else "application/json"}
        if content_type:
            headers["Content-Type"] = content_type
        status, out, ctype = _http(method, url, headers, data)
        if status != 401 or attempt:
            break                   # a 401 once = the key was rotated in the vault: refetch and retry
    if status >= 400:
        try:
            msg = json.loads(out).get("message")
        except (ValueError, AttributeError):
            msg = out[:300].decode("utf-8", "replace")
        raise Upstream(status, f"Immich {method} {path} -> {status}: {msg}")
    if raw:
        return out, ctype
    return json.loads(out) if out.strip() else None


def link(asset_id):
    return f"{PUBLIC_URL}/photos/{asset_id}"


def compact(a):
    e = a.get("exifInfo") or {}
    row = {"id": a["id"], "taken": (a.get("localDateTime") or "")[:19].replace("T", " "),   # the owner's local time
           "file": a.get("originalFileName"), "type": a.get("type"),
           "size": f"{a.get('width')}x{a.get('height')}" if a.get("width") else None}
    place = ", ".join(x for x in (e.get("city"), e.get("state"), e.get("country")) if x)
    for k, v in (("place", place), ("description", e.get("description")),
                 ("people", [p.get("name") for p in a.get("people") or [] if p.get("name")]),
                 ("favorite", a.get("isFavorite")), ("trashed", a.get("isTrashed"))):
        if v:
            row[k] = v
    return row


def _day(value, name, end=False):
    if not (isinstance(value, str) and DAY_RX.fullmatch(value)):
        raise ValueError(f"{name} must be YYYY-MM-DD")
    d = dt.datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=TZ)
    return (d + dt.timedelta(days=1) if end else d).isoformat()


def find_album(ref):
    albums = immich("GET", "/albums")
    hit = [a for a in albums if a["id"] == ref] or [a for a in albums if a["albumName"].lower() == str(ref).lower()]
    if len(hit) != 1:
        raise LookupError(f"album {ref!r}: {'no match' if not hit else 'several match — use the id'}; "
                          f"albums: {[a['albumName'] for a in albums]}")
    return hit[0]


def find_person(name):
    people, page = [], 1
    while page <= 20:
        out = immich("GET", "/people", {"size": 500, "page": page, "withHidden": "false"})
        people += out.get("people") or []
        if not out.get("hasNextPage"):
            break
        page += 1
    hit = [p for p in people if (p.get("name") or "").lower() == name.lower()]
    if not hit:
        raise LookupError(f"no person named {name!r}; named people: {sorted(p['name'] for p in people if p.get('name'))}")
    return [p["id"] for p in hit]


def search(body):
    """text = what the photo shows (CLIP); ocr = words written IN the photo; both may be combined."""
    dto = {"size": max(1, min(int(body.get("limit") or 20), 100)), "withExif": True}
    text, ocr = (body.get("text") or "").strip(), (body.get("ocr") or "").strip()
    if ocr:
        dto["ocr"] = ocr
    if body.get("from"):
        dto["takenAfter"] = _day(body["from"], "from")
    if body.get("to"):
        dto["takenBefore"] = _day(body["to"], "to", end=True)
    if body.get("album"):
        dto["albumIds"] = [find_album(body["album"])["id"]]
    if body.get("person"):
        dto["personIds"] = find_person(str(body["person"]))
    if body.get("type"):
        if str(body["type"]).upper() not in ("IMAGE", "VIDEO"):
            raise ValueError("type must be image or video")
        dto["type"] = str(body["type"]).upper()
    for src, dst in (("city", "city"), ("country", "country"), ("file", "originalFileName")):
        if body.get(src):
            dto[dst] = str(body[src])
    if body.get("favorite"):
        dto["isFavorite"] = True
    if text:
        out = immich("POST", "/search/smart", body=dict(dto, query=text))      # ranked by relevance
    else:
        out = immich("POST", "/search/metadata", body=dict(dto, order="asc" if body.get("oldest_first") else "desc"))
    items = out["assets"]["items"]
    return {"count": len(items), "more": bool(out["assets"].get("nextPage")), "assets": [compact(a) for a in items]}


def asset(asset_id):
    a = immich("GET", f"/assets/{asset_id}")
    e = a.get("exifInfo") or {}
    out = compact(a)
    out.update({"link": link(asset_id), "mime": a.get("originalMimeType"),
                "camera": " ".join(x for x in (e.get("make"), e.get("model")) if x) or None,
                "gps": [e.get("latitude"), e.get("longitude")] if e.get("latitude") is not None else None,
                "bytes": e.get("fileSizeInByte"), "tags": [t.get("value") for t in a.get("tags") or []],
                "albums": [x["albumName"] for x in immich("GET", "/albums", {"assetId": asset_id})]})
    return {k: v for k, v in out.items() if v not in (None, [], "")}


# ---- OCR boxes -> text rows ----
def _geom(b):
    xs, ys = [b[f"x{i}"] for i in "1234"], [b[f"y{i}"] for i in "1234"]
    w = (math.dist((xs[0], ys[0]), (xs[1], ys[1])) + math.dist((xs[3], ys[3]), (xs[2], ys[2]))) / 2
    h = (math.dist((xs[0], ys[0]), (xs[3], ys[3])) + math.dist((xs[1], ys[1]), (xs[2], ys[2]))) / 2
    slope = None
    if w > 3 * h and xs[1] != xs[0] and xs[2] != xs[3]:   # only a wide box tells the line's tilt
        slope = ((ys[1] - ys[0]) / (xs[1] - xs[0]) + (ys[2] - ys[3]) / (xs[2] - xs[3])) / 2
    return {"cx": sum(xs) / 4, "cy": sum(ys) / 4, "x0": min(xs), "x1": max(xs), "w": w, "h": h, "slope": slope,
            "text": b.get("text", ""), "score": b.get("textScore", 0)}


def ocr_rows(boxes):
    """Immich stores OCR as loose boxes (corner points in 0–1 image fractions). A receipt row is
    three of them (item number, name, price) and the paper is rarely flat, so a row is built by
    chaining: each box follows its own tilt to the right and takes the first box it meets there.
    A short box borrows the tilt of the wide boxes around it; a box accepts one left neighbour.
    Good, not perfect — across a crease a price can land one row off. The image is the authority."""
    g = [_geom(b) for b in boxes if b.get("isVisible", True) and (b.get("text") or "").strip()]
    if not g:
        return []
    med_h = statistics.median(x["h"] for x in g)
    sloped = [x for x in g if x["slope"] is not None]
    overall = statistics.median(x["slope"] for x in sloped) if sloped else 0.0
    for x in g:
        near = [s["slope"] for s in sloped if abs(s["cy"] - x["cy"]) <= 3 * med_h and abs(s["cx"] - x["cx"]) <= 0.12]
        x["tilt"] = x["slope"] if x["slope"] is not None else (statistics.median(near) if near else overall)
    taken = {}                                         # right box -> (miss, left box)
    for i, a in enumerate(g):
        best = None
        for j, b in enumerate(g):
            if i == j or b["cx"] <= a["cx"] or b["x0"] < a["x1"] - 0.2 * min(a["w"], b["w"]):
                continue
            mid = (a["x1"] + b["x0"]) / 2              # where the two lines should meet
            miss = abs((a["cy"] + a["tilt"] * (mid - a["cx"])) - (b["cy"] + b["tilt"] * (mid - b["cx"])))
            if miss <= 0.5 * max(a["h"], b["h"], med_h) and (best is None or b["x0"] < g[best[1]]["x0"]):
                best = (miss, j)
        if best and (best[1] not in taken or best[0] < taken[best[1]][0]):
            taken[best[1]] = (best[0], i)
    parent = list(range(len(g)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    for j, (_, i) in taken.items():
        parent[root(j)] = root(i)
    rows = {}
    for i, x in enumerate(g):
        rows.setdefault(root(i), []).append(x)
    return [{"cells": [c["text"] for c in sorted(r, key=lambda c: c["cx"])],
             "confidence": round(min(c["score"] for c in r), 2)}
            for r in sorted(rows.values(), key=lambda r: statistics.fmean(c["cy"] for c in r))]


def text_bbox(boxes, pad=0.04):
    """The area of the photo that holds text, as (left, top, right, bottom) fractions — or None."""
    vis = [b for b in boxes if b.get("isVisible", True)]
    if len(vis) < 3:
        return None
    xs = [b[f"x{i}"] for b in vis for i in "1234"]
    ys = [b[f"y{i}"] for b in vis for i in "1234"]
    return (max(0.0, min(xs) - pad), max(0.0, min(ys) - pad), min(1.0, max(xs) + pad), min(1.0, max(ys) + pad))


def ocr(asset_id):
    boxes = immich("GET", f"/assets/{asset_id}/ocr")
    return {"id": asset_id, "boxes": len(boxes), "rows": ocr_rows(boxes)}


# ---- images for Hermes' vision ----
def make_bands(img, bbox):
    """Crop to the text area and cut it into overlapping strips, top to bottom."""
    from PIL import Image
    if bbox:
        w, h = img.size
        img = img.crop((int(bbox[0] * w), int(bbox[1] * h), int(bbox[2] * w), int(bbox[3] * h)))
    w, h = img.size
    scale = min(2.0, BAND_W / w) if w < 1000 else min(1.0, BAND_W / w)   # small text: enlarge (≤2x)
    if abs(scale - 1) > 0.02:
        img = img.resize((round(w * scale), round(h * scale)), Image.LANCZOS)
        w, h = img.size
    n = max(1, math.ceil((h - BAND_OVERLAP) / (BAND_H - BAND_OVERLAP)))
    step = (h - BAND_H) / (n - 1) if n > 1 else 0
    return [img.crop((0, round(i * step), w, min(h, round(i * step) + BAND_H))) for i in range(n)]


def fetch_one(asset_id, bands):
    from PIL import Image, ImageOps
    import pillow_heif
    pillow_heif.register_heif_opener()
    meta = immich("GET", f"/assets/{asset_id}")
    out_dir = os.path.join(IMG_DIR, asset_id)
    os.makedirs(out_dir, exist_ok=True)
    seen = os.path.join(HERMES_STATE, "img", asset_id)
    res = {"id": asset_id, "file": meta.get("originalFileName"), "taken": compact(meta)["taken"], "link": link(asset_id)}
    source = "original"
    try:
        if meta.get("type") != "IMAGE":
            raise ValueError("not an image")
        data, _ = immich("GET", f"/assets/{asset_id}/original", raw=True)
        img = ImageOps.exif_transpose(Image.open(io.BytesIO(data)))
        img.load()
    except Exception as e:  # noqa: BLE001 — RAW, video, a codec Pillow lacks: Immich's own preview still works
        source = f"immich preview ({type(e).__name__}: original not readable here)"
        data, _ = immich("GET", f"/assets/{asset_id}/thumbnail", {"size": "preview"}, raw=True)
        img = Image.open(io.BytesIO(data))
        img.load()
    del data
    img = img.convert("RGB")
    img.save(os.path.join(out_dir, "full.jpg"), "JPEG", quality=90)
    res.update(source=source, size=f"{img.width}x{img.height}", full=f"{seen}/full.jpg")
    if bands:
        boxes = immich("GET", f"/assets/{asset_id}/ocr") if meta.get("type") == "IMAGE" else []
        for old in os.listdir(out_dir):
            if old.startswith("band-"):
                os.remove(os.path.join(out_dir, old))
        res["bands"] = []
        for i, band in enumerate(make_bands(img, text_bbox(boxes)), 1):
            band.save(os.path.join(out_dir, f"band-{i}.jpg"), "JPEG", quality=92)
            res["bands"].append(f"{seen}/band-{i}.jpg")
        res["ocr_rows"] = ocr_rows(boxes)
    return res


def fetch(body):
    ids = check_ids(body.get("ids"), MAX_FETCH_IDS)
    with _img_lock:
        return {"photos": [fetch_one(i, bool(body.get("bands"))) for i in ids]}


# ---- writes ----
def write(action, reason, detail, fn):
    take_budget()
    try:
        out = fn()
    except Exception as e:
        audit({"action": action, "reason": reason, "ok": False, "error": str(e)[:300], **detail})
        raise
    audit({"action": action, "reason": reason, "ok": True, **detail,
           "result": {k: out.get(k) for k in ("id", "url", "status", "album", "added", "expires") if k in out}})
    log(f"{action} — {reason}")
    return out


def share(body, reason):
    ids = check_ids(body.get("ids"), 50)
    days = 30 if body.get("days") is None else int(body["days"])
    if not 1 <= days <= MAX_SHARE_DAYS:
        raise ValueError(f"days must be 1–{MAX_SHARE_DAYS}: a share link is public, it always expires")
    until = dt.datetime.now(TZ) + dt.timedelta(days=days)
    expires = until.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def go():
        out = immich("POST", "/shared-links", body={
            "type": "INDIVIDUAL", "assetIds": ids, "expiresAt": expires, "allowDownload": True,
            "allowUpload": False, "showMetadata": False,     # never the EXIF: it carries where the photo was taken
            "description": f"Hermes: {reason}"[:200]})
        return {"id": out["id"], "url": f"{PUBLIC_URL}/share/{out['key']}", "expires": until.strftime("%Y-%m-%d %H:%M"), "photos": len(ids)}   # the owner's local time
    return write("share", reason, {"ids": ids, "days": days}, go)


def album_create(body, reason):
    name = (body.get("name") or "").strip()
    if not 1 <= len(name) <= 100:
        raise ValueError("name must be 1–100 characters")
    ids = check_ids(body["ids"]) if body.get("ids") else []
    if any(a["albumName"].lower() == name.lower() for a in immich("GET", "/albums")):
        raise ValueError(f"an album named {name!r} already exists — add to it with album-add")

    def go():
        out = immich("POST", "/albums", body={"albumName": name, "assetIds": ids})
        return {"id": out["id"], "album": out["albumName"], "added": len(ids)}
    return write("album-create", reason, {"name": name, "ids": ids}, go)


def album_add(body, reason):
    ids = check_ids(body.get("ids"))
    album = find_album(body.get("album") or "")

    def go():
        out = immich("PUT", f"/albums/{album['id']}/assets", body={"ids": ids})
        return {"id": album["id"], "album": album["albumName"], "added": sum(1 for r in out if r.get("success")),
                "skipped": [f"{r['id']}: {r.get('error')}" for r in out if not r.get("success")]}
    return write("album-add", reason, {"album": album["albumName"], "ids": ids}, go)


def upload(body, reason):
    """One file Hermes received (data/cache/…) -> Immich. Immich answers `duplicate` + the existing
    id when the same bytes are already in the library, so re-sending a photo never doubles it."""
    given = str(body.get("path") or "")
    if not given.startswith(HERMES_UPLOAD_ROOT + "/"):
        raise PermissionError(f"only files under {HERMES_UPLOAD_ROOT}/ (what the owner sent Hermes) can be uploaded")
    real = os.path.realpath(os.path.join(UPLOAD_ROOT, given[len(HERMES_UPLOAD_ROOT) + 1:]))
    if not real.startswith(os.path.realpath(UPLOAD_ROOT) + os.sep) or not os.path.isfile(real):
        raise PermissionError(f"{given}: not a file under {HERMES_UPLOAD_ROOT}/")
    ext = os.path.splitext(real)[1].lower()
    if ext not in UPLOAD_EXT:
        raise ValueError(f"{ext or 'no extension'}: only photos and videos ({', '.join(sorted(UPLOAD_EXT))})")
    st = os.stat(real)
    if st.st_size > MAX_UPLOAD:
        raise ValueError(f"file is {st.st_size >> 20} MB; the limit is {MAX_UPLOAD >> 20} MB")
    album = find_album(body["album"]) if body.get("album") else None
    name = re.sub(r"^doc_[0-9a-f]+_", "", os.path.basename(real))   # Hermes' cache prefix, not the original filename
    name = re.sub(r'[^\w.\- ()]', "_", name)

    def go():
        when = dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        boundary = "photoops" + secrets.token_hex(12)
        with open(real, "rb") as f:
            blob = f.read()
        parts = b"".join(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
                         for k, v in (("fileCreatedAt", when), ("fileModifiedAt", when), ("filename", name)))
        parts += (f'--{boundary}\r\nContent-Disposition: form-data; name="assetData"; filename="{name}"\r\n'
                  f"Content-Type: {mimetypes.guess_type(name)[0] or 'application/octet-stream'}\r\n\r\n").encode()
        out = immich("POST", "/assets", data=parts + blob + f"\r\n--{boundary}--\r\n".encode(),
                     content_type=f"multipart/form-data; boundary={boundary}")
        res = {"id": out["id"], "status": out["status"], "link": link(out["id"])}
        if album:
            immich("PUT", f"/albums/{album['id']}/assets", body={"ids": [out["id"]]})
            res["album"] = album["albumName"]
        return res
    return write("upload", reason, {"path": given, "bytes": st.st_size}, go)


def status():
    me = immich("GET", "/api-keys/me")
    v = immich("GET", "/server/version")
    stats = immich("GET", "/assets/statistics")
    return {"ok": True, "immich": f"{v['major']}.{v['minor']}.{v['patch']}", "key": me.get("name"),
            "key_permissions": me.get("permissions"), "photos": stats.get("images"), "videos": stats.get("videos"),
            "writes_last_hour": len(_writes), "write_limit_per_hour": MAX_WRITES_PER_HOUR}


def albums():
    return [{"id": a["id"], "name": a["albumName"], "photos": a.get("assetCount"),
             "from": (a.get("startDate") or "")[:10], "to": (a.get("endDate") or "")[:10],
             "shared": a.get("shared")} for a in immich("GET", "/albums")]


def people():
    out = immich("GET", "/people", {"size": 500, "withHidden": "false"})
    return {"named": sorted(p["name"] for p in out.get("people") or [] if p.get("name")),
            "unnamed": sum(1 for p in out.get("people") or [] if not p.get("name"))}


WRITES = {"share": share, "album": album_create, "album-add": album_add, "upload": upload}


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
        if self.headers.get("X-Homeops-Token") != TOKEN:
            return self._send(401, {"error": "bad token"})
        u = urllib.parse.urlparse(self.path)
        q = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query).items()}
        parts = [p for p in u.path.strip("/").split("/") if p]
        body = {}
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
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
                    return self._send(200, status())
                if parts == ["albums"]:
                    return self._send(200, albums())
                if parts == ["people"]:
                    return self._send(200, people())
                if len(parts) == 2 and parts[0] in ("asset", "ocr") and UUID_RX.fullmatch(parts[1]):
                    return self._send(200, asset(parts[1]) if parts[0] == "asset" else ocr(parts[1]))
                if parts == ["link"]:
                    return self._send(200, {"links": [link(i) for i in check_ids(q.get("ids", "").split(","))]})
            elif parts == ["search"]:
                return self._send(200, search(body))
            elif parts == ["fetch"]:
                return self._send(200, fetch(body))
            elif len(parts) == 1 and parts[0] in WRITES:
                reason = str(body.get("reason") or "").strip()
                if not reason:
                    raise ValueError("writes need a reason")
                return self._send(200, WRITES[parts[0]](body, reason))
            raise PermissionError(f"{method} /{'/'.join(parts)} is not a photoops verb")
        except PermissionError as e:
            return self._send(403, {"error": str(e)})
        except (LookupError, ValueError) as e:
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
    os.makedirs(IMG_DIR, exist_ok=True)
    log(f"listening on {BIND}:{PORT}; Immich at {IMMICH}")
    http.server.ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
