#!/usr/bin/env python3
"""gmailops — Hermes' only path to the owner's Gmail.

The Google credentials never reach the agent. The OAuth client
id/secret come from Bitwarden Secrets Manager (`bws`, token in /bws/bws_token — the machine-account
token the other sidecars use), the refresh token lives in /config/token.json (NOT under ./data, which
Hermes can read). The token carries one scope, gmail.modify (read, labels, drafts, send — but no
permanent delete and no settings/filters/forwarding). What Hermes can do is the verb list below:
  - reads: profile/status, search, one message, one thread, save an attachment, labels, drafts
  - the alert feed (`/new`): new inbox mail since the last call, minus Promotions/Social/Forums
  - writes: create/replace a draft, send a draft Hermes made, add/remove labels (archive, read,
    star), create a label
  - nothing deletes, trashes, forwards automatically, or touches filters, settings or the account
Every write needs a reason, is rate-limited and is appended to /state/actions.jsonl — a send logs
the full message that went out. Sending is only possible for a draft gmailops created itself, so
what goes out is exactly the draft text the owner was shown.

Every request needs X-Homeops-Token (the homeops token). Stdlib only (+ the bws binary).

  python gmailops.py                server (127.0.0.1:8654 via the compose port)
  python gmailops.py auth-url       print the consent link
  python gmailops.py auth-code '<pasted 127.0.0.1 address or code>'   store a new refresh token
"""
import base64
import datetime as dt
import email.policy
import email.utils
import html
import html.parser
import http.server
import json
import mimetypes
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from email.message import EmailMessage
from zoneinfo import ZoneInfo

TOKEN = os.environ.get("HOMEOPS_TOKEN", "")
BIND = os.environ.get("GMAILOPS_BIND", "0.0.0.0")
PORT = int(os.environ.get("GMAILOPS_PORT", "8654"))
STATE = os.environ.get("GMAILOPS_STATE_DIR", "/state")
CONFIG = os.environ.get("GMAILOPS_CONFIG", "/config")
BWS_DIR = os.environ.get("GMAILOPS_BWS_DIR", "/bws")
BWS_SERVER = os.environ.get("BWS_SERVER_URL", "https://vault.bitwarden.com")
# Names of the two vault secrets that hold the OAuth client.
CLIENT_SECRETS = tuple(os.environ.get("GMAILOPS_CLIENT_SECRETS",
                                      "GOOGLE_OAUTH_CLIENT_ID,GOOGLE_OAUTH_CLIENT_SECRET").split(","))
HERMES_STATE = os.environ.get("GMAILOPS_HERMES_STATE", "/opt/data/gmailops")   # /state, as Hermes sees it
# Hermes path prefix -> where gmailops sees it (read-only mounts, except our own state dir)
ATTACH_ROOTS = {
    "/opt/data/cache": os.environ.get("GMAILOPS_CACHE_ROOT", "/hermes/cache"),
    "/opt/data/photoops/img": os.environ.get("GMAILOPS_PHOTO_ROOT", "/hermes/photoops-img"),
    HERMES_STATE + "/attachments": os.path.join(STATE, "attachments"),
    HERMES_STATE + "/outbox": os.path.join(STATE, "outbox"),
}
API = "https://gmail.googleapis.com/gmail/v1/users/me"
TOKEN_URL = "https://oauth2.googleapis.com/token"
REDIRECT = "http://127.0.0.1:8765/callback"
SCOPE = "https://www.googleapis.com/auth/gmail.modify"
MAX_WRITES_PER_HOUR = int(os.environ.get("GMAILOPS_MAX_WRITES_PER_HOUR", "40"))
MAX_SENDS_PER_HOUR = int(os.environ.get("GMAILOPS_MAX_SENDS_PER_HOUR", "10"))
MAX_SENDS_PER_DAY = int(os.environ.get("GMAILOPS_MAX_SENDS_PER_DAY", "30"))
MAX_BODY = 256 * 1024               # request body (a draft's text)
MAX_TEXT = 40_000                   # characters of one message body returned
MAX_TEXT_IN_THREAD = 8_000
MAX_ATTACH_TOTAL = 20 * 1024 * 1024  # what Gmail accepts, roughly, after base64
MAX_RECIPIENTS = 20
MAX_NEW = 25                        # alert-feed candidates per call
TZ = ZoneInfo(os.environ.get("TZ") or "America/New_York")
ID_RX = re.compile(r"[A-Za-z0-9_-]{6,80}")
# Never added by a write: TRASH/SPAM would hide mail (the keep-everything rule); the rest the API refuses.
NO_ADD = {"TRASH", "SPAM", "DRAFT", "SENT", "CHAT"}
SKIP_CATEGORIES = {"CATEGORY_PROMOTIONS", "CATEGORY_SOCIAL", "CATEGORY_FORUMS"}
META_HEADERS = ("From", "To", "Cc", "Subject", "Date", "Reply-To", "Authentication-Results",
                "List-Unsubscribe", "Message-ID")

_lock = threading.Lock()
_writes: deque = deque()
_sends: deque = deque()             # last hour
_sends_day: deque = deque()         # last 24 h
_access = {"token": None, "until": 0.0}
_profile = {}


class Upstream(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class NeedsAuth(Upstream):
    def __init__(self, message):
        super().__init__(503, f"Gmail is not connected: {message} — the owner needs to re-approve")


def log(msg):
    print(f"[gmailops] {msg}", flush=True)


def now_local():
    return dt.datetime.now(TZ)


def append_jsonl(name, entry):
    entry = {"ts": now_local().strftime("%Y-%m-%dT%H:%M:%S%z"), **entry}
    try:
        with open(os.path.join(STATE, name), "a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as e:
        log(f"{name} write failed: {e}")


def audit(entry):
    append_jsonl("actions.jsonl", entry)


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


def take(window, limit, seconds, what):
    t = time.time()
    with _lock:
        while window and t - window[0] > seconds:
            window.popleft()
        if len(window) >= limit:
            raise PermissionError(f"{what}: {limit} per {'hour' if seconds == 3600 else 'day'} limit reached — escalate to the owner")
        window.append(t)


def check_id(value, what="id"):
    value = str(value or "").strip()
    if not ID_RX.fullmatch(value):
        raise ValueError(f"{what} must be a Gmail {what} (letters, digits, - or _)")
    return value


# ---- secrets + OAuth ----
def vault_get(*names):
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
    have = {s["key"]: (s.get("value") or "").strip() for s in json.loads(r.stdout or "[]")}
    missing = [n for n in names if not have.get(n)]
    if missing:
        raise Upstream(503, f"not in the vault: {', '.join(missing)}")
    return [have[n] for n in names]


def client():
    return vault_get(*CLIENT_SECRETS)


def _http(method, url, headers, data=None, timeout=60):
    """-> (status, body bytes). Never raises on an HTTP status."""
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, TimeoutError) as e:
        raise Upstream(503, f"{type(e).__name__} {url.split('?')[0]}: {getattr(e, 'reason', e)}") from None


def token_path():
    return os.path.join(CONFIG, "token.json")


def access_token(fresh=False):
    with _lock:
        if not fresh and _access["token"] and time.time() < _access["until"]:
            return _access["token"]
    try:
        with open(token_path()) as f:
            refresh = json.load(f)["refresh_token"]
    except (OSError, ValueError, KeyError):
        raise NeedsAuth("no refresh token yet") from None
    cid, secret = client()
    body = urllib.parse.urlencode({"client_id": cid, "client_secret": secret, "refresh_token": refresh,
                                   "grant_type": "refresh_token"}).encode()
    status, out = _http("POST", TOKEN_URL, {"Content-Type": "application/x-www-form-urlencoded"}, body)
    if status == 400 and b"invalid_grant" in out:
        raise NeedsAuth("Google rejected the refresh token (expired or revoked)")
    if status != 200:
        raise Upstream(502, f"token refresh -> {status}: {out[:200].decode('utf-8', 'replace')}")
    tok = json.loads(out)
    with _lock:
        _access.update(token=tok["access_token"], until=time.time() + int(tok.get("expires_in", 3600)) - 120)
    return tok["access_token"]


def auth_url():
    cid, _ = client()
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode({
        "client_id": cid, "redirect_uri": REDIRECT, "response_type": "code", "scope": SCOPE,
        "access_type": "offline", "prompt": "consent", "state": "hermes-gmail"})


def auth_code(pasted):
    code = pasted.strip()
    if "code=" in code:
        code = urllib.parse.parse_qs(urllib.parse.urlparse(code).query)["code"][0]
    cid, secret = client()
    body = urllib.parse.urlencode({"code": code, "client_id": cid, "client_secret": secret,
                                   "redirect_uri": REDIRECT, "grant_type": "authorization_code"}).encode()
    status, out = _http("POST", TOKEN_URL, {"Content-Type": "application/x-www-form-urlencoded"}, body)
    if status != 200:
        raise RuntimeError(f"code exchange -> {status}: {out[:300].decode('utf-8', 'replace')}")
    tok = json.loads(out)
    if not tok.get("refresh_token"):
        raise RuntimeError("Google returned no refresh token")
    if SCOPE not in tok.get("scope", "").split():
        raise RuntimeError(f"the Gmail permission was not granted (got: {tok.get('scope')}) — tick the Gmail box on the consent screen")
    tok["obtained_at"] = int(time.time())
    fd = os.open(token_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(tok, f)
    return tok.get("refresh_token_expires_in")


# ---- Gmail API ----
def gmail(method, path, query=None, body=None):
    url = f"{API}{path}"
    if query:
        url += "?" + urllib.parse.urlencode(query, doseq=True)
    data = json.dumps(body).encode() if body is not None else None
    for attempt in (0, 1, 2):
        headers = {"Authorization": "Bearer " + access_token(fresh=attempt == 1), "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        status, out = _http(method, url, headers, data)
        if status == 401 and attempt == 0:
            continue                # access token went stale: refresh once
        if status in (429, 500, 502, 503) and attempt < 2:
            time.sleep(3 * (attempt + 1))
            continue
        break
    if status >= 400:
        try:
            msg = json.loads(out)["error"]["message"]
        except (ValueError, KeyError, TypeError):
            msg = out[:300].decode("utf-8", "replace")
        raise Upstream(404 if status == 404 else (400 if status == 400 else 502),
                       f"Gmail {method} {path.split('?')[0]} -> {status}: {msg}")
    return json.loads(out) if out.strip() else {}


def profile():
    if not _profile:
        _profile.update(gmail("GET", "/profile"))
    return _profile


def me():
    return profile()["emailAddress"].lower()


# ---- parsing ----
def b64d(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def headers_of(part):
    out = {}
    for h in part.get("headers") or []:
        out.setdefault(h["name"].lower(), h["value"])
    return out


class _Text(html.parser.HTMLParser):
    BLOCK = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "section", "blockquote", "hr"}
    SKIP = {"script", "style", "head", "title"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.links, self.skip = [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif tag in self.BLOCK:
            self.out.append("\n")
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if href.startswith(("http://", "https://")) and href not in self.links:
                self.links.append(href)

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1
        elif tag in self.BLOCK:
            self.out.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


def html_to_text(src):
    p = _Text()
    try:
        p.feed(src)
        p.close()
    except Exception:  # noqa: BLE001 — broken HTML: fall back to stripping tags
        return re.sub(r"<[^>]+>", " ", src), []
    text = "".join(p.out).replace("\xa0", " ")
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip(), p.links


def walk(part, acc):
    """Collect text/plain, text/html and attachments from a Gmail payload tree."""
    mime = (part.get("mimeType") or "").lower()
    body = part.get("body") or {}
    name = part.get("filename") or ""
    if name or (body.get("attachmentId") and not mime.startswith("text/")):
        acc["attachments"].append({"name": name or "(unnamed)", "type": mime, "size": body.get("size", 0),
                                   "attachment_id": body.get("attachmentId"), "part": part.get("partId")})
    elif mime in ("text/plain", "text/html") and body.get("data"):
        charset = "utf-8"
        m = re.search(r'charset="?([\w.-]+)', headers_of(part).get("content-type", ""), re.I)
        if m:
            charset = m.group(1)
        raw = b64d(body["data"])
        try:
            text = raw.decode(charset, "replace")
        except LookupError:
            text = raw.decode("utf-8", "replace")
        acc[mime].append(text)
    for p in part.get("parts") or []:
        walk(p, acc)


def auth_summary(value):
    """'dkim=pass spf=pass dmarc=pass' from an Authentication-Results header (first value only)."""
    out = []
    for k in ("dkim", "spf", "dmarc"):
        m = re.search(rf"\b{k}=(\w+)", value or "", re.I)
        if m:
            out.append(f"{k}={m.group(1).lower()}")
    return " ".join(out)


def local_time(msg):
    try:
        return dt.datetime.fromtimestamp(int(msg["internalDate"]) / 1000, TZ).strftime("%Y-%m-%d %H:%M")
    except (KeyError, ValueError):
        return ""


def web_link(msg):
    return f"https://mail.google.com/mail/u/0/#all/{msg.get('threadId') or msg.get('id')}"


_INVISIBLE = re.compile(r"[\u034f\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def tidy(text):
    """Newsletters pad previews with zero-width characters; drop them and squeeze the spaces."""
    return " ".join(_INVISIBLE.sub("", text or "").split())


def compact(msg):
    h = headers_of(msg.get("payload") or {})
    labels = msg.get("labelIds") or []
    return {"id": msg["id"], "thread": msg.get("threadId"), "date": local_time(msg),
            "from": h.get("from", ""), "to": h.get("to", ""), "subject": h.get("subject", ""),
            "snippet": tidy(html.unescape(msg.get("snippet", ""))), "labels": labels,
            "unread": "UNREAD" in labels}


def full(msg, limit=MAX_TEXT):
    payload = msg.get("payload") or {}
    h = headers_of(payload)
    acc = {"text/plain": [], "text/html": [], "attachments": []}
    walk(payload, acc)
    links = []
    if acc["text/plain"]:
        text = "\n\n".join(acc["text/plain"]).replace("\r\n", "\n").strip()
        if acc["text/html"]:
            links = html_to_text(acc["text/html"][0])[1]
    elif acc["text/html"]:
        text, links = html_to_text("\n".join(acc["text/html"]))
    else:
        text = ""
    out = compact(msg)
    out.update({"cc": h.get("cc", ""), "reply_to": h.get("reply-to", ""),
                "auth": auth_summary(h.get("authentication-results", "")),
                "bulk": bool(h.get("list-unsubscribe")), "link": web_link(msg),
                "body": text[:limit], "truncated": len(text) > limit, "links": links[:30],
                "attachments": [{k: a[k] for k in ("name", "type", "size")} for a in acc["attachments"]]})
    return out


# ---- reads ----
def status():
    p = profile()
    tok = load_json_path(token_path())
    return {"ok": True, "email": p["emailAddress"], "messages": p.get("messagesTotal"), "threads": p.get("threadsTotal"),
            "connected_since": dt.datetime.fromtimestamp(tok.get("obtained_at", 0), TZ).strftime("%Y-%m-%d") if tok else None,
            "alert_cursor": load_json("state.json", {}).get("last_check"),
            "writes_last_hour": len(_writes), "write_limit_per_hour": MAX_WRITES_PER_HOUR,
            "sends_last_day": len(_sends_day), "send_limits": f"{MAX_SENDS_PER_HOUR}/hour, {MAX_SENDS_PER_DAY}/day"}


def load_json_path(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def search(body):
    q = str(body.get("q") or "").strip()
    limit = max(1, min(int(body.get("limit") or 20), 50))
    query = {"q": q, "maxResults": limit}
    if body.get("page"):
        query["pageToken"] = str(body["page"])
    r = gmail("GET", "/messages", query)
    msgs = [compact(gmail("GET", f"/messages/{m['id']}", {"format": "metadata", "metadataHeaders": list(META_HEADERS)}))
            for m in r.get("messages") or []]
    return {"messages": msgs, "count": len(msgs), "next": r.get("nextPageToken"),
            "estimate": r.get("resultSizeEstimate")}


def message(mid):
    return full(gmail("GET", f"/messages/{check_id(mid, 'message id')}", {"format": "full"}))


def thread(tid):
    t = gmail("GET", f"/threads/{check_id(tid, 'thread id')}", {"format": "full"})
    msgs = [full(m, MAX_TEXT_IN_THREAD) for m in t.get("messages") or []]
    return {"thread": t.get("id"), "count": len(msgs), "messages": msgs}


def safe_name(name):
    name = re.sub(r"[^\w.\- ()]", "_", os.path.basename(name or "")).strip(" .") or "attachment"
    return name[:120]


def attachment(body):
    mid = check_id(body.get("id"), "message id")
    want = str(body.get("name") or "").strip()
    msg = gmail("GET", f"/messages/{mid}", {"format": "full"})
    acc = {"text/plain": [], "text/html": [], "attachments": []}
    walk(msg.get("payload") or {}, acc)
    atts = acc["attachments"]
    if not atts:
        raise LookupError("this message has no attachments")
    pick = [a for a in atts if a["name"] == want] or [a for a in atts if a["name"].lower() == want.lower()]
    if want.isdigit() and not pick and 1 <= int(want) <= len(atts):
        pick = [atts[int(want) - 1]]
    if not want and len(atts) == 1:
        pick = atts
    if not pick:
        raise LookupError(f"name one attachment: {', '.join(a['name'] for a in atts)} (or its number 1–{len(atts)})")
    a = pick[0]
    if not a["attachment_id"]:
        raise LookupError(f"{a['name']}: no downloadable data")
    data = b64d(gmail("GET", f"/messages/{mid}/attachments/{a['attachment_id']}")["data"])
    d = os.path.join(STATE, "attachments", mid)
    os.makedirs(d, exist_ok=True)
    name = safe_name(a["name"])
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)
    return {"path": f"{HERMES_STATE}/attachments/{mid}/{name}", "name": a["name"], "type": a["type"], "bytes": len(data)}


def labels():
    out = gmail("GET", "/labels").get("labels") or []
    return [{"id": lb["id"], "name": lb["name"], "type": lb.get("type")} for lb in sorted(out, key=lambda x: (x.get("type") != "system", x["name"]))]


def label_ids(names):
    if not names:
        return []
    have = gmail("GET", "/labels").get("labels") or []
    by = {lb["name"].lower(): lb["id"] for lb in have} | {lb["id"].lower(): lb["id"] for lb in have}
    out = []
    for n in names:
        key = str(n).strip().lower()
        if key not in by:
            raise LookupError(f"no label {n!r} — `mail labels` lists them; `mail label-create` makes one")
        out.append(by[key])
    return out


def drafts():
    mine = load_json("drafts.json", {})
    r = gmail("GET", "/drafts", {"maxResults": 30})
    out = []
    for d in r.get("drafts") or []:
        m = gmail("GET", f"/drafts/{d['id']}", {"format": "metadata"}).get("message") or {}
        c = compact(m)
        out.append({"draft": d["id"], "made_by_hermes": d["id"] in mine, "to": c["to"], "subject": c["subject"], "date": c["date"]})
    return out


# ---- alert feed ----
def new():
    """New inbox mail since the last call. First call: sets the cursor, returns nothing."""
    st = load_json("state.json", {})
    stamp = now_local().strftime("%Y-%m-%d %H:%M")
    if not st.get("history_id"):
        st.update(history_id=profile()["historyId"], last_check=stamp, started=stamp)
        save_json("state.json", st)
        return {"first_run": True, "messages": [], "more": 0}
    ids, page, expired = [], None, False
    latest = st["history_id"]
    while True:
        q = {"startHistoryId": st["history_id"], "historyTypes": "messageAdded", "labelId": "INBOX", "maxResults": 500}
        if page:
            q["pageToken"] = page
        try:
            r = gmail("GET", "/history", q)
        except Upstream as e:
            if e.status != 404:
                raise
            expired = True          # cursor older than Gmail keeps (about a week): fall back to a time search
            break
        for h in r.get("history") or []:
            for added in h.get("messagesAdded") or []:
                if added["message"]["id"] not in ids:
                    ids.append(added["message"]["id"])
        latest = r.get("historyId", latest)
        page = r.get("nextPageToken")
        if not page:
            break
    if expired:
        since = int(dt.datetime.strptime(st["last_check"], "%Y-%m-%d %H:%M").replace(tzinfo=TZ).timestamp())
        r = gmail("GET", "/messages", {"q": f"in:inbox after:{since}", "maxResults": 100})
        ids = [m["id"] for m in r.get("messages") or []]
        _profile.clear()
        latest = profile()["historyId"]
    self_addr, out, seen = me(), [], set(st.get("recent_ids") or [])
    for mid in ids:
        if mid in seen:
            continue
        try:
            m = gmail("GET", f"/messages/{mid}", {"format": "metadata", "metadataHeaders": list(META_HEADERS)})
        except Upstream as e:
            if e.status == 404:
                continue            # already gone (deleted by the owner)
            raise
        lbl = set(m.get("labelIds") or [])
        h = headers_of(m.get("payload") or {})
        sender = email.utils.parseaddr(h.get("from", ""))[1].lower()
        if "INBOX" not in lbl or lbl & (SKIP_CATEGORIES | {"SPAM", "TRASH", "SENT", "DRAFT"}) or sender == self_addr:
            continue
        c = compact(m)
        c.update(auth=auth_summary(h.get("authentication-results", "")), bulk=bool(h.get("list-unsubscribe")),
                 reply_to=h.get("reply-to", ""))
        out.append(c)
    st["recent_ids"] = (list(seen) + [m["id"] for m in out])[-500:]
    st.update(history_id=latest, last_check=stamp)
    for c in out:
        append_jsonl("seen.jsonl", {k: c[k] for k in ("id", "thread", "date", "from", "subject", "labels", "auth", "bulk")})
    save_json("state.json", st)
    return {"first_run": False, "messages": out[:MAX_NEW], "more": max(0, len(out) - MAX_NEW), "expired_cursor": expired}


# ---- writes ----
def write(action, reason, detail, fn):
    take(_writes, MAX_WRITES_PER_HOUR, 3600, "gmailops writes")
    try:
        out = fn()
    except Exception as e:
        audit({"action": action, "reason": reason, "ok": False, "error": str(e)[:300], **detail})
        raise
    audit({"action": action, "reason": reason, "ok": True, **detail, **out.pop("_audit", {}),
           "result": {k: out[k] for k in ("draft", "id", "thread", "label") if k in out}})
    log(f"{action} — {reason}")
    return out


def addresses(value, what):
    if not value:
        return []
    if isinstance(value, str):
        value = [value]
    out = []
    for name, addr in email.utils.getaddresses([str(v) for v in value]):
        if not re.fullmatch(r"[^@\s<>,;]+@[^@\s<>,;]+\.[A-Za-z]{2,}", addr or ""):
            raise ValueError(f"{what}: {addr or name!r} is not an email address")
        out.append(email.utils.formataddr((name, addr)) if name else addr)
    return out


def attach_file(given):
    given = str(given)
    for prefix, root in ATTACH_ROOTS.items():
        if given.startswith(prefix + "/"):
            real = os.path.realpath(os.path.join(root, given[len(prefix) + 1:]))
            if real.startswith(os.path.realpath(root) + os.sep) and os.path.isfile(real):
                return real
            break
    raise PermissionError(f"{given}: attachments must be files under {', '.join(sorted(ATTACH_ROOTS))}/")


def preview(m):
    """The exact message as the owner should see it before a send."""
    lines = [f"From: {m['From']}", f"To: {m['To']}"]
    for k in ("Cc", "Bcc"):
        if m[k]:
            lines.append(f"{k}: {m[k]}")
    lines.append(f"Subject: {m['Subject']}")
    atts = [f"{p.get_filename()} ({len(p.get_content()) // 1024 + 1} KB)" for p in m.iter_attachments()]
    if atts:
        lines.append("Attachments: " + ", ".join(atts))
    body = m.get_body(("plain",))
    lines += ["", body.get_content().rstrip() if body else ""]
    return "\n".join(lines)


def compose(body):
    """-> (EmailMessage, threadId or None, audit detail). Validates everything first."""
    text = str(body.get("body") or "")
    if not text.strip():
        raise ValueError("the email needs a body")
    to, cc, bcc = (addresses(body.get(k), k) for k in ("to", "cc", "bcc"))
    subject = str(body.get("subject") or "").strip()
    thread_id, refs = None, {}
    if body.get("reply_to"):
        orig = gmail("GET", f"/messages/{check_id(body['reply_to'], 'message id')}",
                     {"format": "metadata", "metadataHeaders": list(META_HEADERS) + ["References"]})
        h = headers_of(orig.get("payload") or {})
        thread_id = orig.get("threadId")
        if h.get("message-id"):
            refs = {"In-Reply-To": h["message-id"], "References": (h.get("references", "") + " " + h["message-id"]).strip()}
        if not to:
            to = addresses(h.get("reply-to") or h.get("from"), "to")
        if body.get("reply_all"):
            have = {me()} | {email.utils.parseaddr(x)[1].lower() for x in to + cc + bcc}
            for a in addresses([v for v in (h.get("to"), h.get("cc")) if v], "cc"):
                addr = email.utils.parseaddr(a)[1].lower()
                if addr not in have:
                    cc.append(a)
                    have.add(addr)
        if not subject:
            s = h.get("subject", "")
            subject = s if re.match(r"(?i)re:", s) else f"Re: {s}".strip()
    if not to:
        raise ValueError("the email needs a recipient (to)")
    if len(to) + len(cc) + len(bcc) > MAX_RECIPIENTS:
        raise ValueError(f"at most {MAX_RECIPIENTS} recipients")
    if not subject:
        raise ValueError("the email needs a subject")
    m = EmailMessage(policy=email.policy.SMTP)
    m["From"], m["To"], m["Subject"] = me(), ", ".join(to), subject
    if cc:
        m["Cc"] = ", ".join(cc)
    if bcc:
        m["Bcc"] = ", ".join(bcc)
    for k, v in refs.items():
        m[k] = v
    m.set_content(text)
    total, files = 0, []
    for given in body.get("attach") or []:
        real = attach_file(given)
        size = os.path.getsize(real)
        total += size
        if total > MAX_ATTACH_TOTAL:
            raise ValueError(f"attachments over {MAX_ATTACH_TOTAL >> 20} MB")
        ctype = mimetypes.guess_type(real)[0] or "application/octet-stream"
        main, sub = ctype.split("/", 1)
        with open(real, "rb") as f:
            m.add_attachment(f.read(), maintype=main, subtype=sub, filename=re.sub(r"^doc_[0-9a-f]+_", "", os.path.basename(real)))
        files.append({"path": str(given), "bytes": size})
    detail = {"to": m["To"], "cc": m.get("Cc", ""), "bcc": m.get("Bcc", ""), "subject": subject, "body": text,
              "attachments": files, "in_reply_to": body.get("reply_to")}
    return m, thread_id, detail


def draft(body, reason):
    replace = check_id(body["replace"], "draft id") if body.get("replace") else None
    mine = load_json("drafts.json", {})
    if replace and replace not in mine:
        raise PermissionError("only drafts Hermes made can be replaced")
    m, thread_id, detail = compose(body)

    def go():
        raw = base64.urlsafe_b64encode(m.as_bytes()).decode()
        payload = {"message": {"raw": raw, **({"threadId": thread_id} if thread_id else {})}}
        if replace:
            old = gmail("GET", f"/drafts/{replace}", {"format": "full"})
            out = gmail("PUT", f"/drafts/{replace}", body={"id": replace, **payload})
        else:
            old, out = None, gmail("POST", "/drafts", body=payload)
        mine[out["id"]] = {"made": now_local().strftime("%Y-%m-%d %H:%M"), "subject": detail["subject"], "reason": reason}
        save_json("drafts.json", mine)
        res = {"draft": out["id"], "thread": (out.get("message") or {}).get("threadId"), "preview": preview(m)}
        if old:     # keep-everything: the replaced version stays in the audit log
            res["_audit"] = {"replaced": full(old.get("message") or {}, MAX_TEXT)}
        return res
    return write("draft", reason, {"draft": replace, **detail}, go)


def send(body, reason):
    did = check_id(body.get("draft"), "draft id")
    mine = load_json("drafts.json", {})
    if did not in mine:
        raise PermissionError("only drafts Hermes made can be sent — make one with `mail draft` and show it to the owner first")
    take(_sends_day, MAX_SENDS_PER_DAY, 86400, "sends")
    try:
        take(_sends, MAX_SENDS_PER_HOUR, 3600, "sends")
    except PermissionError:
        with _lock:
            _sends_day.pop()
        raise
    d = gmail("GET", f"/drafts/{did}", {"format": "full"})
    copy = full(d.get("message") or {}, MAX_TEXT)

    def go():
        out = gmail("POST", "/drafts/send", body={"id": did})
        mine[did]["sent"] = now_local().strftime("%Y-%m-%d %H:%M")
        mine[did]["message"] = out.get("id")
        save_json("drafts.json", mine)
        return {"id": out.get("id"), "thread": out.get("threadId"), "to": copy["to"], "subject": copy["subject"],
                "_audit": {"sent_copy": copy}}
    return write("send", reason, {"draft": did}, go)


def label(body, reason):
    mid = check_id(body.get("id"), "message id")
    add, remove = label_ids(body.get("add") or []), label_ids(body.get("remove") or [])
    if not add and not remove:
        raise ValueError("nothing to change: give --add and/or --remove")
    bad = sorted(set(add) & NO_ADD)
    if bad:
        raise PermissionError(f"can't add {', '.join(bad)}: nothing may trash, spam or hide mail")
    is_thread = bool(body.get("thread"))

    def go():
        if is_thread:
            tid = gmail("GET", f"/messages/{mid}", {"format": "minimal"})["threadId"]
            gmail("POST", f"/threads/{tid}/modify", body={"addLabelIds": add, "removeLabelIds": remove})
            return {"id": mid, "thread": tid, "added": add, "removed": remove}
        out = gmail("POST", f"/messages/{mid}/modify", body={"addLabelIds": add, "removeLabelIds": remove})
        return {"id": mid, "labels": out.get("labelIds"), "added": add, "removed": remove}
    return write("label", reason, {"id": mid, "thread": is_thread, "add": add, "remove": remove}, go)


def label_create(body, reason):
    name = str(body.get("name") or "").strip()
    if not 1 <= len(name) <= 100 or name.upper() in NO_ADD | {"INBOX", "UNREAD", "STARRED", "IMPORTANT"}:
        raise ValueError("label name must be 1–100 characters and not a system label")
    if any(lb["name"].lower() == name.lower() for lb in gmail("GET", "/labels").get("labels") or []):
        raise ValueError(f"label {name!r} already exists")

    def go():
        out = gmail("POST", "/labels", body={"name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show"})
        return {"label": out["id"], "name": out["name"]}
    return write("label-create", reason, {"name": name}, go)


WRITES = {"draft": draft, "send": send, "label": label, "label-create": label_create}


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
                if parts == ["labels"]:
                    return self._send(200, labels())
                if parts == ["drafts"]:
                    return self._send(200, drafts())
                if len(parts) == 2 and parts[0] == "message":
                    return self._send(200, message(parts[1]))
                if len(parts) == 2 and parts[0] == "thread":
                    return self._send(200, thread(parts[1]))
            elif parts == ["search"]:
                return self._send(200, search(body))
            elif parts == ["attachment"]:
                return self._send(200, attachment(body))
            elif parts == ["new"]:
                return self._send(200, new())
            elif len(parts) == 1 and parts[0] in WRITES:
                reason = str(body.get("reason") or "").strip()
                if not reason:
                    raise ValueError("writes need a reason")
                return self._send(200, WRITES[parts[0]](body, reason))
            raise PermissionError(f"{method} /{'/'.join(parts)} is not a gmailops verb")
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


def main(argv):
    if argv[:1] == ["auth-url"]:
        print(auth_url())
        return 0
    if argv[:1] == ["auth-code"] and len(argv) == 2:
        exp = auth_code(argv[1])
        print(f"stored; refresh token {'expires in ' + str(exp) + ' s' if exp else 'has no expiry'}")
        return 0
    if argv:
        print(__doc__)
        return 2
    if not TOKEN:
        sys.exit("HOMEOPS_TOKEN is not set")
    for d in ("attachments", "outbox"):
        os.makedirs(os.path.join(STATE, d), exist_ok=True)
    log(f"listening on {BIND}:{PORT}; verbs: status, search, message, thread, attachment, labels, drafts, new, "
        "draft, send, label, label-create")
    http.server.ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
