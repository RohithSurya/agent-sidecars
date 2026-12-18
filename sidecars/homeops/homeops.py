"""homeops — the only path from Hermes to the Docker daemon.

Holds the Docker socket so Hermes never has to. Exposes read-only views (ps, logs, sanitized
inspect) and ONE mutating verb, restart, gated by an allowlist enforced here, in code — not by
the agent's prompt. A socket proxy was rejected because its ALLOW_RESTARTS switch also opens
stop and kill, and Hermes could reach the proxy directly.

Every request needs the X-Homeops-Token header (HOMEOPS_TOKEN). Stdlib only.

Containers on another machine are reached over SSH with a key whose forced command allows only four
Docker API calls, with the restart allowlist checked again on that side.
HOMEOPS_REMOTES=server=deploy@192.0.2.10 names the hosts; ps shows every host, the rest finds the host
by container name.
"""
import fnmatch
import http.client
import http.server
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.parse
from collections import deque

TOKEN = os.environ["HOMEOPS_TOKEN"]
BIND = os.environ.get("HOMEOPS_BIND", "0.0.0.0")
PORT = int(os.environ.get("HOMEOPS_PORT", "8650"))
DOCKER_SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
REMOTES = dict(r.split("=", 1) for r in os.environ.get("HOMEOPS_REMOTES", "").split(",") if "=" in r)
REMOTE_KEY = os.environ.get("HOMEOPS_REMOTE_KEY", "/remote/id_ed25519")
REMOTE_KNOWN_HOSTS = os.environ.get("HOMEOPS_REMOTE_KNOWN_HOSTS", "/remote/known_hosts")
ALLOW = {c.strip() for c in os.environ.get("HOMEOPS_RESTART_ALLOW", "").split(",") if c.strip()}
MAX_RESTARTS_PER_HOUR = int(os.environ.get("HOMEOPS_MAX_RESTARTS_PER_HOUR", "3"))
AUDIT_LOG = os.environ.get("HOMEOPS_AUDIT_LOG", "/state/restarts.jsonl")
MAX_LOG_BYTES = 256 * 1024

# The agent and this gatekeeper are never restartable here, even if someone adds them to the allowlist.
NEVER = {"hermes", "homeops"}

MAX_FILE_BYTES = 256 * 1024
STACKS_ROOT = "/stacks"
# Files Hermes may read, as globs under /stacks/<stack>/. An ALLOWLIST on purpose: every repo
# also holds .env files, caddy/data (TLS keys) and HA secrets.yaml / .storage, and a new secret file must stay hidden by default rather than leak until someone
# remembers to mask it. The stacks are mounted as whole directories (not single files) because
# editors replace files by rename, which leaves a single-file bind mount showing the old inode.
FILE_ALLOW = {
    "exposer": ["docker-compose.yaml", "caddy/Caddyfile", "caddy/sites.d/*", "caddy/logs/*.log",
                "fail2ban/jail.d/*", "fail2ban/filter.d/*"],
    "immich": ["docker-compose.yml", "compose.prod.yaml", "env/prod.env"],
    "nextcloud": ["docker-compose.yml", "compose.prod.yaml", "env/prod.env"],
}
DENY_PARTS = {".env", "secrets.yaml", ".storage", ".git", ".claude", ".codex"}

_restart_times: dict[str, deque] = {}
_lock = threading.Lock()


def log(msg):
    print(f"[homeops] {msg}", flush=True)


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=60):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def docker(method, path, timeout=60, host="local"):
    if host != "local":
        return remote_docker(host, method, path, timeout)
    conn = UnixHTTPConnection(DOCKER_SOCK, timeout=timeout)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def remote_docker(host, method, path, timeout):
    """One Docker API call on another host, through its forced-command SSH key."""
    r = subprocess.run(
        ["ssh", "-i", REMOTE_KEY, "-o", f"UserKnownHostsFile={REMOTE_KNOWN_HOSTS}",
         "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
         REMOTES[host], f"{method} {path}"],
        capture_output=True, timeout=timeout + 20)
    head, _, body = r.stdout.partition(b"\n")
    if not head.startswith(b"STATUS "):
        raise RuntimeError(f"{host}: ssh failed: {r.stderr.decode('utf-8', 'replace')[-200:]}")
    return int(head.split()[1]), body


def hosts():
    return ["local", *REMOTES]


def where(name):
    """The host a container lives on (names are unique across hosts)."""
    for h in hosts():
        status, _ = docker("GET", f"/containers/{urllib.parse.quote(name)}/json", host=h)
        if status == 200:
            return h
    raise LookupError(f"no container named {name} on {', '.join(hosts())}")


def docker_json(path, host="local"):
    status, body = docker("GET", path, host=host)
    if status != 200:
        raise LookupError(f"docker GET {path} on {host} -> {status}: {body[:200]!r}")
    return json.loads(body)


def demux(raw: bytes) -> str:
    """Strip Docker's 8-byte stream frame headers (non-TTY containers)."""
    out, i = [], 0
    while i + 8 <= len(raw) and raw[i] in (0, 1, 2) and raw[i + 1:i + 4] == b"\0\0\0":
        (size,) = struct.unpack(">I", raw[i + 4:i + 8])
        out.append(raw[i + 8:i + 8 + size])
        i += 8 + size
    if i == 0:  # TTY container: no framing
        return raw.decode("utf-8", "replace")
    return b"".join(out).decode("utf-8", "replace")


def parse_since(s: str) -> int:
    m = re.fullmatch(r"(\d+)([smhd])", s or "")
    if not m:
        raise ValueError("since must look like 30m, 2h, 1d")
    return int(time.time()) - int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def ps():
    rows = []
    for h in hosts():
        try:
            listing = docker_json("/containers/json?all=1", host=h)
        except Exception as e:  # one unreachable host must not hide the others
            rows.append({"name": f"<{h} unreachable>", "host": h, "error": str(e)[:200]})
            continue
        for c in listing:
            name = c["Names"][0].lstrip("/")
            rows.append({
                "name": name, "host": h, "image": c["Image"],
                "state": c["State"], "status": c["Status"],
                "project": c["Labels"].get("com.docker.compose.project", ""),
                "restartable": name in ALLOW and name not in NEVER,
            })
    return sorted(rows, key=lambda r: (r.get("host", ""), r.get("project", ""), r["name"]))


def inspect(name):
    host = where(name)
    c = docker_json(f"/containers/{urllib.parse.quote(name)}/json", host=host)
    st = c["State"]
    health = st.get("Health") or {}
    return {  # deliberately NO Config.Env: that is where the secrets live
        "name": c["Name"].lstrip("/"), "image": c["Config"]["Image"],
        "state": {k: st.get(k) for k in ("Status", "Running", "Restarting", "OOMKilled", "ExitCode",
                                          "Error", "StartedAt", "FinishedAt")},
        "restart_count": c.get("RestartCount"),
        "health": {"status": health.get("Status"), "failing_streak": health.get("FailingStreak"),
                   "last": [{"start": h.get("Start"), "exit": h.get("ExitCode"),
                             "output": (h.get("Output") or "")[-400:]} for h in (health.get("Log") or [])[-3:]]},
        "restart_policy": c["HostConfig"].get("RestartPolicy"),
        "network_mode": c["HostConfig"].get("NetworkMode"),
        "ports": c["HostConfig"].get("PortBindings"),
        "mounts": [{"src": m.get("Source"), "dst": m.get("Destination"), "rw": m.get("RW")} for m in c.get("Mounts", [])],
        "memory_limit": c["HostConfig"].get("Memory"),
        "labels": {k: v for k, v in c["Config"].get("Labels", {}).items()
                   if k.startswith(("com.docker.compose.project", "com.docker.compose.service"))},
    }


def logs(name, tail, since, grep):
    q = {"stdout": 1, "stderr": 1, "timestamps": 1, "tail": str(tail)}
    if since:
        q["since"] = parse_since(since)
    status, body = docker("GET", f"/containers/{urllib.parse.quote(name)}/logs?{urllib.parse.urlencode(q)}",
                          timeout=120, host=where(name))
    if status != 200:
        raise LookupError(f"logs {name} -> {status}")
    text = demux(body)
    if grep:
        rx = re.compile(grep, re.I)
        text = "\n".join(l for l in text.splitlines() if rx.search(l))
    if len(text) > MAX_LOG_BYTES:
        text = "…[truncated to last 256 KB]…\n" + text[-MAX_LOG_BYTES:]
    return text


def allowed_files(stack=None):
    """Yield (relpath 'stack/…', abs Path) for every allowlisted file, resolved inside its stack."""
    for st, globs in FILE_ALLOW.items():
        if stack and st != stack:
            continue
        root = pathlib.Path(STACKS_ROOT, st)
        if not root.is_dir():
            continue
        seen = set()
        for g in globs:
            for p in sorted(root.glob(g)):
                try:
                    real = p.resolve(strict=True)
                except OSError:
                    continue
                rel = p.relative_to(root)
                if (not real.is_file() or real in seen or not real.is_relative_to(root.resolve())
                        or not os.access(real, os.R_OK)
                        or DENY_PARTS & set(rel.parts)):
                    continue
                seen.add(real)
                yield f"{st}/{rel}", real


def resolve_allowed(relpath):
    for rel, real in allowed_files(relpath.split("/", 1)[0]):
        if rel == relpath:
            return real
    raise PermissionError(f"{relpath} is not readable (not in the homeops file allowlist)")


def list_files(stack):
    out = []
    for rel, real in allowed_files(stack):
        s = real.stat()
        out.append({"path": rel, "bytes": s.st_size, "mtime": time.strftime("%Y-%m-%d %H:%M", time.localtime(s.st_mtime))})
    return out


def read_file(relpath, tail_bytes):
    real = resolve_allowed(relpath)
    size = real.stat().st_size
    with open(real, "rb") as f:
        if tail_bytes or size > MAX_FILE_BYTES:
            n = min(tail_bytes or MAX_FILE_BYTES, MAX_FILE_BYTES)
            f.seek(max(0, size - n))
            data = f.read()
            prefix = f"…[last {len(data)} of {size} bytes]…\n" if size > len(data) else ""
            return prefix + data.decode("utf-8", "replace")
        return f.read().decode("utf-8", "replace")


def grep_files(pattern, stack, path_glob, max_hits=400):
    rx = re.compile(pattern, re.I)
    hits = []
    for rel, real in allowed_files(stack):
        if path_glob and not fnmatch.fnmatch(rel, path_glob):
            continue
        if real.stat().st_size > 64 * 1024 * 1024:
            continue
        with open(real, "rb") as f:
            for n, line in enumerate(f, 1):
                s = line.decode("utf-8", "replace").rstrip("\n")
                if rx.search(s):
                    hits.append(f"{rel}:{n}: {s[:400]}")
                    if len(hits) >= max_hits:
                        return "\n".join(hits) + f"\n…[stopped at {max_hits} hits]"
    return "\n".join(hits)


def audit(entry):
    entry["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    try:
        with open(AUDIT_LOG, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError as e:
        log(f"audit write failed: {e}")


def restart(name, reason):
    if name in NEVER or name not in ALLOW:
        audit({"action": "restart", "name": name, "result": "refused", "reason": reason})
        raise PermissionError(f"{name} is not restartable by homeops")
    now = time.time()
    with _lock:
        q = _restart_times.setdefault(name, deque())
        while q and now - q[0] > 3600:
            q.popleft()
        if len(q) >= MAX_RESTARTS_PER_HOUR:
            audit({"action": "restart", "name": name, "result": "rate-limited", "reason": reason})
            raise PermissionError(f"{name} already restarted {len(q)}x in the last hour — escalate to the owner")
        q.append(now)
    status, body = docker("POST", f"/containers/{urllib.parse.quote(name)}/restart?t=30", timeout=120, host=where(name))
    ok = status == 204
    audit({"action": "restart", "name": name, "result": "ok" if ok else f"docker {status}", "reason": reason})
    log(f"restart {name}: {'ok' if ok else status} — {reason}")
    if not ok:
        raise RuntimeError(f"docker restart {name} -> {status}: {body[:200]!r}")
    return {"restarted": name}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, payload, ctype="application/json"):
        body = payload if isinstance(payload, bytes) else (
            payload.encode() if isinstance(payload, str) else json.dumps(payload, indent=1).encode())
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self, method):
        if self.headers.get("X-Homeops-Token") != TOKEN:
            return self._send(401, {"error": "bad token"})
        u = urllib.parse.urlparse(self.path)
        q = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query).items()}
        parts = [urllib.parse.unquote(p) for p in u.path.strip("/").split("/") if p]
        try:
            if method == "GET" and parts == ["health"]:
                return self._send(200, {"ok": True})
            if method == "GET" and parts == ["ps"]:
                return self._send(200, ps())
            if method == "GET" and len(parts) == 2 and parts[0] == "inspect":
                return self._send(200, inspect(parts[1]))
            if method == "GET" and len(parts) == 2 and parts[0] == "logs":
                tail = max(1, min(int(q.get("tail", "300")), 5000))
                return self._send(200, logs(parts[1], tail, q.get("since"), q.get("grep")), "text/plain; charset=utf-8")
            if method == "GET" and parts == ["allowlist"]:
                return self._send(200, {"restartable": sorted(ALLOW - NEVER), "never": sorted(NEVER),
                                        "max_per_hour": MAX_RESTARTS_PER_HOUR})
            if method == "GET" and parts == ["files"]:
                return self._send(200, list_files(q.get("stack")))
            if method == "GET" and parts == ["file"]:
                return self._send(200, read_file(q.get("path", ""), int(q.get("tail_bytes", "0"))),
                                  "text/plain; charset=utf-8")
            if method == "GET" and parts == ["grep"]:
                return self._send(200, grep_files(q.get("pattern", ""), q.get("stack"), q.get("glob")),
                                  "text/plain; charset=utf-8")
            if method == "POST" and len(parts) == 2 and parts[0] == "restart":
                return self._send(200, restart(parts[1], q.get("reason", "")))
            return self._send(404, {"error": "unknown endpoint"})
        except PermissionError as e:
            return self._send(403, {"error": str(e)})
        except (LookupError, ValueError) as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 — report, never crash the server
            log(f"error on {self.path}: {e!r}")
            return self._send(500, {"error": repr(e)})

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


if __name__ == "__main__":
    log(f"listening on {BIND}:{PORT}; restart allowlist: {sorted(ALLOW - NEVER)}")
    http.server.ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
