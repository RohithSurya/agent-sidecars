"""Offline tests for homeops' guards (run: python3 -B test_homeops.py). Docker is stubbed."""
import json
import os
import pathlib
import tempfile
import unittest

_tmp = tempfile.mkdtemp()
_log = os.path.join(_tmp, "restarts.jsonl")
os.environ.update(HOMEOPS_TOKEN="t", HOMEOPS_RESTART_ALLOW="web,homeops", HOMEOPS_AUDIT_LOG=_log)
import homeops  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.calls = []
        homeops.docker = self.docker
        homeops._restart_times.clear()
        open(_log, "w").close()

    def docker(self, method, path, timeout=60, host="local"):
        self.calls.append((method, path))
        if method == "POST":
            return 204, b""
        return 200, json.dumps({"Name": "/web", "Config": {"Image": "web:1", "Env": ["DB_PASSWORD=hunter2"], "Labels": {}},
                                "State": {"Status": "running"}, "HostConfig": {}, "Mounts": []}).encode()

    def results(self):
        with open(_log) as f:
            return [json.loads(line)["result"] for line in f]


class Restart(Base):
    def test_allowlisted_container_restarts_and_is_logged(self):
        self.assertEqual(homeops.restart("web", "hung"), {"restarted": "web"})
        self.assertEqual(self.calls[-1], ("POST", "/containers/web/restart?t=30"))
        self.assertEqual(self.results(), ["ok"])

    def test_others_are_refused_before_docker_is_called(self):
        for name in ("database", "homeops"):        # homeops is on the allowlist above and still refused
            with self.subTest(name=name), self.assertRaises(PermissionError):
                homeops.restart(name, "x")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.results(), ["refused", "refused"])

    def test_rate_limit(self):
        for _ in range(homeops.MAX_RESTARTS_PER_HOUR):
            homeops.restart("web", "x")
        with self.assertRaises(PermissionError):
            homeops.restart("web", "x")
        self.assertEqual(self.results()[-1], "rate-limited")


class Reads(Base):
    def test_inspect_never_returns_the_environment(self):
        self.assertNotIn("hunter2", json.dumps(homeops.inspect("web")))

    def test_only_allowlisted_files_are_readable(self):
        root = pathlib.Path(_tmp, "stacks", "app")
        root.mkdir(parents=True)
        (root / "compose.yaml").write_text("services: {}")
        (root / ".env").write_text("DB_PASSWORD=hunter2")
        outside = pathlib.Path(_tmp, "outside.txt")
        outside.write_text("secret")
        (root / "link.txt").symlink_to(outside)
        homeops.STACKS_ROOT = str(root.parent)
        homeops.FILE_ALLOW = {"app": ["compose.yaml", ".env", "link.txt"]}      # even if listed by mistake
        self.assertEqual([f["path"] for f in homeops.list_files("app")], ["app/compose.yaml"])
        for path in ("app/.env", "app/link.txt", "app/../outside.txt"):
            with self.subTest(path=path), self.assertRaises(PermissionError):
                homeops.read_file(path, 0)


if __name__ == "__main__":
    unittest.main()
