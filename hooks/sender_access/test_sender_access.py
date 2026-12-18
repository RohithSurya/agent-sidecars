"""Offline tests for the access hook (run: python3 -B test_sender_access.py). Hermes Agent is stubbed."""
import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest

_tmp = tempfile.mkdtemp()
os.environ.update(SENDER_ACCESS_OWNER="telegram:1", SENDER_ACCESS_GUESTS=json.dumps({"telegram:2": ["web"]}),
                  SENDER_ACCESS_DEFAULT="todo", SENDER_ACCESS_LOG=os.path.join(_tmp, "log", "decisions.jsonl"))


class Var:
    def __init__(self):
        self.value = None

    def get(self):
        return self.value


UNSET = object()
sc = types.ModuleType("gateway.session_context")
sc._UNSET, sc.engaged = UNSET, True
sc._SESSION_PLATFORM, sc._SESSION_USER_ID, sc._CRON_SESSION, sc._SESSION_SOURCE = Var(), Var(), Var(), Var()
sc.session_context_engaged = lambda: sc.engaged
gateway = types.ModuleType("gateway")
gateway.session_context = sc
registry = types.ModuleType("tools.registry")
TOOLSETS = {"terminal": "terminal", "web_search": "web", "todo_add": "todo", "memory_save": "memory"}
registry.registry = types.SimpleNamespace(get_toolset_for_tool=TOOLSETS.get)
sys.modules.update({"gateway": gateway, "gateway.session_context": sc, "tools": types.ModuleType("tools"),
                    "tools.registry": registry})
_spec = importlib.util.spec_from_file_location("sender_access", os.path.join(os.path.dirname(os.path.abspath(__file__)), "__init__.py"))
hook = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hook)


class Access(unittest.TestCase):
    def call(self, tool, platform=UNSET, user=UNSET, cron=UNSET, source=UNSET, args=None, engaged=True):
        sc.engaged = engaged
        sc._SESSION_PLATFORM.value, sc._SESSION_USER_ID.value = platform, user
        sc._CRON_SESSION.value, sc._SESSION_SOURCE.value = cron, source
        return hook._pre_tool_call(tool, args)

    def test_owner_gets_everything(self):
        self.assertIsNone(self.call("terminal", "telegram", "1"))

    def test_guest_gets_only_the_listed_toolsets(self):
        self.assertIsNone(self.call("web_search", "telegram", "2"))
        self.assertEqual(self.call("terminal", "telegram", "2")["action"], "block")
        self.assertEqual(self.call("todo_add", "telegram", "2")["action"], "block")     # the default isn't added

    def test_stranger_gets_the_default_only(self):
        self.assertIsNone(self.call("todo_add", "telegram", "3"))
        self.assertEqual(self.call("web_search", "telegram", "3")["action"], "block")

    def test_same_id_on_another_platform_is_not_the_owner(self):
        self.assertEqual(self.call("terminal", "signal", "1")["action"], "block")

    def test_missing_user_id_and_unknown_tool_are_blocked(self):
        self.assertEqual(self.call("terminal", "telegram", "")["action"], "block")
        self.assertEqual(self.call("no_such_tool", "telegram", "3")["action"], "block")

    def test_an_unset_owner_matches_nobody(self):
        owner, hook.OWNER = hook.OWNER, ""
        self.addCleanup(setattr, hook, "OWNER", owner)
        for platform, user in (("", ""), ("telegram", ""), ("telegram", "1")):
            with self.subTest(platform=platform, user=user):
                self.assertEqual(self.call("terminal", platform, user)["action"], "block")

    def test_background_threads_get_memory_only(self):
        self.assertIsNone(self.call("memory_save"))
        self.assertEqual(self.call("terminal")["action"], "block")
        self.assertIsNone(self.call("terminal", engaged=False))                         # a local process

    def test_a_scheduled_job_cannot_send_mail(self):
        self.assertIsNone(self.call("terminal", "", "", "1", args={"command": "mail search x"}))
        for args in ({"command": "mail send r1 --reason x"}, {"argv": ["mail", "send", "r1"]}):
            with self.subTest(args=args):
                self.assertEqual(self.call("terminal", "", "", "1", args=args)["action"], "block")

    def test_an_error_blocks(self):
        real, hook._toolset = hook._toolset, lambda name: 1 / 0
        self.addCleanup(setattr, hook, "_toolset", real)
        self.assertIn("access check failed", self.call("terminal", "telegram", "1")["message"])


if __name__ == "__main__":
    unittest.main()
