"""sender_access: per-sender tool access, checked before every tool call.

Hermes Agent grants tools per platform, not per person, so a second phone number on the same platform
would get the owner's whole toolset. This plugin's ``pre_tool_call`` hook reads the sender the gateway
bound for the turn (``gateway.session_context``) and vetoes tools by sender:

  * the owner                                    -> everything
  * a guest listed in SENDER_ACCESS_GUESTS       -> that guest's toolsets only
  * any other chat sender                        -> SENDER_ACCESS_DEFAULT (nothing unless set)
  * cron jobs, local surfaces (cli, tui ...) and a local process with no chat session -> everything
  * Hermes' own background threads               -> memory + skills only
  * anything else, or any error                  -> blocked (fail closed)

Commands matching CHAT_ONLY are also blocked in scheduled jobs: they need the owner's yes in chat, and
a scheduled job can't get one.

  SENDER_ACCESS_OWNER   = "telegram:1000001"
  SENDER_ACCESS_GUESTS  = '{"telegram:1000002": ["web", "vision", "todo"]}'
  SENDER_ACCESS_DEFAULT = "todo"
"""
from __future__ import annotations

import json
import logging
import os
import re
import time

logger = logging.getLogger(__name__)

OWNER = os.environ.get("SENDER_ACCESS_OWNER", "").strip()
GUESTS = {k: frozenset(v) for k, v in json.loads(os.environ.get("SENDER_ACCESS_GUESTS") or "{}").items()}
DEFAULT = frozenset(x.strip() for x in os.environ.get("SENDER_ACCESS_DEFAULT", "").split(",") if x.strip())
LOG = os.environ.get("SENDER_ACCESS_LOG", "/opt/data/sender-access/decisions.jsonl")
BACKGROUND_TOOLSETS = frozenset({"memory", "skills"})
LOCAL_SURFACES = frozenset({"cli", "tui", "desktop", "local"})
# Tool-search bridges only list names the session already has in scope. tool_call is unwrapped before
# hooks run, so this hook sees the real tool, not "tool_call".
BRIDGES = frozenset({"tool_search", "tool_describe"})
# `mail send ...` in a shell line or an argv list.
CHAT_ONLY = re.compile(r"""\bmail\b["',\s]+send\b""")


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        if value and all(isinstance(v, str) for v in value):
            yield " ".join(value)       # an argv list is one command, so match it as one
        for v in value:
            yield from _strings(v)


def _raw(var):
    from gateway.session_context import _UNSET
    value = var.get()
    return None if value is _UNSET else str(value or "").strip()


def _identity():
    """(platform, user_id, cron, source); each is None when nothing is bound in this task.
    The raw ContextVars are read on purpose: a fallback to os.environ would hide the difference
    between "cron bound an empty platform" and "no session in this thread"."""
    from gateway import session_context as sc
    return (_raw(sc._SESSION_PLATFORM), _raw(sc._SESSION_USER_ID), _raw(sc._CRON_SESSION),
            _raw(sc._SESSION_SOURCE))


def _toolset(tool_name: str) -> str:
    from tools.registry import registry
    return registry.get_toolset_for_tool(tool_name) or ""


def _log(entry: dict) -> None:
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **entry}) + "\n")
    except OSError:
        logger.warning("sender_access: could not write %s", LOG)


def _decide(tool_name: str, args=None):
    """None to allow, else the block message."""
    platform, user, cron, source = _identity()
    toolset = _toolset(tool_name)
    who = {"tool": tool_name, "toolset": toolset, "platform": platform, "user": user, "cron": cron, "source": source}

    if platform is None:  # no chat session bound in this thread
        from gateway.session_context import session_context_engaged
        if (source or "").lower() in LOCAL_SURFACES or not session_context_engaged():
            return None
        if toolset in BACKGROUND_TOOLSETS:
            _log({"decision": "allow-background", **who})
            return None
        _log({"decision": "block-background", **who})
        return "Blocked: tool call outside any session."
    if cron == "1" and any(CHAT_ONLY.search(s) for s in _strings(args)):
        _log({"decision": "block-cron", **who})
        return "Blocked: this needs the owner's yes in chat, never a scheduled job."
    if cron == "1" or (platform == "" and (source or "").lower() in LOCAL_SURFACES):
        return None
    sender = f"{platform}:{user}" if platform and user else None  # no user id never matches anyone
    if (sender and sender == OWNER) or tool_name in BRIDGES:
        return None
    if toolset and toolset in GUESTS.get(sender, DEFAULT):
        return None
    _log({"decision": "block", **who})
    return "That isn't available from this account."


def _pre_tool_call(tool_name: str = "", args=None, **_kwargs):
    try:
        message = _decide(tool_name, args)
    except Exception:  # never fail open on a bug
        logger.exception("sender_access: decision failed for %s", tool_name)
        _log({"decision": "block-error", "tool": tool_name})
        message = "Blocked: access check failed."
    return None if message is None else {"action": "block", "message": message}


def register(ctx) -> None:
    ctx.register_hook("pre_tool_call", _pre_tool_call)
