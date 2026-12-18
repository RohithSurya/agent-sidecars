"""Offline tests for gmailops' guards (run: python3 -B test_gmailops.py). Gmail, Google OAuth and bws are stubbed."""
import base64
import email
import email.policy
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request

_tmp = tempfile.mkdtemp()
_state, _config, _cache = (os.path.join(_tmp, d) for d in ("state", "config", "cache"))
for d in (_state, _config, os.path.join(_cache, "documents"), os.path.join(_state, "outbox"), os.path.join(_state, "attachments")):
    os.makedirs(d, exist_ok=True)
os.environ.update(HOMEOPS_TOKEN="t", TZ="America/New_York", GMAILOPS_STATE_DIR=_state, GMAILOPS_CONFIG=_config,
                  GMAILOPS_CACHE_ROOT=_cache, GMAILOPS_PHOTO_ROOT=os.path.join(_tmp, "img"))
import gmailops  # noqa: E402

ME = "owner@example.com"


def b64(s):
    return base64.urlsafe_b64encode(s.encode() if isinstance(s, str) else s).decode().rstrip("=")


def msg(mid, frm="Bank <alerts@bank.com>", subject="Payment due", labels=("INBOX", "UNREAD", "CATEGORY_UPDATES"),
        parts=None, extra_headers=()):
    headers = [{"name": "From", "value": frm}, {"name": "To", "value": f"Owner <{ME}>, Alex <alex@x.com>"},
               {"name": "Subject", "value": subject}, {"name": "Message-ID", "value": f"<{mid}@mail>"},
               {"name": "Authentication-Results", "value": "mx.google.com; dkim=pass header.i=@bank.com; spf=pass; dmarc=pass"},
               *extra_headers]
    payload = {"mimeType": "multipart/mixed", "headers": headers, "parts": parts or [
        {"partId": "0", "mimeType": "text/plain", "headers": [{"name": "Content-Type", "value": "text/plain; charset=utf-8"}],
         "body": {"data": b64("Your bill of $42 is due 10/25."), "size": 30}}]}
    return {"id": mid, "threadId": "t" + mid, "labelIds": list(labels), "snippet": "Your bill &amp; more",
            "internalDate": "1792000000000", "payload": payload}


class Fake:
    """A tiny Gmail + Google token endpoint: records every call."""

    def __init__(self):
        self.calls, self.msgs, self.drafts, self.history, self.history_404 = [], {}, {}, [], False
        self.refreshes = 0
        self.labels = [{"id": "INBOX", "name": "INBOX", "type": "system"}, {"id": "UNREAD", "name": "UNREAD", "type": "system"},
                       {"id": "TRASH", "name": "TRASH", "type": "system"}, {"id": "Label_1", "name": "Bills", "type": "user"}]

    def http(self, method, url, headers, data=None, timeout=60):
        if url == gmailops.TOKEN_URL:
            self.refreshes += 1
            return 200, json.dumps({"access_token": "at", "expires_in": 3600}).encode()
        u = urllib.parse.urlparse(url)
        path, q = u.path.split("/users/me", 1)[1], dict(urllib.parse.parse_qsl(u.query))
        body = json.loads(data) if data else None
        self.calls.append((method, path, q, body))

        def ok(x):
            return 200, json.dumps(x).encode()
        if path == "/profile":
            return ok({"emailAddress": ME, "historyId": "100", "messagesTotal": 5, "threadsTotal": 4})
        if path == "/messages" and method == "GET":
            return ok({"messages": [{"id": i} for i in self.msgs], "resultSizeEstimate": len(self.msgs)})
        if path.startswith("/messages/") and path.endswith("/modify"):
            return ok({"labelIds": body["addLabelIds"]})
        if "/attachments/" in path:
            return ok({"data": b64(b"%PDF-1.4 fake")})
        if path.startswith("/messages/"):
            mid = path.split("/")[2]
            return ok(self.msgs[mid]) if mid in self.msgs else (404, b'{"error":{"message":"Not Found"}}')
        if path.startswith("/threads/"):
            return ok({})
        if path == "/history":
            if self.history_404:
                return 404, b'{"error":{"message":"Requested entity was not found."}}'
            return ok({"historyId": "200", "history": [{"messagesAdded": [{"message": {"id": i}}]} for i in self.history]})
        if path == "/labels" and method == "GET":
            return ok({"labels": self.labels})
        if path == "/labels":
            return ok({"id": "Label_2", "name": body["name"]})
        if path == "/drafts" and method == "POST":
            did = f"r{len(self.drafts) + 1:06d}"
            self.drafts[did] = body["message"]
            return ok({"id": did, "message": {"id": "m" + did, "threadId": body["message"].get("threadId", "tnew")}})
        if path.startswith("/drafts/") and method == "PUT":
            did = path.split("/")[2]
            self.drafts[did] = body["message"]
            return ok({"id": did, "message": {"id": "m" + did, "threadId": "tnew"}})
        if path == "/drafts/send":
            return ok({"id": "sent1", "threadId": "tnew"})
        if path.startswith("/drafts/"):
            did = path.split("/")[2]
            if did not in self.drafts:
                return 404, b'{"error":{"message":"Not Found"}}'
            return ok({"id": did, "message": msg("m" + did, frm=ME, subject="draft", labels=("DRAFT",))})
        if path == "/drafts":
            return ok({"drafts": [{"id": d} for d in self.drafts]})
        return 404, b'{"error":{"message":"unexpected"}}'

    def raw(self, did):
        return email.message_from_bytes(base64.urlsafe_b64decode(self.drafts[did]["raw"]), policy=email.policy.default)


class Base(unittest.TestCase):
    def setUp(self):
        self.f = Fake()
        gmailops._http, gmailops.client = self.f.http, lambda: ("cid", "secret")
        gmailops._access.update(token=None, until=0.0)
        gmailops._profile.clear()
        for dq in (gmailops._writes, gmailops._sends, gmailops._sends_day):
            dq.clear()
        for name in ("state.json", "drafts.json", "seen.jsonl", "actions.jsonl"):
            try:
                os.remove(os.path.join(_state, name))
            except OSError:
                pass
        with open(os.path.join(_config, "token.json"), "w") as fh:
            json.dump({"refresh_token": "rt", "obtained_at": 1}, fh)

    def audit(self):
        with open(os.path.join(_state, "actions.jsonl")) as fh:
            return [json.loads(x) for x in fh]


class Auth(Base):
    def test_no_token_means_needs_auth(self):
        os.remove(os.path.join(_config, "token.json"))
        with self.assertRaises(gmailops.NeedsAuth):
            gmailops.profile()

    def test_access_token_cached(self):
        gmailops.gmail("GET", "/labels")
        gmailops.gmail("GET", "/labels")
        self.assertEqual(self.f.refreshes, 1)

    def test_auth_url_has_only_gmail_modify(self):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(gmailops.auth_url()).query))
        self.assertEqual(q["scope"], "https://www.googleapis.com/auth/gmail.modify")
        self.assertEqual(q["access_type"], "offline")


class Reads(Base):
    def test_full_parses_text_and_attachments(self):
        self.f.msgs["msg00a1"] = msg("msg00a1", parts=[
            {"partId": "0", "mimeType": "multipart/alternative", "parts": [
                {"partId": "0.1", "mimeType": "text/html", "headers": [],
                 "body": {"data": b64('<p>Hello <b>there</b></p><script>x()</script><a href="https://pay.example/x">pay</a>')}}]},
            {"partId": "1", "mimeType": "application/pdf", "filename": "bill.pdf", "body": {"attachmentId": "AT1", "size": 2048}}])
        m = gmailops.message("msg00a1")
        self.assertEqual(m["body"], "Hello there\npay")
        self.assertEqual(m["links"], ["https://pay.example/x"])
        self.assertEqual(m["attachments"], [{"name": "bill.pdf", "type": "application/pdf", "size": 2048}])
        self.assertEqual(m["auth"], "dkim=pass spf=pass dmarc=pass")
        self.assertEqual(m["snippet"], "Your bill & more")

    def test_attachment_saved_under_state(self):
        self.f.msgs["msg00a1"] = msg("msg00a1", parts=[{"partId": "1", "mimeType": "application/pdf", "filename": "../../etc/bill.pdf",
                                              "body": {"attachmentId": "AT1", "size": 10}}])
        out = gmailops.attachment({"id": "msg00a1", "name": ""})
        self.assertEqual(out["path"], "/opt/data/gmailops/attachments/msg00a1/bill.pdf")
        self.assertTrue(os.path.isfile(os.path.join(_state, "attachments", "msg00a1", "bill.pdf")))

    def test_bad_ids_refused(self):
        for bad in ("../profile", "a b", ""):
            with self.assertRaises(ValueError):
                gmailops.message(bad)


class Drafts(Base):
    def test_draft_mime_and_registry(self):
        out = gmailops.draft({"to": ["Alex <alex@x.com>"], "subject": "Hi", "body": "Line 1\nLine 2"}, "test")
        m = self.f.raw(out["draft"])
        self.assertEqual(m["From"], ME)
        self.assertEqual(m["To"], "Alex <alex@x.com>")
        self.assertIsNone(m["Cc"])
        self.assertIn("Line 2", m.get_body(("plain",)).get_content())
        self.assertIn("Subject: Hi", out["preview"])
        self.assertIn(out["draft"], json.load(open(os.path.join(_state, "drafts.json"))))
        self.assertEqual(self.audit()[-1]["body"], "Line 1\nLine 2")

    def test_reply_all_threads_and_drops_self(self):
        self.f.msgs["msg00o1"] = msg("msg00o1", frm="Alex <alex@x.com>", subject="Dinner?",
                                extra_headers=[{"name": "Cc", "value": f"Sam <sam@y.com>, {ME}"}])
        out = gmailops.draft({"reply_to": "msg00o1", "reply_all": True, "body": "Yes"}, "reply")
        m = self.f.raw(out["draft"])
        self.assertEqual(m["To"], "Alex <alex@x.com>")
        self.assertEqual(m["Cc"], "Sam <sam@y.com>")      # Alex already in To, Owner himself dropped
        self.assertEqual(m["Subject"], "Re: Dinner?")
        self.assertEqual(m["In-Reply-To"], "<msg00o1@mail>")
        self.assertEqual(self.f.drafts[out["draft"]]["threadId"], "tmsg00o1")

    def test_validation(self):
        for body in ({"to": ["not-an-address"], "subject": "s", "body": "b"},
                     {"to": ["a@b.com"], "subject": "", "body": "b"},
                     {"to": [], "subject": "s", "body": "b"},
                     {"to": ["a@b.com"], "subject": "s", "body": "  "}):
            with self.assertRaises(ValueError):
                gmailops.draft(body, "x")

    def test_attachment_roots(self):
        good = os.path.join(_cache, "documents", "doc_ab12_receipt.jpg")
        with open(good, "wb") as fh:
            fh.write(b"jpg")
        out = gmailops.draft({"to": ["a@b.com"], "subject": "s", "body": "b",
                              "attach": ["/opt/data/cache/documents/doc_ab12_receipt.jpg"]}, "x")
        att = list(self.f.raw(out["draft"]).iter_attachments())
        self.assertEqual(att[0].get_filename(), "receipt.jpg")
        for bad in ("/opt/data/.env", "/opt/data/cache/../.env", "/opt/data/cache/documents/missing.pdf", "/etc/passwd"):
            with self.assertRaises(PermissionError):
                gmailops.draft({"to": ["a@b.com"], "subject": "s", "body": "b", "attach": [bad]}, "x")

    def test_replace_only_own_and_keeps_old(self):
        self.f.drafts["r999999"] = {"raw": ""}
        with self.assertRaises(PermissionError):
            gmailops.draft({"to": ["a@b.com"], "subject": "s", "body": "b", "replace": "r999999"}, "x")
        d = gmailops.draft({"to": ["a@b.com"], "subject": "s", "body": "v1"}, "x")["draft"]
        gmailops.draft({"to": ["a@b.com"], "subject": "s", "body": "v2", "replace": d}, "x")
        self.assertIn("replaced", self.audit()[-1])


class Send(Base):
    def test_only_hermes_drafts(self):
        self.f.drafts["r999999"] = {"raw": ""}
        with self.assertRaises(PermissionError):
            gmailops.send({"draft": "r999999"}, "x")
        self.assertFalse(any(c[1] == "/drafts/send" for c in self.f.calls))

    def test_send_logs_copy_and_rate_limits(self):
        d = gmailops.draft({"to": ["a@b.com"], "subject": "s", "body": "b"}, "x")["draft"]
        out = gmailops.send({"draft": d}, "Owner said yes")
        self.assertEqual(out["id"], "sent1")
        self.assertIn("sent_copy", self.audit()[-1])
        for _ in range(gmailops.MAX_SENDS_PER_HOUR - 1):
            gmailops.send({"draft": d}, "again")
        with self.assertRaises(PermissionError):
            gmailops.send({"draft": d}, "one too many")
        self.assertEqual(len(gmailops._sends_day), gmailops.MAX_SENDS_PER_HOUR)   # the refused one isn't counted


class Labels(Base):
    def test_no_trash_or_spam(self):
        self.f.msgs["msg00a1"] = msg("msg00a1")
        with self.assertRaises(PermissionError):
            gmailops.label({"id": "msg00a1", "add": ["TRASH"]}, "x")
        out = gmailops.label({"id": "msg00a1", "add": ["bills"], "remove": ["UNREAD"]}, "x")
        self.assertEqual(out["added"], ["Label_1"])
        with self.assertRaises(LookupError):
            gmailops.label({"id": "msg00a1", "add": ["Nope"]}, "x")


class AlertFeed(Base):
    def test_first_run_sets_cursor_only(self):
        out = gmailops.new()
        self.assertTrue(out["first_run"])
        self.assertEqual(json.load(open(os.path.join(_state, "state.json")))["history_id"], "100")

    def test_filters_and_dedupes(self):
        gmailops.new()
        self.f.msgs.update({
            "msg00a1": msg("msg00a1"),
            "msg00p1": msg("msg00p1", labels=("INBOX", "CATEGORY_PROMOTIONS")),
            "msg00s1": msg("msg00s1", frm=f"Me <{ME}>"),
            "msg00x1": msg("msg00x1", labels=("CATEGORY_UPDATES",)),       # already archived by a filter
        })
        self.f.history = ["msg00a1", "msg00p1", "msg00s1", "msg00x1", "gone"]
        out = gmailops.new()
        self.assertEqual([m["id"] for m in out["messages"]], ["msg00a1"])
        self.assertEqual(out["messages"][0]["auth"], "dkim=pass spf=pass dmarc=pass")
        self.assertEqual(json.load(open(os.path.join(_state, "state.json")))["history_id"], "200")
        self.assertEqual(gmailops.new()["messages"], [])          # same history again: not re-alerted

    def test_expired_cursor_falls_back(self):
        gmailops.new()
        self.f.history_404 = True
        self.f.msgs["msg00a1"] = msg("msg00a1")
        out = gmailops.new()
        self.assertTrue(out["expired_cursor"])
        self.assertEqual([m["id"] for m in out["messages"]], ["msg00a1"])


class Server(Base):
    @classmethod
    def setUpClass(cls):
        cls.srv = gmailops.http.server.ThreadingHTTPServer(("127.0.0.1", 0), gmailops.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def req(self, method, path, body=None, token="t"):
        r = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_port}{path}", method=method,
                                   data=json.dumps(body).encode() if body is not None else None,
                                   headers={"X-Homeops-Token": token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, json.load(resp)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def test_token_reason_and_verbs(self):
        self.assertEqual(self.req("GET", "/health", token="bad")[0], 401)
        self.assertEqual(self.req("GET", "/health")[0], 200)
        code, out = self.req("POST", "/send", {"draft": "r000001"})
        self.assertEqual((code, out["error"]), (400, "writes need a reason"))
        self.assertEqual(self.req("POST", "/delete", {"id": "msg00a1", "reason": "x"})[0], 403)
        self.assertEqual(self.req("GET", "/settings/forwardingAddresses")[0], 403)


if __name__ == "__main__":
    unittest.main(verbosity=1)
