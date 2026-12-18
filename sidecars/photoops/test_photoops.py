"""Offline tests for photoops' guards (run: python3 -B test_photoops.py). Immich and bws are stubbed."""
import json
import os
import tempfile
import unittest

_tmp = tempfile.mkdtemp()
_cache = os.path.join(_tmp, "cache")
os.makedirs(os.path.join(_cache, "documents"))
os.environ.update(HOMEOPS_TOKEN="t", TZ="America/New_York", PHOTOOPS_STATE_DIR=_tmp, PHOTOOPS_UPLOAD_ROOT=_cache,
                  PHOTOOPS_PUBLIC_URL="https://immich.example")
import photoops  # noqa: E402

A, B = "a" * 8 + "-aaaa-aaaa-aaaa-" + "a" * 12, "b" * 8 + "-bbbb-bbbb-bbbb-" + "b" * 12
ALBUM = "c" * 8 + "-cccc-cccc-cccc-" + "c" * 12


class Fake:
    """A tiny Immich: records every call; the key can be rotated."""

    def __init__(self):
        self.calls, self.key, self.vault_reads = [], "k1", 0
        self.albums = [{"id": ALBUM, "albumName": "Bills", "assetCount": 1}]

    def vault(self):
        self.vault_reads += 1
        return self.key

    def http(self, method, url, headers, data=None, timeout=120):
        path = url.split("/api", 1)[1]
        if headers.get("x-api-key") != self.key:
            return 401, b'{"message": "Invalid API key"}', "application/json"
        body = json.loads(data) if data and headers.get("Content-Type") == "application/json" else data
        self.calls.append((method, path, body))
        if path.startswith("/search/"):
            out = {"assets": {"items": [{"id": A, "localDateTime": "2026-10-04T20:11:29.000Z", "originalFileName": "IMG_1.HEIC",
                                         "type": "IMAGE", "width": 3024, "height": 4032,
                                         "exifInfo": {"city": "Springfield", "state": "Illinois"}}], "nextPage": None}}
        elif path.startswith("/albums") and method == "GET":
            out = self.albums
        elif path == "/albums":
            out = {"id": "d" * 8 + "-dddd-dddd-dddd-" + "d" * 12, "albumName": body["albumName"]}
        elif path.endswith("/assets") and method == "PUT":
            out = [{"id": i, "success": True} for i in body["ids"]]
        elif path == "/shared-links":
            out = {"id": "s1", "key": "KEY123"}
        elif path == "/assets" and method == "POST":
            out = {"id": B, "status": "duplicate"}
        elif path.startswith("/people"):
            out = {"people": [{"id": "p1", "name": "Sam"}, {"id": "p2", "name": ""}], "hasNextPage": False}
        else:
            out = {}
        return 200, json.dumps(out).encode(), "application/json"


class Base(unittest.TestCase):
    def setUp(self):
        self.f = Fake()
        photoops._http, photoops.vault_key = self.f.http, self.f.vault
        photoops._key.update(value=None, at=0.0)
        photoops._writes.clear()
        open(photoops.AUDIT_LOG, "w").close()

    def audit(self):
        with open(photoops.AUDIT_LOG) as f:
            return [json.loads(line) for line in f]


class Key(Base):
    def test_key_is_cached_and_refetched_after_rotation(self):
        photoops.immich("GET", "/albums")
        photoops.immich("GET", "/albums")
        self.assertEqual(self.f.vault_reads, 1)
        self.f.key = "k2"                                   # rotated in the vault
        photoops.immich("GET", "/albums")
        self.assertEqual(self.f.vault_reads, 2)

    def test_a_dead_key_is_reported_not_retried_forever(self):
        self.f.vault = lambda: "wrong"
        photoops.vault_key = self.f.vault
        with self.assertRaises(photoops.Upstream) as e:
            photoops.immich("GET", "/albums")
        self.assertEqual(e.exception.status, 401)


class Search(Base):
    def test_text_goes_to_smart_search_with_local_day_bounds(self):
        out = photoops.search({"text": "receipt", "ocr": "bj's", "from": "2026-10-01", "to": "2026-10-04", "limit": 500})
        method, path, dto = self.f.calls[-1]
        self.assertEqual(path, "/search/smart")
        self.assertEqual((dto["query"], dto["ocr"], dto["size"]), ("receipt", "bj's", 100))
        self.assertEqual(dto["takenAfter"], "2026-10-01T00:00:00-04:00")
        self.assertEqual(dto["takenBefore"], "2026-10-05T00:00:00-04:00")      # `to` is inclusive
        self.assertEqual(out["assets"][0]["place"], "Springfield, Illinois")

    def test_no_text_is_a_metadata_search_newest_first(self):
        photoops.search({"ocr": "costco", "album": "bills", "person": "sam"})
        _, path, dto = self.f.calls[-1]
        self.assertEqual((path, dto["order"], dto["albumIds"], dto["personIds"]), ("/search/metadata", "desc", [ALBUM], ["p1"]))

    def test_bad_input(self):
        for body in ({"from": "10/01/2026"}, {"type": "audio"}, {"album": "nope"}, {"person": "nobody"}):
            with self.assertRaises((ValueError, LookupError)):
                photoops.search(body)


class Rows(unittest.TestCase):
    @staticmethod
    def box(text, x, y, w, h=0.02, tilt=0.0):
        return {"text": text, "textScore": 0.95, "isVisible": True,
                "x1": x, "y1": y, "x2": x + w, "y2": y + tilt * w, "x3": x + w, "y3": y + h + tilt * w, "x4": x, "y4": y + h}

    def test_three_columns_become_rows_even_when_tilted(self):
        boxes = []
        for i, (code, name, price) in enumerate([("111", "MILK", "3.99 N"), ("222", "RICE 20LB", "19.98 N"), ("333", "SOAP", "7.49 T")]):
            y = 0.30 + i * 0.03                      # each row climbs 0.012 from left to right
            boxes += [self.box(code + "00000000", 0.10, y, 0.15, tilt=-0.03), self.box(name, 0.35, y - 0.0075, 0.12, tilt=-0.03),
                      self.box(price, 0.62, y - 0.0156, 0.10, tilt=-0.03)]
        rows = photoops.ocr_rows(boxes[::-1])
        self.assertEqual([r["cells"] for r in rows], [["11100000000", "MILK", "3.99 N"], ["22200000000", "RICE 20LB", "19.98 N"],
                                                      ["33300000000", "SOAP", "7.49 T"]])

    def test_a_row_with_a_missing_price_does_not_steal_its_neighbours(self):
        b = [self.box("11100000000", 0.10, 0.30, 0.15), self.box("MILK", 0.35, 0.30, 0.1), self.box("3.99 N", 0.62, 0.30, 0.1),
             self.box("22200000000", 0.10, 0.325, 0.15), self.box("RICE", 0.35, 0.325, 0.1)]
        self.assertEqual([r["cells"] for r in photoops.ocr_rows(b)], [["11100000000", "MILK", "3.99 N"], ["22200000000", "RICE"]])

    def test_text_area(self):
        b = [self.box("a", 0.3, 0.2, 0.1), self.box("b", 0.5, 0.5, 0.1), self.box("c", 0.4, 0.8, 0.1)]
        left, top, right, bottom = photoops.text_bbox(b)
        self.assertTrue(0.25 < left < 0.3 and 0.15 < top < 0.2 and 0.6 < right < 0.65 and 0.82 < bottom < 0.9)
        self.assertIsNone(photoops.text_bbox(b[:2]))        # too little text: use the whole photo

    def test_bands_cover_the_crop_and_overlap(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow not installed here")
        bands = photoops.make_bands(Image.new("RGB", (3024, 4032)), (0.2, 0.25, 0.7, 1.0))
        self.assertTrue(all(b.size == (1512, 1100) for b in bands))
        self.assertEqual(len(bands), 4)                     # 1512x3024 crop, 1100 px strips, 160 px overlap
        small = photoops.make_bands(Image.new("RGB", (1440, 1920)), (0.4, 0.2, 0.6, 0.6))
        self.assertEqual(small[0].size[0], 576)             # 288 px wide text is enlarged 2x, no more


class Writes(Base):
    def test_share_is_public_so_it_expires_and_hides_metadata(self):
        out = photoops.share({"ids": [A, B], "days": 7}, "send the bill to Alex")
        dto = self.f.calls[-1][2]
        self.assertEqual(out["url"], "https://immich.example/share/KEY123")
        self.assertEqual((dto["type"], dto["assetIds"], dto["showMetadata"], dto["allowUpload"]), ("INDIVIDUAL", [A, B], False, False))
        self.assertRegex(dto["expiresAt"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.000Z$")
        self.assertRegex(out["expires"], r"^\d{4}-\d\d-\d\d \d\d:\d\d$")         # local time, for the reply
        for days in (0, 91):
            with self.assertRaises(ValueError):
                photoops.share({"ids": [A], "days": days}, "x")
        self.assertEqual([(a["action"], a["ok"]) for a in self.audit()], [("share", True)])

    def test_ids_must_be_full_uuids(self):
        for ids in (None, [], ["d0d8cc5b"], [A, "../x"], "x"):
            with self.assertRaises(ValueError):
                photoops.share({"ids": ids}, "x")

    def test_album_create_refuses_a_second_album_of_the_same_name(self):
        with self.assertRaises(ValueError):
            photoops.album_create({"name": "bills"}, "x")
        self.assertEqual(photoops.album_create({"name": "Trips", "ids": [A]}, "x")["album"], "Trips")
        self.assertEqual(photoops.album_add({"album": "Bills", "ids": [A, B]}, "x")["added"], 2)

    def test_upload_only_from_hermes_cache(self):
        good = os.path.join(_cache, "documents", "doc_ab12_receipt.heic")
        with open(good, "wb") as f:
            f.write(b"x" * 10)
        with open(os.path.join(_cache, "notes.json"), "w") as f:
            f.write("{}")
        os.symlink("/etc/hostname", os.path.join(_cache, "documents", "link.jpg"))
        out = photoops.upload({"path": "/opt/data/cache/documents/doc_ab12_receipt.heic", "album": "Bills"}, "bill from chat")
        self.assertEqual((out["status"], out["album"], out["link"]), ("duplicate", "Bills", f"https://immich.example/photos/{B}"))
        sent = next(c[2] for c in self.f.calls if c[1] == "/assets")
        self.assertIn(b'filename="receipt.heic"', sent)      # Hermes' cache prefix is dropped
        for path in ("/opt/data/.env", "/opt/data/cache/../.env", "/opt/data/cache/notes.json",
                     "/opt/data/cache/documents/link.jpg", "/opt/data/cache/documents/missing.jpg", "/etc/passwd"):
            with self.assertRaises((PermissionError, ValueError)):
                photoops.upload({"path": path}, "x")

    def test_write_budget(self):
        photoops._writes.extend([photoops.time.time()] * photoops.MAX_WRITES_PER_HOUR)
        with self.assertRaises(PermissionError):
            photoops.share({"ids": [A]}, "x")

    def test_nothing_deletes(self):
        photoops.share({"ids": [A]}, "x")
        photoops.album_add({"album": "Bills", "ids": [A]}, "x")
        self.assertFalse([c for c in self.f.calls if c[0] in ("DELETE", "PATCH")])
        self.assertEqual(sorted(photoops.WRITES), ["album", "album-add", "share", "upload"])


if __name__ == "__main__":
    unittest.main()
