"""Offline tests for haops' guards (run: python3 -B test_haops.py). Home Assistant and bws are stubbed."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

_tmp = tempfile.mkdtemp()
os.environ.update(HOMEOPS_TOKEN="t", TZ="America/New_York", HAOPS_STATE_DIR=_tmp)
import haops  # noqa: E402


def light(eid, st="on", **a):
    base = {"friendly_name": eid, "supported_color_modes": ["color_temp", "hs", "xy"]}
    if st == "on":
        base.update(brightness=128, color_mode="color_temp", color_temp_kelvin=2700)
    base.update(a)
    return {"entity_id": eid, "state": st, "attributes": base, "last_changed": "2026-10-20T10:00:00+00:00"}


class Fake:
    def __init__(self):
        self.calls, self.key = [], "k1"
        self.unit = "°F"
        self.climate_ignores = False
        self.st = {s["entity_id"]: s for s in [
            light("light.bedroom_bedroom_light"),
            light("light.bedside_lamp", "off"),
            light("light.living_room_living_room_light", "on", color_mode="hs", hs_color=[30, 80]),
            {"entity_id": "switch.bedroom_fan_plug", "state": "off", "attributes": {}},
            {"entity_id": "switch.bedroom_charging", "state": "on", "attributes": {}},
            {"entity_id": "switch.zigbee2mqtt_bridge_permit_join", "state": "off", "attributes": {}},
            {"entity_id": "climate.thermostat", "state": "heat",
             "attributes": {"hvac_modes": ["off", "heat", "cool", "heat_cool"], "temperature": 70, "current_temperature": 69}},
            {"entity_id": "media_player.main_bedroom", "state": "idle",
             "attributes": {"volume_level": 0.3, "entity_picture": "/api/media_player_proxy/x?token=SECRET"}},
            {"entity_id": "media_player.chrome_3", "state": "idle", "attributes": {}},
            {"entity_id": "media_player.main_bedroom_2", "state": "idle", "attributes": {}},
            {"entity_id": "media_player.hallway", "state": "unavailable", "attributes": {}},
            {"entity_id": "media_player.soundbar_desktop_2", "state": "idle", "attributes": {}},
            {"entity_id": "person.owner", "state": "home", "attributes": {"latitude": 10.0, "longitude": 20.0, "friendly_name": "Owner"}},
            {"entity_id": "script.all_lights_off", "state": "off", "attributes": {}},
            {"entity_id": "script.lights_on", "state": "off", "attributes": {}},
            {"entity_id": "script.vacuum_clean_rooms", "state": "off", "attributes": {}},
            {"entity_id": "select.vacuum_cleaning_mode", "state": "vacuum", "attributes": {"options": ["vacuum", "mop", "vac_and_mop"]}},
            {"entity_id": "automation.coming_home", "state": "on", "attributes": {}},
        ]}
        self.areas = {"Bedroom": ["light.bedroom_bedroom_light", "light.bedside_lamp", "switch.bedroom_fan_plug"],
                      "Living Room": ["light.living_room_living_room_light", "climate.thermostat"]}

    def vault(self):
        return self.key

    def ws(self, cmds):
        """Registry lists the way HA's WebSocket returns them: the bedroom lamp's area comes from its device."""
        areas = [{"area_id": a.lower().replace(" ", "_"), "name": a} for a in self.areas]
        devices = [{"id": "dev_lamp", "area_id": "bedroom"}]
        ents = []
        for a, es in self.areas.items():
            for e in es:
                if e == "light.bedside_lamp":
                    ents.append({"ei": e, "di": "dev_lamp"})
                else:
                    ents.append({"ei": e, "ai": a.lower().replace(" ", "_")})
        ents.append({"ei": "light.no_area", "di": "dev_unknown"})
        return {"config/area_registry/list": areas, "config/device_registry/list": devices,
                "config/entity_registry/list_for_display": {"entities": ents}}

    def apply_climate(self, path, body):
        """Like a real thermostat: a single target is dropped in auto, a range is dropped outside it."""
        s = self.st[body["entity_id"][0]]
        s["state"] = body.get("hvac_mode", s["state"])
        if path.endswith("set_temperature"):
            keys = ("target_temp_low", "target_temp_high") if s["state"] == "heat_cool" else ("temperature",)
            s["attributes"].update({k: body[k] for k in keys if k in body})

    def http(self, method, url, headers, data=None, timeout=30):
        if headers.get("Authorization") != "Bearer " + self.key:
            return 401, b'{"message":"Invalid"}'
        path = url.split("/api", 1)[1]
        body = json.loads(data) if data else None

        def ok(x):
            return 200, (x if isinstance(x, bytes) else json.dumps(x).encode())
        if path == "/states":
            return ok(list(self.st.values()))
        if path.startswith("/states/"):
            eid = path.split("/")[2]
            return ok(self.st[eid]) if eid in self.st else (404, b'{"message":"Entity not found."}')
        if path == "/config":
            return ok({"version": "2026.10.2", "unit_system": {"temperature": self.unit}, "time_zone": "America/New_York"})
        if path.startswith("/services/"):
            self.calls.append((path, body))
            if path.startswith("/services/climate/") and not self.climate_ignores:
                self.apply_climate(path, body)
            return ok([])
        if path.startswith("/history/"):
            return ok([[{"state": "on", "last_changed": "2026-10-20T10:00:00+00:00"}]])
        return 404, b'{"message":"nope"}'


class Base(unittest.TestCase):
    def setUp(self):
        self.f = Fake()
        haops._http, haops.vault_key, haops.ws_calls = self.f.http, self.f.vault, self.f.ws
        haops.CLIMATE_CONFIRM_S, haops.CLIMATE_POLL_S = 0.05, 0.01
        haops._key.update(value=None, at=0.0)
        haops._areas.update(map=None, at=0.0)
        haops._actions.clear()
        haops._last_before.clear()
        for n in ("scenes.json", "scenes_history.jsonl", "actions.jsonl"):
            try:
                os.remove(os.path.join(_tmp, n))
            except OSError:
                pass

    def svc(self):
        return self.f.calls[-1]


class Reads(Base):
    def test_list_hides_unlisted_players_and_marks_control(self):
        ids = {r["id"]: r for r in haops.list_entities({})["entities"]}
        self.assertIn("media_player.main_bedroom", ids)
        self.assertNotIn("media_player.chrome_3", ids)
        self.assertNotIn("switch.bedroom_charging", ids)          # read-only: only with --all
        every = {r["id"]: r for r in haops.list_entities({"all": "1"})["entities"]}
        self.assertFalse(every["switch.bedroom_charging"]["control"])
        self.assertNotIn("media_player.chrome_3", every)
        self.assertTrue(ids["switch.bedroom_fan_plug"]["control"])
        self.assertEqual(ids["light.bedroom_bedroom_light"]["brightness_pct"], 50)
        self.assertEqual(ids["light.bedroom_bedroom_light"]["area"], "Bedroom")

    def test_area_filter(self):
        ids = [r["id"] for r in haops.list_entities({"area": "bedroom"})["entities"]]
        self.assertEqual(ids, ["light.bedroom_bedroom_light", "light.bedside_lamp", "switch.bedroom_fan_plug"])

    def test_state_strips_tokens_and_gps(self):
        self.assertNotIn("entity_picture", haops.state("media_player.main_bedroom")["attributes"])
        a = haops.state("person.owner")["attributes"]
        self.assertNotIn("latitude", a)
        self.assertEqual(a["friendly_name"], "Owner")

    def test_rotated_token_refetched(self):
        haops.states()
        self.f.key = "k2"
        haops.states()                      # 401 once → refetch from the vault → ok


class Calls(Base):
    def test_light_on_with_color_and_fade(self):
        haops.call({"domain": "light", "service": "turn_on", "entity_id": "light.bedroom_bedroom_light",
                    "data": {"brightness_pct": 30, "color": "amber", "transition": 5}}, "test")
        path, body = self.svc()
        self.assertEqual(path, "/services/light/turn_on")
        self.assertEqual(body["rgb_color"], [255, 170, 30])
        self.assertEqual(body["entity_id"], ["light.bedroom_bedroom_light"])

    def test_area_resolves_to_lights_only(self):
        haops.call({"domain": "light", "service": "turn_off", "area": "Bedroom"}, "test")
        self.assertEqual(self.svc()[1]["entity_id"], ["light.bedroom_bedroom_light", "light.bedside_lamp"])
        with self.assertRaises(ValueError):
            haops.call({"domain": "switch", "service": "turn_off", "area": "Bedroom"}, "test")

    def test_refusals(self):
        bad = [
            ({"domain": "homeassistant", "service": "restart", "entity_id": "light.bedroom_bedroom_light"}, PermissionError),
            ({"domain": "automation", "service": "turn_off", "entity_id": "automation.coming_home"}, PermissionError),
            ({"domain": "switch", "service": "turn_on", "entity_id": "switch.zigbee2mqtt_bridge_permit_join"}, PermissionError),
            ({"domain": "switch", "service": "turn_off", "entity_id": "switch.bedroom_charging"}, PermissionError),
            ({"domain": "script", "service": "turn_on", "entity_id": "script.lights_on"}, PermissionError),
            ({"domain": "media_player", "service": "turn_off", "entity_id": "media_player.chrome_3"}, PermissionError),
            ({"domain": "light", "service": "turn_on", "entity_id": "switch.bedroom_fan_plug"}, ValueError),
            ({"domain": "light", "service": "turn_on", "entity_id": "light.bedroom_bedroom_light", "data": {"brightness_pct": 150}}, ValueError),
            ({"domain": "light", "service": "turn_on", "entity_id": "light.bedroom_bedroom_light", "data": {"transition": 99999}}, ValueError),
            ({"domain": "light", "service": "turn_off", "entity_id": "light.bedroom_bedroom_light", "data": {"brightness_pct": 10}}, ValueError),
            ({"domain": "light", "service": "turn_on", "entity_id": "light.nope"}, LookupError),
            ({"domain": "climate", "service": "set_temperature", "entity_id": "climate.thermostat", "data": {"temperature": 90}}, ValueError),
            ({"domain": "climate", "service": "set_hvac_mode", "entity_id": "climate.thermostat", "data": {"hvac_mode": "dry"}}, ValueError),
            ({"domain": "media_player", "service": "volume_set", "entity_id": "media_player.main_bedroom", "data": {"volume_level": 3}}, ValueError),
            ({"domain": "script", "service": "turn_on", "entity_id": "script.vacuum_clean_rooms", "data": {"areas": ["garage"]}}, ValueError),
            ({"domain": "script", "service": "turn_on", "entity_id": "script.vacuum_clean_rooms", "data": {"areas": ["kitchen"], "mode": "turbo"}}, ValueError),
            ({"domain": "switch", "service": "turn_on", "entity_id": "switch.bedroom_fan_plug", "data": {"x": 1}}, ValueError),
        ]
        for body, exc in bad:
            with self.subTest(body=body), self.assertRaises(exc):
                haops.call(body, "test")
        self.assertEqual(self.f.calls, [])

    def test_climate_bounds_in_celsius(self):
        self.f.unit = "°C"
        with self.assertRaises(ValueError):
            haops.call({"domain": "climate", "service": "set_temperature", "entity_id": "climate.thermostat", "data": {"temperature": 30}}, "x")
        haops.call({"domain": "climate", "service": "set_temperature", "entity_id": "climate.thermostat", "data": {"temperature": 21}}, "x")

    def climate(self, service="set_temperature", **data):
        return haops.call({"domain": "climate", "service": service, "entity_id": "climate.thermostat", "data": data}, "x")

    def test_auto_mode_needs_low_and_high(self):
        thermo = self.f.st["climate.thermostat"]
        thermo["state"] = "heat_cool"
        thermo["attributes"].update(temperature=None, target_temp_low=65, target_temp_high=73)
        for bad in ({"temperature": 70}, {"target_temp_low": 66}, {"target_temp_low": 74, "target_temp_high": 70},
                    {"temperature": 70, "target_temp_low": 66, "target_temp_high": 72}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.climate(**bad)
        self.assertEqual(self.f.calls, [])
        self.climate(target_temp_low=66, target_temp_high=72)
        self.assertEqual((thermo["attributes"]["target_temp_low"], thermo["attributes"]["target_temp_high"]), (66, 72))

    def test_single_target_allowed_when_switching_out_of_auto(self):
        thermo = self.f.st["climate.thermostat"]
        thermo["state"] = "heat_cool"
        self.climate(temperature=71, hvac_mode="heat")
        self.assertEqual((thermo["state"], thermo["attributes"]["temperature"]), ("heat", 71))

    def test_unconfirmed_change_is_an_error_and_logged(self):
        self.f.climate_ignores = True
        for service, data in (("set_temperature", {"temperature": 72}), ("set_hvac_mode", {"hvac_mode": "cool"})):
            with self.subTest(service=service), self.assertRaisesRegex(haops.Upstream, "not confirmed"):
                self.climate(service, **data)
        with open(os.path.join(_tmp, "actions.jsonl")) as fh:
            self.assertEqual([json.loads(line)["ok"] for line in fh], [False, False])

    def test_slow_thermostat_is_confirmed(self):
        self.f.climate_ignores = True
        haops.CLIMATE_CONFIRM_S = 2
        timer = threading.Timer(0.05, self.f.st["climate.thermostat"]["attributes"].update, kwargs={"temperature": 72})
        timer.start()
        self.addCleanup(timer.join)
        self.assertTrue(self.climate(temperature=72)["ok"])

    def test_vacuum_script_variables(self):
        haops.call({"domain": "script", "service": "turn_on", "entity_id": "script.vacuum_clean_rooms",
                    "data": {"areas": ["kitchen", "bedroom"], "mode": "mop"}}, "x")
        self.assertEqual(self.svc()[1]["variables"], {"areas": ["kitchen", "bedroom"], "mode": "mop"})

    def test_rate_limit(self):
        haops._actions.extend([__import__("time").time()] * haops.MAX_ACTIONS_PER_HOUR)
        with self.assertRaises(PermissionError):
            haops.call({"domain": "light", "service": "toggle", "entity_id": "light.bedroom_bedroom_light"}, "x")

    def test_undo_restores_before_state(self):
        haops.call({"domain": "light", "service": "turn_off", "entity_id": "light.bedroom_bedroom_light"}, "x")
        haops.undo({}, "never mind")
        path, body = self.svc()
        self.assertEqual(path, "/services/scene/apply")
        self.assertEqual(body["entities"]["light.bedroom_bedroom_light"],
                         {"state": "on", "brightness": 128, "color_temp_kelvin": 2700})
        log = [json.loads(x) for x in open(os.path.join(_tmp, "actions.jsonl"))]
        self.assertEqual(log[0]["before"]["light.bedroom_bedroom_light"]["state"], "on")


class Scenes(Base):
    def test_save_spec_apply_and_versions(self):
        haops.scene_save({"name": "Movie Night", "transition": 4, "entities": {
            "light.living_room_living_room_light": {"brightness_pct": 15, "kelvin": 2200},
            "light.bedroom_bedroom_light": "off",
            "light.bedside_lamp": {"brightness_pct": 10, "color": "#ff8800"}}}, "x")
        sc = haops.load_json("scenes.json", {})["movie night"]
        self.assertEqual(sc["entities"]["light.living_room_living_room_light"], {"state": "on", "brightness": 38, "color_temp_kelvin": 2200})
        self.assertEqual(sc["entities"]["light.bedside_lamp"]["hs_color"][0], 32.0)
        out = haops.scene_apply({"name": "movie night"}, "x")
        path, body = self.svc()
        self.assertEqual((path, body["transition"]), ("/services/scene/apply", 4))
        self.assertTrue(out["undo"])
        haops.scene_save({"name": "movie night", "entities": {"light.bedroom_bedroom_light": "on"}}, "x")
        haops.scene_retire({"name": "movie night"}, "x")
        hist = [json.loads(x)["event"] for x in open(os.path.join(_tmp, "scenes_history.jsonl"))]
        self.assertEqual(hist, ["saved", "replaced", "saved", "retired"])
        self.assertEqual(haops.load_json("scenes.json", {}), {})

    def test_save_from_current_room(self):
        haops.scene_save({"name": "reading", "from_current": True, "area": "Bedroom"}, "x")
        ents = haops.load_json("scenes.json", {})["reading"]["entities"]
        self.assertEqual(ents, {"light.bedroom_bedroom_light": {"state": "on", "brightness": 128, "color_temp_kelvin": 2700},
                                "light.bedside_lamp": {"state": "off"},
                                "switch.bedroom_fan_plug": {"state": "off"}})

    def test_scene_refusals(self):
        for spec in ({"switch.bedroom_charging": "on"}, {"climate.thermostat": "on"},
                     {"light.bedroom_bedroom_light": {"kelvin": 2700, "color": "red"}},
                     {"light.bedroom_bedroom_light": {"effect": "colorloop"}}):
            with self.subTest(spec=spec), self.assertRaises((PermissionError, ValueError)):
                haops.scene_save({"name": "bad", "entities": spec}, "x")
        with self.assertRaises(ValueError):
            haops.scene_save({"name": "../etc", "entities": {"light.bedroom_bedroom_light": "on"}}, "x")


class Party(Base):
    def test_frames(self):
        f = haops.party_frames("rainbow", 3)
        a, b = next(f), next(f)
        self.assertEqual(len(a), 3)
        self.assertNotEqual(a[0][0], a[1][0])          # each light its own color
        self.assertNotEqual(a[0][0], b[0][0])          # and it moves
        p = haops.party_frames("pulse", 2)
        self.assertEqual([next(p)[0][1], next(p)[0][1]], [100, 25])
        t = haops.party_frames("two-tone", 2, [[1, 2, 3], [4, 5, 6]])
        self.assertEqual([c for c, _ in next(t)], [[1, 2, 3], [4, 5, 6]])
        self.assertEqual([c for c, _ in next(t)], [[4, 5, 6], [1, 2, 3]])

    def test_party_runs_restores_and_stops_music(self):
        out = haops.party({"action": "start", "areas": ["Bedroom"], "speed": 0.5, "minutes": 1,
                           "music": {"query": "Loser", "artist": "Tame Impala", "volume": 30}}, "x")
        self.assertEqual(out["lights"], ["light.bedroom_bedroom_light", "light.bedside_lamp"])
        __import__("time").sleep(1.3)
        haops.party({"action": "stop"}, "x")
        paths = [c[0] for c in self.f.calls]
        self.assertEqual(paths[:2], ["/services/media_player/volume_set", "/services/music_assistant/play_media"])
        self.assertEqual(self.f.calls[1][1]["media_type"], "track")
        self.assertGreaterEqual(paths.count("/services/light/turn_on"), 4)   # ≥2 ticks × 2 lights
        self.assertEqual(paths[-2:], ["/services/scene/apply", "/services/media_player/media_pause"])
        restored = self.f.calls[-2][1]["entities"]
        self.assertEqual(restored["light.bedside_lamp"], {"state": "off"})
        info = haops.party({"action": "status"}, "x")["party"]
        self.assertEqual((info["running"], info["why"]), (False, "stopped"))
        acts = [json.loads(x)["action"] for x in open(os.path.join(_tmp, "actions.jsonl"))]
        self.assertEqual(acts, ["party-start", "party-end", "party-stop"])  # one action each, not one per change

    def test_party_refusals(self):
        for body in ({"speed": 0.1}, {"minutes": 500}, {"style": "strobe"}, {"areas": ["Garage"]},
                     {"music": {"query": "x", "player": "media_player.chrome_3"}},
                     {"music": {"query": "x", "player": "media_player.hallway"}}):
            with self.subTest(body=body), self.assertRaises((ValueError, LookupError, PermissionError)):
                haops.party({"action": "start", **body}, "x")
        self.assertEqual(self.f.calls, [])

    def test_all_speakers_grouped_then_ungrouped(self):
        out = haops.party({"action": "start", "areas": ["Bedroom"], "speed": 0.5, "minutes": 1,
                           "music": {"query": "Loser", "artist": "Tame Impala", "players": "all"}}, "x")
        self.assertEqual(out["music"]["players"], ["media_player.main_bedroom_2", "media_player.soundbar_desktop_2"])  # hallway offline: skipped
        self.assertEqual((out["music"]["leader"], out["music"]["members"]), ("media_player.soundbar_desktop_2", ["media_player.main_bedroom_2"]))
        join, playc = self.f.calls[0], self.f.calls[1]
        self.assertEqual(join, ("/services/media_player/join", {"entity_id": "media_player.soundbar_desktop_2", "group_members": ["media_player.main_bedroom_2"]}))
        self.assertEqual((playc[0], playc[1]["entity_id"]), ("/services/music_assistant/play_media", ["media_player.soundbar_desktop_2"]))
        haops.party({"action": "stop"}, "x")
        tail = self.f.calls[-3:]
        self.assertEqual([c[0] for c in tail], ["/services/scene/apply", "/services/media_player/media_pause", "/services/media_player/unjoin"])
        self.assertEqual(tail[2][1], {"entity_id": "media_player.main_bedroom_2"})

    def test_named_speakers(self):
        haops.play({"query": "Loser", "players": ["media_player.main_bedroom_2", "media_player.soundbar_desktop_2"]}, "x")
        self.assertEqual(self.f.calls[0][0], "/services/media_player/join")
        with self.assertRaises(LookupError):
            haops.play({"query": "Loser", "players": ["media_player.main_bedroom_2", "media_player.hallway"]}, "x")

    def test_play(self):
        haops.play({"query": "Deadbeat", "artist": "Tame Impala", "media_type": "album"}, "x")
        path, body = self.svc()
        self.assertEqual((path, body["entity_id"], body["media_type"]), ("/services/music_assistant/play_media", ["media_player.main_bedroom_2"], "album"))


class Server(Base):
    @classmethod
    def setUpClass(cls):
        cls.srv = haops.http.server.ThreadingHTTPServer(("127.0.0.1", 0), haops.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, method, path, body=None, token="t"):
        r = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_port}{path}", method=method,
                                   data=json.dumps(body).encode() if body is not None else None,
                                   headers={"X-Homeops-Token": token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, json.load(resp)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def test_token_reason_verbs(self):
        self.assertEqual(self.req("GET", "/health", token="no")[0], 401)
        self.assertEqual(self.req("POST", "/call", {"domain": "light", "service": "toggle", "entity_id": "light.bedroom_bedroom_light"})[0], 400)
        self.assertEqual(self.req("POST", "/services/homeassistant/restart", {"reason": "x"})[0], 403)
        self.assertEqual(self.req("GET", "/state/lock.front_door")[0], 403)
        code, out = self.req("POST", "/call", {"domain": "light", "service": "toggle", "entity_id": "light.bedroom_bedroom_light", "reason": "x"})
        self.assertEqual((code, out["called"]), (200, "light.toggle"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
