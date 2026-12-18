#!/usr/bin/env python3
"""Tests for healthops (Google and bws stubbed). Run: python3 -B test_healthops.py"""
import datetime as dt
import json
import os
import tempfile
import unittest

import healthops as h

OFF = "-14400s"


def civil(y, m, d):
    return {"date": {"year": y, "month": m, "day": d}, "time": {}}


RAW = {
    "rollups": {
        "steps": [{"civilStartTime": civil(2026, 10, 1), "steps": {"countSum": "5000"}}],
        "distance": [{"civilStartTime": civil(2026, 10, 1), "distance": {"millimetersSum": "4000000"}}],
        "active-zone-minutes": [{"civilStartTime": civil(2026, 10, 1), "activeZoneMinutes": {
            "sumInFatBurnHeartZone": "12", "sumInCardioHeartZone": "3", "sumInPeakHeartZone": "0"}}],
        "sedentary-period": [{"civilStartTime": civil(2026, 10, 1), "sedentaryPeriod": {"durationSum": "36000s"}}],
        "heart-rate": [{"civilStartTime": civil(2026, 10, 1), "heartRate": {
            "beatsPerMinuteAvg": 75.6, "beatsPerMinuteMin": 50, "beatsPerMinuteMax": 130}}],
    },
    "daily": {
        "daily-resting-heart-rate": [{"dataSource": {"platform": "FITBIT"}, "dailyRestingHeartRate": {
            "date": {"year": 2026, "month": 10, "day": 1}, "beatsPerMinute": "60"}}],
        "daily-respiratory-rate": [
            {"dataSource": {"platform": "HEALTH_KIT"}, "dailyRespiratoryRate": {
                "date": {"year": 2026, "month": 10, "day": 1}, "breathsPerMinute": 14.0}},
            {"dataSource": {"platform": "FITBIT"}, "dailyRespiratoryRate": {
                "date": {"year": 2026, "month": 10, "day": 1}, "breathsPerMinute": 15.0}}],
        "daily-sleep-temperature-derivations": [{"dataSource": {"platform": "FITBIT"}, "dailySleepTemperatureDerivations": {
            "date": {"year": 2026, "month": 10, "day": 1}, "nightlyTemperatureCelsius": 33.0, "baselineTemperatureCelsius": 33.5}}],
    },
    "samples": {"weight": [
        {"weight": {"sampleTime": {"physicalTime": "2026-10-01T12:00:00Z", "civilTime": civil(2026, 10, 1)}, "weightGrams": 70000}},
        {"weight": {"sampleTime": {"physicalTime": "2026-10-01T08:00:00Z", "civilTime": civil(2026, 10, 1)}, "weightGrams": 71000}}]},
    "sleep": [
        {"sleep": {"interval": {"startTime": "2026-10-01T04:00:00Z", "startUtcOffset": OFF,
                                "endTime": "2026-10-01T09:30:00Z", "endUtcOffset": OFF},
                   "metadata": {"mainSleep": True},
                   "summary": {"minutesAsleep": "300", "minutesAwake": "30",
                               "stagesSummary": [{"type": "DEEP", "minutes": "45"}, {"type": "REM", "minutes": "60"}]}}},
        {"sleep": {"interval": {"startTime": "2026-10-01T10:30:00Z", "startUtcOffset": OFF,
                                "endTime": "2026-10-01T14:01:00Z", "endUtcOffset": OFF},
                   "metadata": {}, "summary": {"minutesAsleep": "8", "minutesAwake": "203"}}}],
    "exercise": [{"dataSource": {"recordingMethod": "PASSIVELY_MEASURED"}, "exercise": {
        "interval": {"startTime": "2026-09-29T01:00:19Z", "startUtcOffset": OFF,
                     "endTime": "2026-09-29T01:23:21Z", "endUtcOffset": OFF},
        "exerciseType": "CARDIO_WORKOUT", "displayName": "Activity", "activeDuration": "1382s",
        "metricsSummary": {"caloriesKcal": 100, "averageHeartRateBeatsPerMinute": "120", "activeZoneMinutes": "23",
                           "heartRateZoneDurations": {"lightTime": "360s", "moderateTime": "720s"}}}}],
}


class Summarise(unittest.TestCase):
    def setUp(self):
        self.days = h.summarise(RAW)
        self.d = self.days["2026-10-01"]

    def test_rollups(self):
        self.assertEqual(self.d["steps"], 5000)
        self.assertEqual(self.d["distance_km"], 4.0)
        self.assertEqual(self.d["zone_minutes"], {"fat_burn": 12, "cardio": 3, "peak": 0})
        self.assertEqual(self.d["sedentary_min"], 600)
        self.assertEqual(self.d["heart_rate"], {"avg": 76, "min": 50, "max": 130})

    def test_dailies_prefer_the_band(self):
        self.assertEqual(self.d["resting_hr"], 60)
        self.assertEqual(self.d["breaths_per_min"], 15.0)
        self.assertEqual(self.d["skin_temp_vs_baseline_c"], -0.5)

    def test_nan_baseline_is_no_data(self):
        raw = {"daily": {"daily-sleep-temperature-derivations": [{"dailySleepTemperatureDerivations": {
            "date": {"year": 2026, "month": 8, "day": 23}, "nightlyTemperatureCelsius": 33.2,
            "baselineTemperatureCelsius": "NaN"}}]}}
        d = h.summarise(raw)["2026-08-23"]
        self.assertEqual(d["skin_temp_c"], 33.2)
        self.assertNotIn("skin_temp_vs_baseline_c", d)

    def test_latest_weight_of_the_day(self):
        self.assertEqual(self.d["weight_kg"], 70.0)

    def test_every_weigh_in_is_kept_with_its_local_time(self):
        raw = {"samples": {"weight": [
            {"weight": {"sampleTime": {"physicalTime": "2026-10-02T12:30:19Z", "civilTime": {
                "date": {"year": 2026, "month": 10, "day": 2}, "time": {"hours": 8, "minutes": 30}}}, "weightGrams": 70250}},
            {"weight": {"sampleTime": {"physicalTime": "2026-10-03T02:36:21Z", "civilTime": {
                "date": {"year": 2026, "month": 10, "day": 2}, "time": {"hours": 22, "minutes": 36}}}, "weightGrams": 71860}}]}}
        d = h.summarise(raw)["2026-10-02"]
        self.assertEqual(d["weigh_ins"], [{"time": "08:30", "kg": 70.25}, {"time": "22:36", "kg": 71.86}])
        self.assertEqual(d["weight_kg"], 71.9)

    def test_sleep_is_local_and_filed_under_wake_day(self):
        self.assertEqual(self.d["sleep"]["start"], "2026-10-01T00:00")
        self.assertEqual(self.d["sleep"]["end"], "2026-10-01T05:30")
        self.assertEqual(self.d["sleep"]["stages_min"], {"deep": 45, "rem": 60})
        self.assertEqual([s["asleep_min"] for s in self.d["other_sleep"]], [8])

    def test_workout_lands_on_local_start_date(self):
        w = self.days["2026-09-28"]["workouts"][0]  # 01:00Z on the 29th = 21:00 on the 28th
        self.assertEqual((w["start"], w["active_min"], w["avg_hr"]), ("2026-09-28T21:00", 23, 120))
        self.assertEqual(w["hr_zone_min"], {"light": 6, "moderate": 12})

    def test_missing_fields_stay_missing(self):
        self.assertNotIn("floors", self.d)
        self.assertNotIn("hrv_ms", self.d)


class Profile(unittest.TestCase):
    def test_latest_height(self):
        def pt(ts, mm):
            return {"height": {"sampleTime": {"physicalTime": ts, "civilTime": civil(2026, 8, int(ts[8:10]))},
                               "heightMillimeters": mm}}
        raw = {"height": [pt("2026-08-22T20:12:03Z", "1750"), pt("2026-08-20T10:00:00Z", "1740")]}
        self.assertEqual(h.profile(raw), {"height_cm": 175.0, "height_recorded": "2026-08-22"})
        self.assertEqual(h.profile({}), {})


class Sync(unittest.TestCase):
    def test_files_and_window(self):
        calls = []

        class FakeApi:
            def __init__(self, token): pass
            def rollup(self, t, a, b): calls.append((t, a, b)); return RAW["rollups"].get(t, [])
            def list(self, t, flt, n, reconcile=False):
                calls.append((t, flt, reconcile))
                return RAW["sleep"] if t == "sleep" else RAW["exercise"] if t == "exercise" else \
                    RAW["daily"].get(t) or RAW["samples"].get(t) or []

        with tempfile.TemporaryDirectory() as tmp:
            h.STATE, h.Api, h.access_token = tmp, FakeApi, lambda: "tok"
            today = dt.date(2026, 10, 1)
            n, start = h.sync(3, today)
            self.assertEqual(start, dt.date(2026, 9, 29))
            self.assertIn(("steps", start, dt.date(2026, 10, 2)), calls)
            self.assertIn(("sleep", 'sleep.interval.end_time >= "2026-09-29T00:00:00Z"', True), calls)
            self.assertIn(("daily-resting-heart-rate", 'daily_resting_heart_rate.date >= "2026-09-29"', False), calls)
            self.assertTrue(os.path.exists(os.path.join(tmp, "raw", "2026-10-01.json")))
            # the workout falls on the 28th, before the window → not written
            self.assertEqual(sorted(os.listdir(os.path.join(tmp, "daily"))), ["2026-10-01.json"])
            with open(os.path.join(tmp, "last30.json")) as f:
                self.assertEqual([d["date"] for d in json.load(f)], ["2026-10-01"])

    def test_run_once_records_needs_auth(self):
        def boom():
            raise h.NeedsAuth("expired")
        with tempfile.TemporaryDirectory() as tmp:
            h.STATE, h.access_token = tmp, boom
            st = h.run_once(3)
            self.assertTrue(st["needs_auth"])
            self.assertEqual(st["failures"], 1)


EST = "-18000s"


def sleep_pt(src, start, end, asleep, stages, nap=False):
    ds = {"platform": "FITBIT", "device": {"displayName": "Band"}} if src == "fitbit" else \
        {"platform": "HEALTH_KIT", "application": {"packageName": "com.example.bedsidesensor"}}
    return {"dataSource": ds, "sleep": {
        "interval": {"startTime": start, "startUtcOffset": EST, "endTime": end, "endUtcOffset": EST},
        "metadata": {"nap": nap},
        "summary": {"minutesAsleep": str(asleep), "minutesAwake": "20",
                    "stagesSummary": [{"type": k.upper(), "minutes": str(v)} for k, v in stages.items()]}}}


def hr_pt(src, utc, bpm):
    ds = {"platform": "FITBIT"} if src == "fitbit" else \
        {"platform": "HEALTH_KIT", "application": {"packageName": "com.example.bedsidesensor"}}
    return {"dataSource": ds, "heartRate": {"sampleTime": {"physicalTime": utc, "utcOffset": EST},
                                            "beatsPerMinute": str(bpm)}}


NIGHT_RAW = {
    "sleep": [
        sleep_pt("fitbit", "2026-12-04T05:30:00Z", "2026-12-04T15:30:00Z", 480, {"deep": 60, "rem": 100}),
        sleep_pt("sensor", "2026-12-04T05:15:00Z", "2026-12-04T15:45:00Z", 450, {"deep": 90, "rem": 80}),
        # an afternoon nap the day before: outside the 22:00→08:00 window
        sleep_pt("fitbit", "2026-12-03T19:00:00Z", "2026-12-03T20:00:00Z", 55, {"light": 55}, nap=True),
    ],
    "heart-rate": [
        hr_pt("fitbit", "2026-12-04T06:01:00Z", 60),   # 01:01 local
        hr_pt("fitbit", "2026-12-04T06:14:00Z", 56),   # 01:14
        hr_pt("fitbit", "2026-12-04T06:20:00Z", 70),   # 01:20
        hr_pt("fitbit", "2026-12-04T13:30:00Z", 90),   # 08:30: after the window
        hr_pt("sensor", "2026-12-04T06:05:00Z", 61),
    ],
    "heart-rate-variability": [
        {"dataSource": {"platform": "FITBIT"}, "heartRateVariability": {
            "sampleTime": {"physicalTime": "2026-12-04T06:10:00Z", "utcOffset": EST},
            "rootMeanSquareOfSuccessiveDifferencesMilliseconds": 45.5}},
    ],
}


class Nights(unittest.TestCase):
    def test_window_is_22_to_08(self):
        s, e = h.night_window(dt.date(2026, 12, 4))
        self.assertEqual((s.isoformat(), e.isoformat()), ("2026-12-03T22:00:00", "2026-12-04T08:00:00"))

    def test_sources_are_kept_apart(self):
        n = h.summarise_night(NIGHT_RAW, dt.date(2026, 12, 4), {"resting_hr": 60, "steps": 5})
        self.assertEqual(sorted(n["sleep"]), ["fitbit", "sensor"])
        self.assertEqual(n["sleep"]["fitbit"]["stages_min"], {"deep": 60, "rem": 100})
        self.assertEqual(n["sleep"]["sensor"]["stages_min"]["deep"], 90)
        self.assertEqual(n["sleep"]["fitbit"]["start"], "2026-12-04T00:30")
        # 00:30 → 08:00 = 450 min of the session falls inside the window
        self.assertEqual(n["sleep"]["fitbit"]["minutes_in_window"], 450)
        self.assertFalse(n["sleep"]["fitbit"]["nap"])
        self.assertEqual(n["daily"], {"resting_hr": 60})

    def test_heart_rate_curve_is_the_band_cut_to_the_window(self):
        n = h.summarise_night(NIGHT_RAW, dt.date(2026, 12, 4))
        hr = n["heart_rate"]
        self.assertEqual((hr["min"], hr["max"], hr["avg"]), (56, 70, 62))
        self.assertEqual(hr["per_15min"], [["01:00", 58], ["01:15", 70]])
        self.assertEqual(hr["lowest_15min"], 58)
        self.assertEqual(n["heart_rate_other"], {"sensor": {"n": 1, "avg": 61}})
        self.assertEqual(n["hrv_rmssd_ms"], {"avg": 45.5, "per_hour": [["01:00", 45.5]]})

    def test_empty_night(self):
        n = h.summarise_night({}, dt.date(2026, 12, 4))
        self.assertEqual(n["sleep"], {})
        self.assertNotIn("heart_rate", n)

    def test_sync_writes_nights_and_survives_a_bad_night(self):
        class FakeApi:
            def __init__(self, token): pass
            def rollup(self, t, a, b): return []
            def list(self, t, flt, n, reconcile=False):
                if t == "heart-rate" and "2026-12-03" in flt and "2026-12-03T03" in flt:
                    raise RuntimeError("HTTP 500")  # the night ending Dec 3
                return NIGHT_RAW.get(t, []) if not reconcile else []

        with tempfile.TemporaryDirectory() as tmp:
            h.STATE, h.Api, h.access_token = tmp, FakeApi, lambda: "tok"
            h.sync(2, dt.date(2026, 12, 4))
            self.assertEqual(os.listdir(os.path.join(tmp, "nights")), ["2026-12-04.json"])
            self.assertEqual(h.LAST_NIGHTS["nights_written"], 1)
            self.assertIn("2026-12-03", h.LAST_NIGHTS["night_errors"][0])


if __name__ == "__main__":
    unittest.main()
