#!/usr/bin/env python3
"""healthops — pulls the owner's Google Health data into ./data/health for Hermes.

Hermes never sees a Google credential: the OAuth client id/secret come from Bitwarden Secrets
Manager (`bws`, token in /bws/bws_token), the refresh token lives in /config/token.json (outside
./data). This container only *reads* the Google Health API (read-only scopes) and only *writes*
files under /state (= ./data/health). No listening port.

  python healthops.py            loop: sync now, then every HEALTHOPS_EVERY_S
  python healthops.py sync [N]   one sync of the last N days (default 7)
  python healthops.py auth-url   print the consent link
  python healthops.py auth-code '<pasted 127.0.0.1 address or code>'   store a new token
  python healthops.py status     state.json

Stdlib only (+ the bws binary). Nothing under /state is ever deleted (the owner's rule): daily/, nights/
and raw/ files are overwritten with fresher pulls of the same day, never removed.
"""
import datetime as dt
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

STATE = os.environ.get("HEALTHOPS_STATE", "/state")
CONFIG = os.environ.get("HEALTHOPS_CONFIG", "/config")
BWS_DIR = os.environ.get("HEALTHOPS_BWS_DIR", "/bws")
BWS_SERVER = os.environ.get("BWS_SERVER_URL", "https://vault.bitwarden.com")
EVERY_S = int(os.environ.get("HEALTHOPS_EVERY_S", "10800"))
BACKFILL_DAYS = int(os.environ.get("HEALTHOPS_BACKFILL_DAYS", "90"))
API = "https://health.googleapis.com/v4/users/me/dataTypes/"
TOKEN_URL = "https://oauth2.googleapis.com/token"
REDIRECT = "http://127.0.0.1:8765/callback"
SCOPES = " ".join(f"https://www.googleapis.com/auth/googlehealth.{s}.readonly"
                  for s in ("activity_and_fitness", "health_metrics_and_measurements", "sleep"))

# dailyRollUp types (heart-rate, active-minutes and total-calories allow ≤14 days per call, so
# every roll-up is chunked at 14).
ROLLUPS = ("steps", "distance", "total-calories", "active-energy-burned", "active-zone-minutes",
           "active-minutes", "floors", "sedentary-period", "heart-rate")
ROLLUP_CHUNK = 14
# one-value-per-day types (list + `<snake>.date` filter)
DAILIES = ("daily-resting-heart-rate", "daily-heart-rate-variability", "daily-oxygen-saturation",
           "daily-respiratory-rate", "daily-sleep-temperature-derivations")
SAMPLES = ("weight", "body-fat")


class NeedsAuth(Exception):
    pass


# ---- secrets ----
def vault_get(*names):
    try:
        with open(os.path.join(BWS_DIR, "bws_token")) as f:
            tok = f.read().strip()
    except OSError as e:
        raise RuntimeError(f"no Bitwarden access token at {BWS_DIR}/bws_token ({e.strerror})") from None
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": "/tmp",
           "BWS_ACCESS_TOKEN": tok, "BWS_SERVER_URL": BWS_SERVER}
    r = subprocess.run(["bws", "--output", "json", "--color", "no", "secret", "list"],
                       env=env, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        err = (r.stderr or r.stdout).replace(tok, "<token>").strip().splitlines()
        raise RuntimeError(f"bws secret list failed: {' | '.join(err[:3])[:300] if err else r.returncode}")
    have = {s["key"]: s.get("value", "").strip() for s in json.loads(r.stdout or "[]")}
    missing = [n for n in names if not have.get(n)]
    if missing:
        raise RuntimeError(f"not in the vault: {', '.join(missing)}")
    return [have[n] for n in names]


def client():
    return vault_get("GOOGLE_OAUTH_CLIENT_ID", "GOOGLE_OAUTH_CLIENT_SECRET")


# ---- http ----
def http(url, data=None, headers=None, tries=3):
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data, headers or {}), timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            body = e.read()[:600].decode("utf8", "replace")
            if e.code in (429, 500, 502, 503, 504) and attempt < tries - 1:
                time.sleep(5 * (attempt + 1))
                continue
            raise RuntimeError(f"HTTP {e.code} {url.split('?')[0]}: {' '.join(body.split())[:300]}") from None
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt < tries - 1:
                time.sleep(5 * (attempt + 1))
                continue
            raise RuntimeError(f"{type(e).__name__} {url.split('?')[0]}") from None


def token_path():
    return os.path.join(CONFIG, "token.json")


def save_token(tok):
    tok["obtained_at"] = int(time.time())
    fd = os.open(token_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(tok, f)


def access_token():
    try:
        with open(token_path()) as f:
            refresh = json.load(f)["refresh_token"]
    except (OSError, ValueError, KeyError):
        raise NeedsAuth("no refresh token in token.json") from None
    cid, secret = client()
    body = urllib.parse.urlencode({"client_id": cid, "client_secret": secret,
                                   "refresh_token": refresh, "grant_type": "refresh_token"}).encode()
    try:
        return http(TOKEN_URL, body, tries=2)["access_token"]
    except RuntimeError as e:
        if "invalid_grant" in str(e):
            raise NeedsAuth("Google rejected the refresh token (expired or revoked)") from None
        raise


def auth_url():
    cid, _ = client()
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode({
        "client_id": cid, "redirect_uri": REDIRECT, "response_type": "code", "scope": SCOPES,
        "access_type": "offline", "prompt": "consent", "state": "hermes-health"})


def auth_code(pasted):
    code = pasted.strip()
    if "code=" in code:
        code = urllib.parse.parse_qs(urllib.parse.urlparse(code).query)["code"][0]
    cid, secret = client()
    body = urllib.parse.urlencode({"code": code, "client_id": cid, "client_secret": secret,
                                   "redirect_uri": REDIRECT, "grant_type": "authorization_code"}).encode()
    tok = http(TOKEN_URL, body, tries=1)
    if not tok.get("refresh_token"):
        raise RuntimeError("Google returned no refresh token")
    save_token(tok)
    return tok.get("refresh_token_expires_in")


# ---- Google Health API ----
class Api:
    def __init__(self, token):
        self.h = {"Authorization": "Bearer " + token}

    def list(self, dtype, flt, page_size, reconcile=False):
        out, page = [], None
        while True:
            q = {"pageSize": page_size}
            if flt:
                q["filter"] = flt
            if page:
                q["pageToken"] = page
            r = http(f"{API}{dtype}/dataPoints{':reconcile' if reconcile else ''}?" + urllib.parse.urlencode(q),
                     headers=self.h)
            out += r.get("dataPoints", [])
            page = r.get("nextPageToken")
            if not page or not r.get("dataPoints"):
                return out

    def rollup(self, dtype, start, end):
        """Daily totals for [start, end) — civil dates."""
        out, a = [], start
        while a < end:
            b = min(a + dt.timedelta(days=ROLLUP_CHUNK), end)
            body = json.dumps({"range": {"start": {"date": ymd(a)}, "end": {"date": ymd(b)}}}).encode()
            r = http(f"{API}{dtype}/dataPoints:dailyRollUp", body, {**self.h, "Content-Type": "application/json"})
            out += r.get("rollupDataPoints", [])
            a = b
        return out


def ymd(d):
    return {"year": d.year, "month": d.month, "day": d.day}


def iso(d):
    return f"{d['year']:04d}-{d['month']:02d}-{d['day']:02d}"


def camel(dtype):
    a, *rest = dtype.split("-")
    return a + "".join(w.capitalize() for w in rest)


def pull(api, start, end):
    """Raw API objects for local dates [start, end)."""
    s = start.isoformat()
    raw = {"rollups": {t: api.rollup(t, start, end) for t in ROLLUPS}, "daily": {}, "samples": {}}
    for t in DAILIES:
        raw["daily"][t] = api.list(t, f'{t.replace("-", "_")}.date >= "{s}"', 200)
    for t in SAMPLES:
        raw["samples"][t] = api.list(t, f'{t.replace("-", "_")}.sample_time.civil_time >= "{s}"', 200)
    # reconcile = one stream across sources (the band and Apple Health both report sleep)
    raw["sleep"] = api.list("sleep", f'sleep.interval.end_time >= "{s}T00:00:00Z"', 25, reconcile=True)
    raw["exercise"] = api.list("exercise", f'exercise.interval.civil_start_time >= "{s}"', 25)
    raw["height"] = api.list("height", None, 200)  # rarely changes → every entry, whatever the window
    return raw


# ---- nights: per-source sleep + overnight heart rate/HRV → nights/YYYY-MM-DD.json ----
# The owner's night window (local): 22:00 the evening before → 08:00 on the wake date. Sessions that
# overlap it are kept whole (start/end/stages as the source reported them); the heart-rate and HRV
# curves are cut to the window. Unlike daily/, sleep here is NOT reconciled: the band and a
# bedside sleep sensor each keep their own session, because they can disagree and the disagreement
# is the point.
NIGHT_START_H = int(os.environ.get("HEALTHOPS_NIGHT_START_H", "22"))
NIGHT_END_H = int(os.environ.get("HEALTHOPS_NIGHT_END_H", "8"))
NIGHTS_MAX = 14            # nights refreshed by a backfill (`sync N`, N > 7)
NIGHTS_REGULAR = 3        # nights refreshed by a regular sync (heart rate is ~15k points a night)
HR_BUCKET_MIN = 15
LAST_NIGHTS = {}           # last sync's nights result, merged into state.json by run_once


def night_window(wake):
    """Local naive [start, end) of the night ending on `wake` (a date)."""
    start = dt.datetime.combine(wake - dt.timedelta(days=1), dt.time(NIGHT_START_H))
    return start, dt.datetime.combine(wake, dt.time(NIGHT_END_H))


def utc_z(local_naive):
    """Local naive → RFC3339 UTC, using the container's TZ (America/New_York)."""
    return local_naive.astimezone().astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def source_key(p):
    ds = p.get("dataSource", {})
    pkg = (ds.get("application") or {}).get("packageName") or ""
    if ds.get("platform") == "FITBIT":
        return "fitbit"
    if "bedsidesensor" in pkg:
        return "sensor"
    return pkg or (ds.get("platform") or "unknown").lower()


def pull_night(api, wake):
    s, e = night_window(wake)
    a, b = utc_z(s), utc_z(e)

    def rng(f):
        return f'{f}.sample_time.physical_time >= "{a}" AND {f}.sample_time.physical_time < "{b}"'

    return {
        # every source's session ending after the window opens; overlap is checked when summarising
        "sleep": api.list("sleep", f'sleep.interval.end_time >= "{a}"', 25),
        "heart-rate": api.list("heart-rate", rng("heart_rate"), 5000),
        "heart-rate-variability": api.list("heart-rate-variability", rng("heart_rate_variability"), 1000),
    }


def _sample(p, field, value_key):
    v = p.get(field, {})
    t = v.get("sampleTime", {})
    val = num(v.get(value_key))
    if val is None or "physicalTime" not in t:
        return None
    return local(t["physicalTime"], t.get("utcOffset")), val


def summarise_night(raw, wake, day=None):
    s, e = night_window(wake)
    out = {"date": wake.isoformat(),
           "window": [s.isoformat(timespec="minutes"), e.isoformat(timespec="minutes")], "sleep": {}}

    best = {}
    for p in raw.get("sleep", []):
        v = p["sleep"]
        iv, sm = v["interval"], v.get("summary", {})
        a, b = local(iv["startTime"], iv.get("startUtcOffset")), local(iv["endTime"], iv.get("endUtcOffset"))
        overlap = (min(b, e) - max(a, s)).total_seconds() / 60
        if overlap <= 0:
            continue
        key = source_key(p)
        if key in best and best[key][0] >= overlap:
            continue
        best[key] = (overlap, {
            "start": a.isoformat(timespec="minutes"), "end": b.isoformat(timespec="minutes"),
            "minutes_in_window": round(overlap),
            "asleep_min": num(sm.get("minutesAsleep")), "awake_min": num(sm.get("minutesAwake")),
            "stages_min": {x["type"].lower(): num(x.get("minutes")) for x in sm.get("stagesSummary", [])},
            "nap": bool(v.get("metadata", {}).get("nap")),
        })
    out["sleep"] = {k: v for k, (_, v) in sorted(best.items())}

    # heart rate: the band's curve in 15-minute buckets; other sources only as a count + mean
    hr = {}
    for p in raw.get("heart-rate", []):
        x = _sample(p, "heartRate", "beatsPerMinute")
        if x and s <= x[0] < e:
            hr.setdefault(source_key(p), []).append(x)
    if hr.get("fitbit"):
        pts = hr["fitbit"]
        buckets = {}
        for t, bpm in pts:
            k = t.replace(minute=t.minute - t.minute % HR_BUCKET_MIN, second=0, microsecond=0)
            buckets.setdefault(k, []).append(bpm)
        curve = [[k.strftime("%H:%M"), round(sum(v) / len(v))] for k, v in sorted(buckets.items())]
        vals = [b for _, b in pts]
        out["heart_rate"] = {"source": "fitbit", "avg": round(sum(vals) / len(vals)), "min": min(vals),
                             "max": max(vals), "lowest_15min": min(c[1] for c in curve),
                             f"per_{HR_BUCKET_MIN}min": curve}
    for k, pts in sorted(hr.items()):
        if k != "fitbit":
            vals = [b for _, b in pts]
            out.setdefault("heart_rate_other", {})[k] = {"n": len(vals), "avg": round(sum(vals) / len(vals))}

    hrv = [x for x in (_sample(p, "heartRateVariability", "rootMeanSquareOfSuccessiveDifferencesMilliseconds")
                       for p in raw.get("heart-rate-variability", [])) if x and s <= x[0] < e]
    if hrv:
        hours = {}
        for t, ms in hrv:
            hours.setdefault(t.replace(minute=0, second=0, microsecond=0), []).append(ms)
        vals = [ms for _, ms in hrv]
        out["hrv_rmssd_ms"] = {"avg": round(sum(vals) / len(vals), 1),
                               "per_hour": [[k.strftime("%H:00"), round(sum(v) / len(v), 1)]
                                            for k, v in sorted(hours.items())]}

    if day:  # the band's one-number-a-night values, filed under the wake date in daily/
        for k in ("resting_hr", "hrv_ms", "hrv_deep_sleep_rmssd_ms", "breaths_per_min", "spo2_pct",
                  "skin_temp_vs_baseline_c"):
            if day.get(k) is not None:
                out.setdefault("daily", {})[k] = day[k]
    return out


def sync_nights(api, today, n, days_by_date):
    """Refresh nights/ for the last n wake dates; one night failing never stops the others."""
    written, errors = 0, []
    for i in range(n):
        wake = today - dt.timedelta(days=i)
        try:
            night = summarise_night(pull_night(api, wake), wake, days_by_date.get(wake.isoformat()))
        except NeedsAuth:
            raise
        except Exception as ex:  # recorded in state.json; the daily sync already succeeded
            errors.append(f"{wake}: {type(ex).__name__}: {ex}"[:200])
            continue
        if night["sleep"] or night.get("heart_rate"):
            write_json(os.path.join(STATE, "nights", f"{wake.isoformat()}.json"), night, indent=1)
            written += 1
    return written, errors


# ---- summarise: raw → one compact dict per local date ----
def num(v):
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if f != f:  # "NaN": e.g. the skin-temperature baseline before enough nights exist
        return None
    return int(f) if f == int(f) else round(f, 2)


def secs(v):
    return num(v[:-1]) if isinstance(v, str) and v.endswith("s") else None


def local(ts, offset):
    """RFC3339 UTC + '-14400s' → naive local datetime."""
    t = dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
    return t + dt.timedelta(seconds=secs(offset) or 0)


def fitbit_first(points):
    return sorted(points, key=lambda p: p.get("dataSource", {}).get("platform") != "FITBIT")


def summarise(raw):
    days = {}

    def day(d):
        return days.setdefault(d, {"date": d})

    for t, pts in raw.get("rollups", {}).items():
        for p in pts:
            d, v = day(iso(p["civilStartTime"]["date"])), p.get(camel(t), {})
            if t == "steps":
                d["steps"] = num(v.get("countSum"))
            elif t == "distance":
                d["distance_km"] = round((num(v.get("millimetersSum")) or 0) / 1e6, 2)
            elif t == "total-calories":
                d["calories_total"] = round(v.get("kcalSum") or 0)
            elif t == "active-energy-burned":
                d["calories_active"] = round(v.get("kcalSum") or 0)
            elif t == "active-zone-minutes":
                d["zone_minutes"] = {k: num(v.get(f"sumIn{n}HeartZone")) or 0
                                     for k, n in (("fat_burn", "FatBurn"), ("cardio", "Cardio"), ("peak", "Peak"))}
            elif t == "active-minutes":
                d["active_minutes"] = {x["activityLevel"].lower(): num(x.get("activeMinutesSum"))
                                       for x in v.get("activeMinutesRollupByActivityLevel", [])}
            elif t == "floors":
                d["floors"] = num(v.get("countSum"))
            elif t == "sedentary-period":
                d["sedentary_min"] = round((secs(v.get("durationSum")) or 0) / 60)
            elif t == "heart-rate":
                d["heart_rate"] = {"avg": round(v.get("beatsPerMinuteAvg") or 0),
                                   "min": num(v.get("beatsPerMinuteMin")), "max": num(v.get("beatsPerMinuteMax"))}

    for t, pts in raw.get("daily", {}).items():
        for p in reversed(fitbit_first(pts)):  # the band's value is written last and wins
            v = p.get(camel(t), {})
            if "date" not in v:
                continue
            d = day(iso(v["date"]))
            if t == "daily-resting-heart-rate":
                d["resting_hr"] = num(v.get("beatsPerMinute"))
            elif t == "daily-heart-rate-variability":
                d["hrv_ms"] = num(v.get("averageHeartRateVariabilityMilliseconds"))
                d["hrv_deep_sleep_rmssd_ms"] = num(v.get("deepSleepRootMeanSquareOfSuccessiveDifferencesMilliseconds"))
            elif t == "daily-oxygen-saturation":
                d["spo2_pct"] = {"avg": num(v.get("averagePercentage")), "low": num(v.get("lowerBoundPercentage"))}
            elif t == "daily-respiratory-rate":
                d["breaths_per_min"] = num(v.get("breathsPerMinute"))
            elif t == "daily-sleep-temperature-derivations":
                night, base = num(v.get("nightlyTemperatureCelsius")), num(v.get("baselineTemperatureCelsius"))
                d["skin_temp_c"] = night
                if night is not None and base is not None:
                    d["skin_temp_vs_baseline_c"] = round(night - base, 2)

    for t, pts in raw.get("samples", {}).items():
        for p in sorted(pts, key=lambda p: p[camel(t)]["sampleTime"]["physicalTime"]):  # latest of the day wins
            v = p[camel(t)]
            d = day(iso(v["sampleTime"]["civilTime"]["date"]))
            if t == "weight":
                d["weight_kg"] = round((v.get("weightGrams") or 0) / 1000, 1)
                # every reading with its local time: evening reads higher than morning, so a
                # trend must compare like with like
                ct = v["sampleTime"]["civilTime"].get("time") or {}
                d.setdefault("weigh_ins", []).append(
                    {"time": f'{ct.get("hours", 0):02}:{ct.get("minutes", 0):02}',
                     "kg": round((v.get("weightGrams") or 0) / 1000, 2)})
            else:
                d["body_fat_pct"] = num(v.get("percentage"))

    for p in raw.get("sleep", []):
        v = p["sleep"]
        iv, sm = v["interval"], v.get("summary", {})
        end = local(iv["endTime"], iv.get("endUtcOffset"))
        s = {"start": local(iv["startTime"], iv.get("startUtcOffset")).isoformat(timespec="minutes"),
             "end": end.isoformat(timespec="minutes"),
             "asleep_min": num(sm.get("minutesAsleep")), "awake_min": num(sm.get("minutesAwake")),
             "stages_min": {x["type"].lower(): num(x.get("minutes")) for x in sm.get("stagesSummary", [])}}
        d = day(end.date().isoformat())  # a night belongs to the day you wake up
        if v.get("metadata", {}).get("mainSleep") and "sleep" not in d:
            d["sleep"] = s
        else:
            d.setdefault("other_sleep", []).append(s)

    for p in raw.get("exercise", []):
        v = p["exercise"]
        iv, m = v["interval"], v.get("metricsSummary", {})
        start = local(iv["startTime"], iv.get("startUtcOffset"))
        z = m.get("heartRateZoneDurations", {})
        w = {"start": start.isoformat(timespec="minutes"), "type": v.get("exerciseType"),
             "name": v.get("displayName"), "active_min": round((secs(v.get("activeDuration")) or 0) / 60),
             "kcal": num(m.get("caloriesKcal")), "avg_hr": num(m.get("averageHeartRateBeatsPerMinute")),
             "zone_minutes": num(m.get("activeZoneMinutes")),
             "hr_zone_min": {k[:-4]: round((secs(x) or 0) / 60) for k, x in z.items()},
             "source": p.get("dataSource", {}).get("recordingMethod")}
        day(start.date().isoformat()).setdefault("workouts", []).append({k: x for k, x in w.items() if x is not None})

    for d in days.values():
        d.get("workouts", []).sort(key=lambda w: w["start"])
    return {k: v for k, v in sorted(days.items()) if len(v) > 1}


def profile(raw):
    """Things that aren't per-day: the latest height."""
    pts = sorted(raw.get("height", []), key=lambda p: p["height"]["sampleTime"]["physicalTime"])
    if not pts:
        return {}
    v = pts[-1]["height"]
    return {"height_cm": round((num(v.get("heightMillimeters")) or 0) / 10, 1),
            "height_recorded": iso(v["sampleTime"]["civilTime"]["date"])}


# ---- files ----
def write_json(path, obj, indent=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=indent, ensure_ascii=False)
    os.replace(tmp, path)


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def state_path():
    return os.path.join(STATE, "state.json")


def sync(days=None, today=None):
    today = today or dt.date.today()
    st = read_json(state_path(), {})
    if days is None:
        days = 7 if st.get("backfilled") else BACKFILL_DAYS
    start = today - dt.timedelta(days=days - 1)
    api = Api(access_token())
    raw = pull(api, start, today + dt.timedelta(days=1))
    write_json(os.path.join(STATE, "raw", f"{today.isoformat()}.json"),
               {"pulled_at": dt.datetime.now().isoformat(timespec="seconds"), "from": start.isoformat(), **raw})
    summary = summarise(raw)
    for d, v in summary.items():
        if d >= start.isoformat():  # sleep filtered by end time can reach one day back; leave older files alone
            write_json(os.path.join(STATE, "daily", f"{d}.json"), v, indent=1)
    prof = profile(raw)
    if prof:
        write_json(os.path.join(STATE, "profile.json"), prof, indent=1)
    recent = []
    for i in range(29, -1, -1):
        v = read_json(os.path.join(STATE, "daily", f"{(today - dt.timedelta(days=i)).isoformat()}.json"), None)
        if v:
            recent.append(v)
    write_json(os.path.join(STATE, "last30.json"), recent, indent=1)
    written, errors = sync_nights(api, today, min(days, NIGHTS_MAX if days > 7 else NIGHTS_REGULAR), summary)
    LAST_NIGHTS.clear()
    LAST_NIGHTS.update(nights_written=written, night_errors=errors or None)
    return len(summary), start


def run_once(days=None):
    st = read_json(state_path(), {})
    now = dt.datetime.now().isoformat(timespec="seconds")
    try:
        n, start = sync(days)
        st.update(last_ok=now, last_error=None, failures=0, needs_auth=False, backfilled=True,
                  last_window=f"{start.isoformat()}..today", days_written=n, **LAST_NIGHTS)
        print(f"{now} sync ok: {n} days from {start}, {LAST_NIGHTS.get('nights_written', 0)} nights",
              flush=True)
    except NeedsAuth as e:
        st.update(last_error=str(e), last_error_at=now, failures=st.get("failures", 0) + 1, needs_auth=True)
        print(f"{now} needs auth: {e}", flush=True)
    except Exception as e:  # keep the loop alive; the reason goes to state.json
        st.update(last_error=f"{type(e).__name__}: {e}"[:400], last_error_at=now, failures=st.get("failures", 0) + 1)
        print(f"{now} sync failed: {st['last_error']}", flush=True)
    st["last_attempt"] = now
    write_json(state_path(), st, indent=1)
    return st


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "loop"
    if cmd == "auth-url":
        print(auth_url())
    elif cmd == "auth-code":
        exp = auth_code(argv[2])
        print(f"token stored; refresh token expires in {exp}s" if exp else "token stored; refresh token does not expire")
    elif cmd == "sync":
        st = run_once(int(argv[2]) if len(argv) > 2 else 7)
        return 1 if st.get("last_error") else 0
    elif cmd == "status":
        print(json.dumps(read_json(state_path(), {}), indent=1))
    elif cmd == "loop":
        while True:
            st = run_once()
            # a failed run (bws or Google hiccup) retries in 10 min instead of waiting a full interval
            time.sleep(min(EVERY_S, 600) if st.get("last_error") and not st.get("needs_auth") else EVERY_S)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
