"""Python detections mirroring the KQL analytics rules in ``../queries/``.

Each rule uses the same thresholds as its KQL counterpart so the lab behaves
the same way offline (on synthetic logs from ``simulator.py``) as the query
is intended to behave in Microsoft Sentinel:

===================  =================================  =====================
Rule                 KQL file                           Threshold (lab value)
===================  =================================  =====================
Brute force          brute_force_signins.kql            >=10 failures / 10 min
                                                        per user + IP
Impossible travel    impossible_travel.kql              >900 km/h implied speed,
                                                        >=500 km between
                                                        successive successes
MFA fatigue          mfa_fatigue.kql                    >=5 MFA failures /
                                                        30 min per user
Token theft          token_theft_anomalous_token_use.kql same tokenId from
                                                        >=2 IPs and (>=2 devices
                                                        or >=2 countries) / 2 h
===================  =================================  =====================

Thresholds are lab values chosen to separate the planted attacks from the
simulated benign traffic; they are not tuned on, or validated against, any
real tenant. See README.md ("Honest scope / limitations").

Usage:
    python -m src.simulator --seed 42 --output logs.jsonl
    python -m src.detector logs.jsonl
    python -m src.detector --demo          # simulate (seed 42) + detect
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

# --- Thresholds: keep in sync with queries/*.kql ---------------------------
BRUTE_FORCE_FAILURE_THRESHOLD = 10
BRUTE_FORCE_WINDOW = timedelta(minutes=10)

IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH = 900.0
IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM = 500.0

MFA_FATIGUE_DENIED_THRESHOLD = 5
MFA_FATIGUE_WINDOW = timedelta(minutes=30)
MFA_FAILURE_CODES = {500121, 50074}

TOKEN_THEFT_WINDOW = timedelta(hours=2)

SUCCESS = 0


def _parse_time(event: dict[str, Any]) -> datetime:
    raw = event["timestamp"]
    # Simulator emits "...Z"; accept explicit offsets too.
    return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)


def _finding(
    detection: str,
    mitre_technique: str,
    user: str,
    first_seen: datetime,
    last_seen: datetime,
    severity: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    return {
        "detection": detection,
        "mitreTechnique": mitre_technique,
        "userPrincipalName": user,
        "firstSeen": first_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lastSeen": last_seen.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "severity": severity,
        "evidence": evidence,
    }


def _bursts(
    events: list[dict[str, Any]], window: timedelta, threshold: int
) -> list[list[dict[str, Any]]]:
    """Sliding-window bursts: maximal runs where >=threshold events fall
    inside `window`. After a burst is emitted, scanning resumes after it so
    one attack produces one finding, not one per overlapping window."""
    bursts: list[list[dict[str, Any]]] = []
    times = [_parse_time(e) for e in events]
    i = 0
    while i < len(events):
        j = i
        while j < len(events) and times[j] - times[i] <= window:
            j += 1
        if j - i >= threshold:
            bursts.append(events[i:j])
            i = j
        else:
            i += 1
    return bursts


def detect_brute_force(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Mirror of queries/brute_force_signins.kql (T1110.001)."""
    failures: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    successes: dict[tuple[str, str], list[datetime]] = defaultdict(list)
    for e in events:
        key = (e["userPrincipalName"], e["ipAddress"])
        if e["resultType"] == SUCCESS:
            successes[key].append(_parse_time(e))
        else:
            failures[key].append(e)

    findings = []
    for (user, ip), group in sorted(failures.items()):
        group.sort(key=_parse_time)
        for burst in _bursts(group, BRUTE_FORCE_WINDOW, BRUTE_FORCE_FAILURE_THRESHOLD):
            first, last = _parse_time(burst[0]), _parse_time(burst[-1])
            success_after = any(
                last <= t <= last + timedelta(minutes=30)
                for t in successes.get((user, ip), [])
            )
            findings.append(_finding(
                "Brute force sign-ins", "T1110.001", user, first, last,
                severity="high" if success_after else "medium",
                evidence={
                    "ipAddress": ip,
                    "failureCount": len(burst),
                    "windowMinutes": int(BRUTE_FORCE_WINDOW.total_seconds() // 60),
                    "failureCodes": sorted({e["resultType"] for e in burst}),
                    "successAfterFailures": success_after,
                },
            ))
    return findings


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius_km = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * radius_km * math.asin(math.sqrt(a))


def detect_impossible_travel(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Mirror of queries/impossible_travel.kql (T1078)."""
    by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in events:
        if e["resultType"] == SUCCESS:
            by_user[e["userPrincipalName"]].append(e)

    findings = []
    for user, group in sorted(by_user.items()):
        group.sort(key=_parse_time)
        for prev, curr in zip(group, group[1:]):
            elapsed_h = (_parse_time(curr) - _parse_time(prev)).total_seconds() / 3600.0
            if elapsed_h <= 0:
                continue
            p_loc, c_loc = prev["location"], curr["location"]
            distance = _haversine_km(
                p_loc["latitude"], p_loc["longitude"],
                c_loc["latitude"], c_loc["longitude"],
            )
            if distance < IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM:
                continue
            speed = distance / elapsed_h
            if speed <= IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH:
                continue
            findings.append(_finding(
                "Impossible travel", "T1078", user,
                _parse_time(prev), _parse_time(curr),
                severity="high",
                evidence={
                    "fromCity": p_loc["city"],
                    "fromCountry": p_loc["countryOrRegion"],
                    "fromIpAddress": prev["ipAddress"],
                    "toCity": c_loc["city"],
                    "toCountry": c_loc["countryOrRegion"],
                    "toIpAddress": curr["ipAddress"],
                    "distanceKm": round(distance, 1),
                    "elapsedHours": round(elapsed_h, 2),
                    "impliedSpeedKmh": round(speed, 1),
                },
            ))
    return findings


def _is_mfa_failure(event: dict[str, Any]) -> bool:
    if event["resultType"] in MFA_FAILURE_CODES:
        return True
    reason = (event.get("status") or {}).get("failureReason", "")
    return "mfa denied" in reason.lower() or event.get("mfaResult") == "denied"


def detect_mfa_fatigue(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Mirror of queries/mfa_fatigue.kql (T1621)."""
    failures: dict[str, list[dict[str, Any]]] = defaultdict(list)
    successes: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in events:
        if e["resultType"] == SUCCESS:
            successes[e["userPrincipalName"]].append(e)
        elif _is_mfa_failure(e):
            failures[e["userPrincipalName"]].append(e)

    findings = []
    for user, group in sorted(failures.items()):
        group.sort(key=_parse_time)
        for burst in _bursts(group, MFA_FATIGUE_WINDOW, MFA_FATIGUE_DENIED_THRESHOLD):
            first, last = _parse_time(burst[0]), _parse_time(burst[-1])
            success_after = [
                e for e in successes.get(user, [])
                if last <= _parse_time(e) <= last + timedelta(hours=1)
            ]
            findings.append(_finding(
                "MFA fatigue", "T1621", user, first, last,
                severity="high" if success_after else "medium",
                evidence={
                    "mfaFailureCount": len(burst),
                    "windowMinutes": int(MFA_FATIGUE_WINDOW.total_seconds() // 60),
                    "sourceIpAddresses": sorted({e["ipAddress"] for e in burst}),
                    "successAfterDenials": bool(success_after),
                    "successIpAddress": (
                        success_after[0]["ipAddress"] if success_after else None
                    ),
                },
            ))
    return findings


def detect_token_theft(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Mirror of queries/token_theft_anomalous_token_use.kql (T1550.001)."""
    by_token: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for e in events:
        token = e.get("tokenId") or e.get("sessionId")
        if e["resultType"] == SUCCESS and token:
            by_token[(e["userPrincipalName"], token)].append(e)

    findings = []
    for (user, token), group in sorted(by_token.items()):
        group.sort(key=_parse_time)
        # Check each event as the start of a 2 h window; emit at most once
        # per token so a replayed session is a single finding.
        for start_idx, start_event in enumerate(group):
            start = _parse_time(start_event)
            window_events = [
                e for e in group[start_idx:]
                if _parse_time(e) - start <= TOKEN_THEFT_WINDOW
            ]
            ips = {e["ipAddress"] for e in window_events}
            devices = {e["deviceId"] for e in window_events}
            countries = {e["location"]["countryOrRegion"] for e in window_events}
            if len(ips) >= 2 and (len(devices) >= 2 or len(countries) >= 2):
                findings.append(_finding(
                    "Anomalous token use (possible token theft)", "T1550.001",
                    user, start, _parse_time(window_events[-1]),
                    severity="high",
                    evidence={
                        "tokenId": token,
                        "eventCount": len(window_events),
                        "distinctIpAddresses": sorted(ips),
                        "distinctDevices": sorted(devices),
                        "distinctCountries": sorted(countries),
                    },
                ))
                break
    return findings


DETECTORS = (
    detect_brute_force,
    detect_impossible_travel,
    detect_mfa_fatigue,
    detect_token_theft,
)


def detect(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run all four detections; findings sorted by first-seen time."""
    event_list = list(events)
    findings: list[dict[str, Any]] = []
    for detector in DETECTORS:
        findings.extend(detector(event_list))
    findings.sort(key=lambda f: (f["firstSeen"], f["detection"], f["userPrincipalName"]))
    return findings


def load_events(path: str) -> list[dict[str, Any]]:
    """Load events from a JSON array file or a JSONL file ('-' = stdin)."""
    text = sys.stdin.read() if path == "-" else open(path, encoding="utf-8").read()
    text = text.strip()
    if not text:
        return []
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", nargs="?", help="JSONL/JSON log file, or - for stdin")
    parser.add_argument("--demo", action="store_true",
                        help="simulate seeded logs (seed 42, attacks planted) and detect")
    args = parser.parse_args(argv)

    if args.demo:
        # Import here so `python src/detector.py file` works without package context.
        try:
            from src.simulator import generate_logs
        except ImportError:  # running inside src/ directly
            from simulator import generate_logs  # type: ignore[no-redef]
        events = generate_logs(seed=42, include_attacks=True)
    elif args.input:
        events = load_events(args.input)
    else:
        parser.error("give an input file or --demo")

    findings = detect(events)
    print(json.dumps(findings, indent=2))
    print(f"{len(findings)} finding(s) from {len(events)} events", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
