"""Synthetic Microsoft Entra ID sign-in log simulator.

Generates deterministic (seeded) sign-in events shaped loosely like rows from
the ``SigninLogs`` table in Microsoft Sentinel / Log Analytics, so the Python
detections in ``detector.py`` (which mirror the KQL in ``../queries/``) can be
exercised without a live tenant.

This is synthetic data only. Field names and result codes follow the public
Entra ID sign-in log schema (e.g. ResultType 0 = success, 50126 = invalid
credentials, 500121 = MFA failure), but no real tenant data is used and the
distributions are invented for a lab, not measured from production.

Usage:
    python -m src.simulator --seed 42 --output logs.jsonl
    python -m src.simulator --seed 42 --benign-only --format json --output logs.json
    python src/simulator.py --seed 7            # writes JSONL to stdout
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

# Fixed base time keeps seeded output byte-for-byte reproducible.
BASE_TIME = datetime(2027, 1, 4, 8, 0, 0, tzinfo=timezone.utc)  # a Monday

# (city, country, latitude, longitude, a plausible home/office IP prefix)
LOCATIONS = {
    "toronto": ("Toronto", "CA", 43.6532, -79.3832, "198.51.100."),
    "oshawa": ("Oshawa", "CA", 43.8971, -78.8658, "198.51.101."),
    "vancouver": ("Vancouver", "CA", 49.2827, -123.1207, "198.51.102."),
    "london": ("London", "GB", 51.5074, -0.1278, "203.0.113."),
    "frankfurt": ("Frankfurt", "DE", 50.1109, 8.6821, "203.0.114."),
    "seattle": ("Seattle", "US", 47.6062, -122.3321, "192.0.2."),
}
# Note: IPs use TEST-NET ranges (RFC 5737: 192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24) so no real host is ever referenced. 198.51.101/102 and
# 203.0.114 are adjacent illustrative values in the same spirit.

USERS = [
    ("alice@example.com", "toronto"),
    ("bob@example.com", "oshawa"),
    ("carol@example.com", "toronto"),
    ("dave@example.com", "vancouver"),
    ("erin@example.com", "toronto"),
    ("frank@example.com", "oshawa"),
]

APPS = ["Microsoft 365", "Outlook Web App", "Azure Portal", "SharePoint Online"]
CLIENTS = ["Browser", "Mobile Apps and Desktop clients", "Exchange ActiveSync"]

# Entra ID result codes used here.
SUCCESS = 0
INVALID_CREDENTIALS = 50126
MFA_FAILED = 500121  # authentication failed during strong authentication


def _event(
    rng: random.Random,
    *,
    when: datetime,
    user: str,
    location_key: str,
    ip_suffix: int,
    result_type: int,
    device_id: str,
    session_id: str | None = None,
    token_id: str | None = None,
    failure_reason: str = "",
    mfa_result: str = "not_required",
) -> dict[str, Any]:
    city, country, lat, lon, prefix = LOCATIONS[location_key]
    # Deterministic IDs derived from the seeded RNG (uuid4 would break seeding).
    session_id = session_id or str(uuid.UUID(int=rng.getrandbits(128), version=4))
    token_id = token_id or str(uuid.UUID(int=rng.getrandbits(128), version=4))
    return {
        "timestamp": when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "userPrincipalName": user,
        "ipAddress": f"{prefix}{ip_suffix}",
        "location": {
            "city": city,
            "countryOrRegion": country,
            "latitude": lat,
            "longitude": lon,
        },
        "deviceId": device_id,
        "appDisplayName": rng.choice(APPS),
        "clientAppUsed": rng.choice(CLIENTS),
        "resultType": result_type,
        "status": {
            "errorCode": result_type,
            "failureReason": failure_reason,
        },
        "authenticationRequirement": (
            "multiFactorAuthentication" if mfa_result != "not_required"
            else "singleFactorAuthentication"
        ),
        "mfaResult": mfa_result,  # success | denied | not_required (lab field)
        "sessionId": session_id,
        "tokenId": token_id,
        "riskLevelDuringSignIn": "none",
        "conditionalAccessStatus": "success" if result_type == SUCCESS else "notApplied",
        "isInteractive": True,
    }


# Day offset (from BASE_TIME) on which each victim's planted attack occurs.
# Benign events for a victim are kept off their attack day so each planted
# pattern exercises exactly one detection in the demo, instead of e.g. a
# brute-force success in Frankfurt also looking like impossible travel
# against a benign Toronto sign-in an hour later. (In a real tenant those
# overlapping alerts would be expected and would need correlation.)
ATTACK_DAY_BY_USER = {
    "alice@example.com": 1,   # brute force
    "bob@example.com": 2,     # impossible travel
    "carol@example.com": 3,   # MFA fatigue
    "dave@example.com": 4,    # token theft
}


def _benign_events(rng: random.Random, count: int) -> list[dict[str, Any]]:
    """Ordinary traffic: each user stays in their home city on one device,
    mostly succeeds, occasionally mistypes a password once or twice."""
    events: list[dict[str, Any]] = []
    devices = {user: f"device-{user.split('@')[0]}-laptop" for user, _ in USERS}
    for _ in range(count):
        user, home = rng.choice(USERS)
        day = rng.randrange(5)
        if ATTACK_DAY_BY_USER.get(user) == day:
            day = (day + 1) % 5
        # Spread over ~5 working days, daytime hours.
        when = BASE_TIME + timedelta(
            days=day,
            hours=rng.randrange(10),
            minutes=rng.randrange(60),
            seconds=rng.randrange(60),
        )
        roll = rng.random()
        if roll < 0.92:
            events.append(_event(
                rng, when=when, user=user, location_key=home,
                ip_suffix=rng.choice([10, 11, 12]),  # small stable IP pool
                result_type=SUCCESS, device_id=devices[user],
                mfa_result=rng.choice(["success", "not_required"]),
            ))
        elif roll < 0.98:
            events.append(_event(
                rng, when=when, user=user, location_key=home,
                ip_suffix=rng.choice([10, 11, 12]),
                result_type=INVALID_CREDENTIALS, device_id=devices[user],
                failure_reason="Invalid username or password",
            ))
        else:
            # A single denied/failed MFA prompt, then the user retries later.
            events.append(_event(
                rng, when=when, user=user, location_key=home,
                ip_suffix=rng.choice([10, 11, 12]),
                result_type=MFA_FAILED, device_id=devices[user],
                failure_reason="MFA denied by user", mfa_result="denied",
            ))
    return events


def _plant_brute_force(rng: random.Random) -> list[dict[str, Any]]:
    """14 failed sign-ins for alice from one external IP in ~7 minutes,
    followed by a success from the same IP (password eventually guessed)."""
    start = BASE_TIME + timedelta(days=1, hours=2)  # Tue 10:00 UTC
    events = [
        _event(
            rng, when=start + timedelta(seconds=30 * i),
            user="alice@example.com", location_key="frankfurt", ip_suffix=66,
            result_type=INVALID_CREDENTIALS, device_id="device-unknown",
            failure_reason="Invalid username or password",
        )
        for i in range(14)
    ]
    events.append(_event(
        rng, when=start + timedelta(minutes=8),
        user="alice@example.com", location_key="frankfurt", ip_suffix=66,
        result_type=SUCCESS, device_id="device-unknown",
    ))
    return events


def _plant_impossible_travel(rng: random.Random) -> list[dict[str, Any]]:
    """bob signs in successfully in Toronto, then in London 45 minutes later
    (~5,700 km away — an implied speed no flight can match)."""
    start = BASE_TIME + timedelta(days=2, hours=1)  # Wed 09:00 UTC
    return [
        _event(
            rng, when=start, user="bob@example.com", location_key="toronto",
            ip_suffix=10, result_type=SUCCESS,
            device_id="device-bob-laptop", mfa_result="success",
        ),
        _event(
            rng, when=start + timedelta(minutes=45),
            user="bob@example.com", location_key="london", ip_suffix=99,
            result_type=SUCCESS, device_id="device-unknown-2",
            mfa_result="success",
        ),
    ]


def _plant_mfa_fatigue(rng: random.Random) -> list[dict[str, Any]]:
    """carol gets 8 denied MFA prompts in ~16 minutes from an external IP,
    then one is approved (the fatigue payoff)."""
    start = BASE_TIME + timedelta(days=3, hours=3)  # Thu 11:00 UTC
    events = [
        _event(
            rng, when=start + timedelta(minutes=2 * i),
            user="carol@example.com", location_key="frankfurt", ip_suffix=77,
            result_type=MFA_FAILED, device_id="device-unknown-3",
            failure_reason="MFA denied by user", mfa_result="denied",
        )
        for i in range(8)
    ]
    events.append(_event(
        rng, when=start + timedelta(minutes=18),
        user="carol@example.com", location_key="frankfurt", ip_suffix=77,
        result_type=SUCCESS, device_id="device-unknown-3",
        mfa_result="success",
    ))
    return events


def _plant_token_theft(rng: random.Random) -> list[dict[str, Any]]:
    """dave's session/token, issued in Vancouver, is replayed 20 minutes
    later from Seattle on a different device — same tokenId, new IP/device/
    country, and no fresh MFA (the token is already post-authentication).
    Seattle is close enough to Vancouver (<500 km) that this does not also
    trip impossible travel, isolating the token-reuse signal."""
    start = BASE_TIME + timedelta(days=4, hours=2)  # Fri 10:00 UTC
    shared_session = str(uuid.UUID(int=rng.getrandbits(128), version=4))
    shared_token = str(uuid.UUID(int=rng.getrandbits(128), version=4))
    return [
        _event(
            rng, when=start, user="dave@example.com",
            location_key="vancouver", ip_suffix=10,
            result_type=SUCCESS, device_id="device-dave-laptop",
            session_id=shared_session, token_id=shared_token,
            mfa_result="success",
        ),
        _event(
            rng, when=start + timedelta(minutes=20),
            user="dave@example.com", location_key="seattle", ip_suffix=55,
            result_type=SUCCESS, device_id="device-unknown-4",
            session_id=shared_session, token_id=shared_token,
            mfa_result="not_required",
        ),
    ]


PLANTED_ATTACKS = {
    "brute_force": _plant_brute_force,
    "impossible_travel": _plant_impossible_travel,
    "mfa_fatigue": _plant_mfa_fatigue,
    "token_theft": _plant_token_theft,
}


def generate_logs(
    seed: int = 42,
    benign_count: int = 200,
    include_attacks: bool = True,
) -> list[dict[str, Any]]:
    """Return a time-sorted list of synthetic sign-in events.

    Same seed + same arguments => identical output (deterministic).
    """
    rng = random.Random(seed)
    events = _benign_events(rng, benign_count)
    if include_attacks:
        for plant in PLANTED_ATTACKS.values():
            events.extend(plant(rng))
    events.sort(key=lambda e: (e["timestamp"], e["userPrincipalName"], e["ipAddress"]))
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--benign-count", type=int, default=200)
    parser.add_argument("--benign-only", action="store_true",
                        help="omit the planted attack patterns")
    parser.add_argument("--format", choices=["jsonl", "json"], default="jsonl")
    parser.add_argument("--output", default="-", help="output path, or - for stdout")
    args = parser.parse_args(argv)

    events = generate_logs(
        seed=args.seed,
        benign_count=args.benign_count,
        include_attacks=not args.benign_only,
    )
    if args.format == "json":
        text = json.dumps(events, indent=2) + "\n"
    else:
        text = "".join(json.dumps(e) + "\n" for e in events)

    if args.output == "-":
        sys.stdout.write(text)
    else:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote {len(events)} events to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
