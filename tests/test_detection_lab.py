"""Tests for the simulator + detector. Stdlib only (unittest).

Run from the project root:
    python -m unittest discover -s tests -v
    # or, if pytest is available:
    python -m pytest tests/ -v
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.detector import (  # noqa: E402
    detect,
    detect_brute_force,
    detect_impossible_travel,
    detect_mfa_fatigue,
    detect_token_theft,
)
from src.simulator import generate_logs  # noqa: E402


def findings_by_detection(findings):
    grouped = {}
    for f in findings:
        grouped.setdefault(f["detection"], []).append(f)
    return grouped


class TestSimulator(unittest.TestCase):
    def test_deterministic_for_same_seed(self):
        self.assertEqual(generate_logs(seed=42), generate_logs(seed=42))

    def test_different_seed_differs(self):
        self.assertNotEqual(generate_logs(seed=42), generate_logs(seed=7))

    def test_events_are_time_sorted_and_json_serialisable(self):
        events = generate_logs(seed=42)
        timestamps = [e["timestamp"] for e in events]
        self.assertEqual(timestamps, sorted(timestamps))
        json.dumps(events)  # must not raise

    def test_benign_only_has_no_planted_attack_ips(self):
        events = generate_logs(seed=42, include_attacks=False)
        self.assertEqual(len(events), 200)
        # Planted attacks use Frankfurt/London/Seattle; benign users stay home.
        countries = {e["location"]["countryOrRegion"] for e in events}
        self.assertEqual(countries, {"CA"})

    def test_attack_dataset_is_benign_plus_planted(self):
        benign = generate_logs(seed=42, include_attacks=False)
        full = generate_logs(seed=42, include_attacks=True)
        self.assertGreater(len(full), len(benign))


class TestDetectionsOnPlantedAttacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = generate_logs(seed=42, include_attacks=True)
        cls.findings = detect(cls.events)
        cls.grouped = findings_by_detection(cls.findings)

    def test_brute_force_fires(self):
        hits = detect_brute_force(self.events)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["userPrincipalName"], "alice@example.com")
        self.assertEqual(hit["mitreTechnique"], "T1110.001")
        self.assertGreaterEqual(hit["evidence"]["failureCount"], 10)
        self.assertTrue(hit["evidence"]["successAfterFailures"])

    def test_impossible_travel_fires(self):
        hits = detect_impossible_travel(self.events)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["userPrincipalName"], "bob@example.com")
        self.assertEqual(hit["mitreTechnique"], "T1078")
        self.assertGreater(hit["evidence"]["impliedSpeedKmh"], 900)
        self.assertEqual(hit["evidence"]["toCountry"], "GB")

    def test_mfa_fatigue_fires(self):
        hits = detect_mfa_fatigue(self.events)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["userPrincipalName"], "carol@example.com")
        self.assertEqual(hit["mitreTechnique"], "T1621")
        self.assertGreaterEqual(hit["evidence"]["mfaFailureCount"], 5)
        self.assertTrue(hit["evidence"]["successAfterDenials"])

    def test_token_theft_fires(self):
        hits = detect_token_theft(self.events)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["userPrincipalName"], "dave@example.com")
        self.assertEqual(hit["mitreTechnique"], "T1550.001")
        self.assertEqual(set(hit["evidence"]["distinctCountries"]), {"CA", "US"})
        self.assertGreaterEqual(len(hit["evidence"]["distinctIpAddresses"]), 2)
        self.assertGreaterEqual(len(hit["evidence"]["distinctDevices"]), 2)

    def test_exactly_one_finding_per_rule_on_seed_42(self):
        self.assertEqual(len(self.findings), 4)
        self.assertEqual(
            set(self.grouped),
            {
                "Brute force sign-ins",
                "Impossible travel",
                "MFA fatigue",
                "Anomalous token use (possible token theft)",
            },
        )

    def test_each_rule_fires_across_seeds(self):
        for seed in (1, 7, 123, 2027):
            grouped = findings_by_detection(
                detect(generate_logs(seed=seed, include_attacks=True))
            )
            for name in (
                "Brute force sign-ins",
                "Impossible travel",
                "MFA fatigue",
                "Anomalous token use (possible token theft)",
            ):
                self.assertIn(name, grouped, f"{name} missing for seed {seed}")


class TestBenignOnlyFalsePositives(unittest.TestCase):
    def test_no_findings_on_benign_only_seed_42(self):
        events = generate_logs(seed=42, include_attacks=False)
        self.assertEqual(detect(events), [])

    def test_no_findings_on_benign_only_across_seeds(self):
        for seed in (1, 7, 42, 123, 2027):
            events = generate_logs(seed=seed, include_attacks=False)
            self.assertEqual(detect(events), [], f"false positive for seed {seed}")

    def test_no_findings_on_empty_input(self):
        self.assertEqual(detect([]), [])


if __name__ == "__main__":
    unittest.main()
