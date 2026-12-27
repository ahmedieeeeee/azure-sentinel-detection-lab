# Azure Sentinel Detection Lab — Entra ID Sign-in Detections

**Author:** Syed Ahmed Rizwan — MITS-AI (Master of Information Technology
Security – Artificial Intelligence in Security), Ontario Tech University,
expected December 2027.

A small, self-contained detection-engineering lab for identity attacks
against Microsoft Entra ID: four KQL analytics rules for Microsoft Sentinel,
a Python simulator that generates synthetic Entra ID sign-in logs with each
attack pattern planted in benign traffic, and Python detections that mirror
the KQL so the rules can be tested offline without a live tenant.

## What this does

Four detections, each implemented twice — once as KQL for Sentinel
(`queries/`) and once in Python (`src/detector.py`) with the same thresholds:

| Detection | Signal | KQL | Python |
|---|---|---|---|
| Brute-force sign-ins | ≥10 failed sign-ins for one user from one IP in 10 min; flags a success shortly after the burst | `queries/brute_force_signins.kql` | `detect_brute_force` |
| Impossible travel | Two successive successful sign-ins ≥500 km apart implying >900 km/h travel | `queries/impossible_travel.kql` | `detect_impossible_travel` |
| MFA fatigue | ≥5 denied/failed MFA prompts for one user in 30 min; flags a success after the burst | `queries/mfa_fatigue.kql` | `detect_mfa_fatigue` |
| Token theft / anomalous token use | Same session/token used from ≥2 IPs and (≥2 devices or ≥2 countries) within 2 h | `queries/token_theft_anomalous_token_use.kql` | `detect_token_theft` |

The simulator (`src/simulator.py`) generates seeded, deterministic synthetic
sign-in events shaped loosely like `SigninLogs` rows: 200 benign events by
default (six users signing in from their home cities, mostly succeeding,
occasionally mistyping a password or denying one MFA prompt) plus four
planted attacks — a 14-attempt brute force against `alice@example.com`
followed by a success, `bob@example.com` signing in from Toronto and then
London 45 minutes later, 8 denied MFA prompts for `carol@example.com`
followed by an approval, and `dave@example.com`'s token being replayed from
Seattle 20 minutes after it was issued in Vancouver. Each finding carries
the user, time window, severity, evidence fields, and its MITRE ATT&CK
technique.

## What I learned

- **Detection logic is mostly threshold + window + grouping choices.**
  Writing each rule in KQL and then re-implementing it in Python forced me
  to be explicit about those choices (e.g. grouping brute force by
  user *and* IP, which deliberately does not catch password spraying).
- **The success after the failures is the triage signal.** A burst of
  failures or denied MFA prompts matters, but a success right after it is
  what separates "attack in progress" from "account likely compromised" —
  so both rules surface that as an explicit flag and raise severity.
- **MFA doesn't stop token theft.** A replayed session token is already
  post-authentication, so the control has to be token/session anomaly
  detection (plus revocation), not another MFA prompt. This changed how I
  think about AiTM phishing response: reset sessions, not just passwords.
- **False positives come from the environment, not the math.** VPN egress,
  mobile IP changes, IP-geolocation error, and users with new phones are
  what would make these rules noisy in a real tenant — hence the tuning
  notes and allowlisting guidance in each KQL file.
- **Synthetic data tests logic, not realism.** Seeded data proves the rules
  fire on the patterns I planted and stay quiet on the benign traffic I
  invented. It says nothing about detection rates in production.

## Real-world use

In a real Sentinel workspace, each KQL file would become a scheduled
analytics rule over the `SigninLogs` table (Microsoft Entra ID connector),
with `UserPrincipalName` and `IPAddress` mapped as entities, tuned against
a few weeks of tenant baseline, and paired with a playbook: for brute force
and MFA fatigue, verify with the user and check for a success from a new
device/IP; for impossible travel, check VPN egress and known travel; for
token theft, revoke sessions/refresh tokens and force re-authentication.
These rules complement — not replace — Entra ID Protection's built-in risk
detections and Conditional Access; their value is transparency and
tunability. Prevention still matters more: phishing-resistant MFA,
number matching in Authenticator, Conditional Access, and token binding /
Continuous Access Evaluation where available.

## Architecture / how to run

```
azure-sentinel-detection-lab/
├── queries/                          # KQL for Microsoft Sentinel
│   ├── brute_force_signins.kql
│   ├── impossible_travel.kql
│   ├── mfa_fatigue.kql
│   └── token_theft_anomalous_token_use.kql
├── src/
│   ├── simulator.py                  # seeded synthetic Entra ID sign-in logs
│   └── detector.py                   # Python mirror of the KQL rules
└── tests/
    └── test_detection_lab.py         # unittest, stdlib only
```

No dependencies beyond Python 3.10+ standard library. No API keys, no
network calls, no live tenant.

```bash
# 1. Generate synthetic logs (JSONL by default; --format json also works)
python3 -m src.simulator --seed 42 --output logs.jsonl

# 2. Run the detections over them
python3 -m src.detector logs.jsonl

# …or do both in one step (seed 42, attacks planted):
python3 -m src.detector --demo

# Benign-only data (should produce zero findings):
python3 -m src.simulator --seed 42 --benign-only --output benign.jsonl
python3 -m src.detector benign.jsonl

# Tests
python3 -m unittest discover -s tests -v
```

With the default seed the demo produces 228 events (200 benign + 28 planted)
and exactly 4 findings — one per rule, each `high` severity because each
planted attack ends in a success or a token replay. Benign-only data
produces 0 findings. These are properties of the synthetic dataset, not
performance claims about any real environment.

Each KQL file is self-documenting: purpose, MITRE technique, required
tables/columns, and tuning notes are in its header comment.

## MITRE ATT&CK mapping

| Detection | Technique | Tactic | Why it maps there |
|---|---|---|---|
| Brute-force sign-ins | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | Credential Access | Repeated password attempts against one account from one source |
| Impossible travel | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | Initial Access / Persistence | A legitimate account used from a location it cannot physically have reached |
| MFA fatigue | [T1621](https://attack.mitre.org/techniques/T1621/) Multi-Factor Authentication Request Generation | Credential Access | Spamming MFA push requests until the user approves one |
| Token theft / anomalous token use | [T1550.001](https://attack.mitre.org/techniques/T1550/001/) Application Access Token | Defense Evasion / Lateral Movement | Replaying a stolen session/access token instead of authenticating |

Related techniques noted in the KQL headers: T1110.003 Password Spraying
(deliberately out of scope for the brute-force rule), T1539 Steal Web
Session Cookie (how the token is often obtained).

## Honest scope / limitations

- **Synthetic data only.** All users, IPs (TEST-NET ranges), devices, and
  events are invented. Benign behaviour is a simple model — users stay in
  one city on one device — so the zero-false-positive result on benign data
  is expected by construction and proves little about a real tenant.
- **KQL not run against live Sentinel.** The queries were written from the
  public `SigninLogs` schema and reviewed by hand; they have not been
  executed in a Sentinel workspace. Column names (especially the
  session/token identifier and `LocationDetails.geoCoordinates`), result
  codes, and failure-reason strings must be validated against a real tenant
  before use — each file says so in its header.
- **Thresholds are lab values.** 10 failures/10 min, 900 km/h, 5 MFA
  denials/30 min, and the 2 h token window were chosen to separate the
  planted attacks from the simulated benign traffic. Real thresholds need
  baselining per tenant, allowlists (VPN egress, scanners, service
  accounts), and suppression logic this lab does not implement.
- **Coverage gaps by design.** No password-spraying rule, no
  non-interactive sign-in analysis, no risk-score (`RiskLevelDuringSignIn`)
  correlation, no alert correlation/deduplication across rules. In a real
  tenant one incident would often fire several of these rules at once; the
  simulator keeps victims' benign traffic off their attack day so the demo
  shows one finding per rule.
- **No fabricated metrics.** The only numbers claimed here are the ones the
  code produces on its own synthetic data (event/finding counts above, and
  the test suite), which anyone can reproduce with the commands given.

## License

MIT — see [LICENSE](LICENSE).
