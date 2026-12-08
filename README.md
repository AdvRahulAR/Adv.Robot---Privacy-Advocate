# Adv.Robot - Privacy Advocate

Technical evidence tooling for privacy-compliance work: analyse Android APKs, Windows executables and captured traffic to find tracking that goes beyond what an app disclosed and obtained consent for, and produce a hashed, reproducible evidence record.

## Quick start

```bash
./setup.sh                       # system tools + jadx + apktool + python deps (cloud environment / Linux, run as root)
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m audit analyze samples/app.apk --declared declared.json
.venv/bin/python -m audit har capture.har --declared declared.json
.venv/bin/python -m audit pcapdroid capture.csv --package com.example.app --phase "P1 first launch" --declared declared.json
.venv/bin/python -m audit verify out/<name>_<sha12>
.venv/bin/python -m audit dashboard out/<name>_<sha12>   # static HTML dashboard
.venv/bin/python -m pytest
```

See [docs/WORKFLOW.md](docs/WORKFLOW.md) for the full audit process, [templates/](templates/) for the declaration and chain-of-custody forms.

## What it reports
- **APK:** permissions mapped to data categories, embedded tracker/ad/analytics SDKs, hosts, manifest metadata, cleartext-traffic setting, signing certificate.
- **Windows PE:** imported-API capabilities (hardware fingerprinting, keystroke/screen/clipboard capture, process enumeration, networking), embedded hosts and tracker domains, version info, signing status.
- **PCAPdroid CSV:** servers contacted (SNI / DNS), connection counts, bytes and first/last seen per server, tracker matches, per-phase labels. Host-level only.
- **HAR:** hosts contacted, tracker matches, identifier-like fields sent (advertising ID, device ID, location, email).
- **Declared vs detected:** each finding is classified `declared`, `generic_disclosure`, `undeclared`, `unverified`, `capability` or `observed`.
- **Dashboard:** `audit dashboard` builds a self-contained static page (summary tiles, declared-vs-detected table, charts, filterable findings). Do not publish it somewhere public if it names a third party.
- **Evidence integrity:** `custody.json` holds sample hashes, tool versions and output hashes; `audit verify` detects edits.

## Limits
Static presence is capability, not proof of transmission. Matching against the declaration is heuristic and every finding needs human review. Obfuscated or dynamically loaded code can evade signature matching. Not legal advice.

## Safety
Do not commit third-party binaries or captures; `samples/` and `out/` are git-ignored.
