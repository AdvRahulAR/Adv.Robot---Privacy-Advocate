# Privacy audit workflow

Goal: establish, with reproducible evidence, whether an app collects or shares data beyond what it disclosed to the user and obtained consent for.

## 0. Before you start
- Obtain the sample lawfully (official store or the vendor's own distribution) and record where and when. Fill in `templates/chain_of_custody.md`.
- Confirm with counsel that your analysis method is permitted for your purpose and jurisdiction (terms of use, IT Act, Copyright Act exceptions). Do not circumvent access controls or analyse other people's data.

## 1. Capture the declaration (what the user was told)
- Save the privacy policy page as PDF and note its URL, version and retrieval date.
- Record the consent flow at first launch (screenshots / screen recording): what was shown, what was pre-ticked, what happened if the user declined.
- Write `declared.json` from `templates/declared.example.json`: trackers, permissions, data categories and domains the notice discloses. Be literal: if the policy does not mention it, it is not declared.

## 2. Static analysis
```bash
python -m audit analyze samples/app.apk --declared declared.json --out out
python -m audit analyze samples/app.exe --declared declared.json --out out
```
Produces `out/<name>_<sha12>/` with `report.md`, `findings.json`, `analysis.json`, `custody.json`. For APKs it reports permissions, embedded tracker SDKs (class names and strings), embedded hosts and manifest metadata. For PE files it reports imported-API capabilities (fingerprinting, input/screen/clipboard capture, networking), embedded hosts and tracker domains.

For deeper manual review, decompile and read the code yourself:
```bash
jadx -d work/app_jadx samples/app.apk
apktool d samples/app.apk -o work/app_apktool
```

## 3. Dynamic verification (confirm transmission)
Static findings show capability. To show data actually left the device:
1. Run the app on a test device or emulator behind mitmproxy, **with a fresh install and before granting consent**, then repeat after declining and after accepting.
2. Export a HAR (for example `mitmdump --set hardump=capture.har`).
3. `python -m audit har capture.har --declared declared.json --out out`

**No root? Use PCAPdroid (host-level).** PCAPdroid (open source, Android) records which servers an app contacts without decrypting anything. Set the target app, capture one phase, then in the Connections tab use the menu to download the CSV, and run:
```bash
python -m audit pcapdroid p1_first_launch.csv --package com.example.app --phase "P1 first launch, before sign-in" --declared declared.json --out out
```
`analyze` also detects a PCAPdroid CSV automatically. The report lists each named server with connection counts, DNS lookups, bytes and first/last seen, and matches trackers by domain. It cannot show what was sent; use a HAR from mitmproxy for that. Only the CSV export is read today; PCAP files are not.

Compare the three runs: traffic to undeclared third parties before consent, or after the user declined, is the strongest class of finding. Keep the raw capture; the report only summarises it.

## 3b. Dashboard (optional)
```bash
python -m audit dashboard out/<name>_<sha12>
```
Writes `out/<name>_<sha12>/dashboard/index.html` (one self-contained file: no external scripts, fonts or trackers) and a `netlify.toml` with noindex and strict CSP headers. It reads the declaration saved beside the findings, so re-run `analyze --declared` first.

**Be careful where you host it.** The page contains findings about a named third party. Prefer private hosting or a password-protected site; an unlisted link is still reachable by anyone who has it, and a public repository or public Pages site makes it searchable. `out/` is git-ignored so generated dashboards are not committed by accident.

## 4. Review every finding by hand
Record what you learn in the declaration's `analyst_reviews` list (`match` = start of the finding title, `note` = what the code shows, optional `severity`/`status`). The audit applies it, keeps the original rating in `findings.json`, and the dashboard shows the note. Re-run `analyze --declared` after editing.
- `undeclared` is a heuristic match. Read the policy text again and confirm.
- Check first-party vs third-party for each host flagged `unverified`.
- Discard false positives and write the reasoning down.

## 5. Assemble the evidence pack
- `report.md`, `findings.json`, `analysis.json`, `custody.json`, `declared_input.json`
- the original sample, policy PDF, consent screenshots, raw HAR
- completed chain of custody record
- `python -m audit verify out/<name>_<sha12>` should print `OK` just before filing, and the final hashes should be recorded.

## 6. Mapping to a complaint
Map each confirmed finding to the notice/consent obligations you rely on, for example under the Digital Personal Data Protection Act, 2023 (notice and consent; purpose limitation; children's data) and its Rules, plus sector rules if any. Verify provisions against the current official text before filing. Counsel owns the legal characterisation; this tool provides technical evidence only.

## Extending the signatures
Add entries to `audit/data/trackers.json` (`code_prefixes`, `domains`, `data`). Re-run the tests: `python -m pytest`.
