"""Write findings.json, report.md and custody.json for one analysed sample."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from .common import file_info, now_utc, tool_versions

LIMITS = [
    "Static analysis shows what code and strings are present in the binary. Presence of an SDK, permission or domain is evidence of capability, not proof that data was collected or transmitted.",
    "Findings marked `undeclared` rely on a heuristic match against the declaration you supplied. A human must confirm each against the privacy notice text and the consent flow as shown to the user.",
    "Obfuscated, packed or dynamically loaded code can hide SDKs from signature matching. Absence of a finding is not proof of absence.",
    "Confirm transmission with dynamic analysis (captured traffic) before relying on any finding in a filing.",
    "This report is a technical analysis aid, not legal advice or a legal conclusion.",
]


PCAP_LIMITS = [
    "A PCAPdroid connections export shows which servers an app contacted and when (server name, protocol, bytes, times). It does not show what was sent, so contact with a vendor is not proof that personal data was transmitted.",
    "Server names come from the TLS server name, DNS query or HTTP host recorded by the capture. Traffic that uses encrypted DNS or hides the server name can be missing or unnamed (see rows_without_server_name).",
    "A capture records one session on one device and OS version; behaviour can differ by version, region, account state and consent choices. Compare phases (for example before and after sign-in) and keep the screen recordings.",
    "Findings marked `undeclared` rely on a heuristic match against the declaration you supplied. A human must confirm each against the privacy notice text and the consent flow as shown to the user.",
    "This report is a technical analysis aid, not legal advice or a legal conclusion.",
]


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _render(result, findings, sample, declared) -> str:
    sev = {}
    for f in findings:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    L = ["# Privacy compliance technical report", ""]
    L += ["## Sample", "", "| Field | Value |", "|---|---|"]
    for k in ("filename", "size_bytes", "sha256", "sha1", "md5", "file_mtime_utc"):
        L.append(f"| {k} | `{sample[k]}` |")
    for k in ("package", "app_name", "version_name", "version_code", "min_sdk", "target_sdk", "compile_timestamp_utc", "authenticode_signed", "dotnet",
              "phase", "capture_start_utc", "capture_end_utc", "rows_used", "rows_total", "package_filter"):
        if result.get(k) is not None:
            L.append(f"| {k} | `{result[k]}` |")
    for k, v in (result.get("version_info") or {}).items():
        L.append(f"| PE {k} | `{v}` |")
    L += ["", "## Declaration compared against", ""]
    if declared:
        L.append(f"App: {declared.get('app', 'n/a')} · Policy: {declared.get('policy_url', 'n/a')} · version {declared.get('policy_version', 'n/a')} · retrieved {declared.get('policy_retrieved', 'n/a')}")
    else:
        L.append("_No declaration supplied: findings are an inventory only, nothing is classified as undeclared._")
    L += ["", "## Summary", "", "| Severity | Count |", "|---|---|"]
    for s in ("high", "medium", "low", "info"):
        L.append(f"| {s} | {sev.get(s, 0)} |")
    L += ["", "## Findings", ""]
    for f in findings:
        L += [f"### {f['id']} [{f['severity'].upper()}] {f['title']}", "", f"- Status: `{f['status']}`", f"- {f['detail']}".rstrip(), "- Evidence:"]
        for e in f["evidence"]:
            extra = f" (sample: `{e['sample']}`)" if e.get("sample") else ""
            L.append(f"  - {e['kind']}: `{e['value']}`{extra}")
        L.append("")
    if not findings:
        L += ["_No findings._", ""]
    L += ["## Limitations", ""] + [f"- {x}" for x in (PCAP_LIMITS if result.get("kind") == "pcapdroid" else LIMITS)]
    return "\n".join(L) + "\n"


def write_outputs(sample_path: str, result: dict, findings: list[dict], declared: dict | None, out_root: str, command: list[str]) -> Path:
    sample = file_info(sample_path)
    out = Path(out_root) / f"{Path(sample_path).stem}_{sample['sha256'][:12]}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "analysis.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
    (out / "report.md").write_text(_render(result, findings, sample, declared), encoding="utf-8")
    if declared:
        (out / "declared_input.json").write_text(json.dumps(declared, indent=2), encoding="utf-8")
    artifacts = sorted(p.name for p in out.iterdir() if p.name != "custody.json")
    custody = {
        "analysed_at_utc": now_utc(),
        "command": command,
        "sample": sample,
        "tool_versions": tool_versions(),
        "output_sha256": {name: _sha(out / name) for name in artifacts},
        "analyst": "",
        "notes": "Fill in analyst, source of the sample (store URL / date downloaded) and handling notes before filing.",
    }
    (out / "custody.json").write_text(json.dumps(custody, indent=2), encoding="utf-8")
    return out


def verify(out_dir: str) -> list[str]:
    out = Path(out_dir)
    custody = json.loads((out / "custody.json").read_text(encoding="utf-8"))
    problems = []
    for name, digest in custody["output_sha256"].items():
        p = out / name
        if not p.exists():
            problems.append(f"missing: {name}")
        elif _sha(p) != digest:
            problems.append(f"modified: {name}")
    return problems
