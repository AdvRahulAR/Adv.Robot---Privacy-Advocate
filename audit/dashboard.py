"""Build a self-contained static dashboard (index.html + netlify.toml) from one audit output directory."""
from __future__ import annotations

import json
import re
from pathlib import Path

TEMPLATE = Path(__file__).parent / "data" / "dashboard_template.html"
CAT_RE = re.compile(r"\(([^()]*)\)\s*$")

NETLIFY_TOML = """[build]
  publish = "."

[[headers]]
  for = "/*"
  [headers.values]
    X-Robots-Tag = "noindex, nofollow, noarchive"
    X-Frame-Options = "DENY"
    Referrer-Policy = "no-referrer"
    Content-Security-Policy = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
"""


def _split_title(title: str) -> tuple[str, str]:
    m = CAT_RE.search(title)
    return (title[: m.start()].strip(), m.group(1)) if m else (title, "other")


def _join(names: list[str]) -> str:
    return ", ".join(sorted(set(names)))


def _comparison(findings: list[dict], analysis: dict, declared: dict | None) -> tuple[list[dict], str]:
    if not declared:
        return [], "No declaration was supplied, so nothing is compared. Re-run the audit with --declared to populate this table."
    trackers = [(*_split_title(f["title"]), f) for f in findings if f["type"] == "tracker"]
    rows: list[dict] = []
    ads = [n for n, c, f in trackers if c in ("advertising", "attribution") and f["status"] == "undeclared"]
    ds = declared.get("play_data_safety") or {}
    if ds.get("shared_with_third_parties") and ads:
        rows.append({"said": f"Store listing: “{ds['shared_with_third_parties']}.”",
                     "found": f"Advertising / attribution SDKs embedded: {_join(ads)}.", "label": "Needs explanation", "tone": "critical"})
    if ds.get("collected"):
        perms = sorted(analysis.get("permission_data", {}).values())
        if perms:
            rows.append({"said": "Store listing, data collected: " + "; ".join(ds["collected"]) + ".",
                         "found": "Permissions requested cover: " + ", ".join(perms) + ".", "label": "Compare", "tone": "serious"})
    generic = declared.get("generically_disclosed_categories", [])
    for cat in generic:
        names = [n for n, c, _ in trackers if c == cat]
        if names:
            rows.append({"said": f"Policy discloses “{cat}” tooling only generically (vendors not named).",
                         "found": f"{cat.capitalize()} SDKs embedded: {_join(names)}.", "label": "Generic only", "tone": "warning"})
    rest: dict[str, list[str]] = {}
    for n, c, f in trackers:
        if f["status"] == "undeclared" and c not in generic and c not in ("advertising", "attribution"):
            rest.setdefault(c, []).append(n)
    if rest:
        rows.append({"said": "Not named in the declaration.",
                     "found": "; ".join(f"{c}: {_join(v)}" for c, v in sorted(rest.items())) + ".", "label": "Not mentioned", "tone": "critical"})
    und_perm = [f["title"].replace("Permission: ", "") for f in findings if f["type"] == "permission" and f["status"] == "undeclared"]
    if und_perm:
        rows.append({"said": "Permissions not covered by the declaration.", "found": ", ".join(und_perm) + ".", "label": "Not declared", "tone": "serious"})
    note = f"Declaration: {declared.get('app', 'n/a')} · policy {declared.get('policy_url', 'n/a')} · retrieved {declared.get('policy_retrieved', 'n/a')}."
    return rows, note


def _sample_rows(a: dict, sample: dict) -> list[list]:
    kind = a.get("kind")
    if kind == "apk":
        sg = (a.get("signing") or [{}])[0]
        subject = re.sub(r"(Common Name|Organizational Unit|Organization|Locality|State/Province|Country): ", "", sg.get("subject", "")) if sg.get("subject") else "n/a"
        return [["App", a.get("app_name")], ["Package", a.get("package")], ["Version", f"{a.get('version_name')} ({a.get('version_code')})"],
                ["SDK min / target", f"{a.get('min_sdk')} / {a.get('target_sdk')}"], ["Classes", f"{a.get('class_count', 0):,}"],
                ["Activities / services", f"{a['components']['activities']} / {a['components']['services']}"],
                ["Permissions requested", len(a.get("permissions", []))], ["Distinct hosts in code", len(a.get("hosts", {}))],
                ["Cleartext HTTP allowed", a.get("uses_cleartext_traffic")], ["Signing", f"{sg.get('scheme', '')} · {subject}" if sg else "n/a"]]
    if kind == "pe":
        vi = a.get("version_info", {})
        return [["Product", vi.get("ProductName", "n/a")], ["Company", vi.get("CompanyName", "n/a")], ["File version", vi.get("FileVersion", "n/a")],
                ["Machine", a.get("machine")], ["Compiled (UTC)", a.get("compile_timestamp_utc")], ["Authenticode signed", a.get("authenticode_signed")],
                [".NET", a.get("dotnet")], ["Imported DLLs", len(a.get("imported_dlls", []))], ["Distinct hosts in strings", len(a.get("hosts", {}))]]
    if kind == "har":
        return [["Capture entries", a.get("entry_count")], ["Distinct hosts contacted", len(a.get("hosts", {}))]]
    if kind == "pcapdroid":
        conns = a.get("connections", {})
        return [["Capture type", "PCAPdroid connections (host-level, content not visible)"], ["Phase", a.get("phase") or "n/a"],
                ["Capture window (UTC)", f"{a.get('capture_start_utc')} to {a.get('capture_end_utc')}"],
                ["Rows used / total", f"{a.get('rows_used')} / {a.get('rows_total')}"], ["Distinct servers named", len(conns)],
                ["Bytes sent / received", f"{sum(c['bytes_sent'] for c in conns.values()):,} / {sum(c['bytes_received'] for c in conns.values()):,}"]]
    return [["File", sample.get("filename")]]


def build(out_dir: str | Path, dest: str | Path | None = None) -> Path:
    out = Path(out_dir)
    analysis = json.loads((out / "analysis.json").read_text(encoding="utf-8"))
    findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    custody = json.loads((out / "custody.json").read_text(encoding="utf-8"))
    dpath = out / "declared_input.json"
    declared = json.loads(dpath.read_text(encoding="utf-8")) if dpath.exists() else None
    sample = custody["sample"]
    app = analysis.get("app_name") or (declared or {}).get("app") or sample["filename"]
    comparison, note = _comparison(findings, analysis, declared)
    integrity = [["File", sample["filename"], None], ["Size", f"{sample['size_bytes']:,} bytes", None], ["SHA-256", sample["sha256"], None],
                 ["Analysed (UTC)", custody["analysed_at_utc"], None],
                 ["Tooling", " · ".join(f"{k} {v}" for k, v in custody["tool_versions"].items() if k != "platform"), None]]
    if declared and declared.get("policy_url"):
        integrity.append(["Declaration source", declared["policy_url"], declared["policy_url"] if declared["policy_url"].startswith("https://") else None])
    data = {
        "title": f"{app} · privacy compliance audit",
        "subtitle": f"{sample['filename']} · analysed {custody['analysed_at_utc']}",
        "comparison": comparison, "comparison_note": note,
        "sample_rows": _sample_rows(analysis, sample), "integrity_rows": integrity,
        "findings": [{k: f[k] for k in ("id", "type", "severity", "status", "title", "detail")} | ({"original": f["original"]} if "original" in f else {}) | {"evidence": [e["value"] for e in f["evidence"]][:6]} for f in findings],
    }
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    title = f"Privacy audit dashboard · {app} (preliminary)".replace("&", "&amp;").replace("<", "&lt;")
    html = TEMPLATE.read_text(encoding="utf-8").replace("__TITLE__", title).replace("__DATA__", blob)
    dest = Path(dest) if dest else out / "dashboard"
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "index.html").write_text(html, encoding="utf-8")
    (dest / "netlify.toml").write_text(NETLIFY_TOML, encoding="utf-8")
    return dest
