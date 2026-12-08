"""Compare what analysis found against what the app's privacy notice declares."""
from __future__ import annotations

import re

from .common import host_matches, is_benign

STOP = {"google", "analytics", "crash", "reporting", "session", "replay", "ads", "with", "apps", "app", "center", "sdk", "push", "engagement", "payments"}
SENSITIVE_PERMS = {
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_CONTACTS", "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.READ_CALL_LOG", "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
    "android.permission.QUERY_ALL_PACKAGES", "android.permission.READ_PHONE_NUMBERS",
    "android.permission.READ_PHONE_STATE", "com.google.android.gms.permission.AD_ID",
}
HIGH_CATEGORIES = {"advertising", "attribution", "session replay"}
PE_HIGH = {"keystroke_or_input_capture", "screen_capture", "clipboard_access", "browser_or_credential_store"}


def _tokens(name: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", name.lower()) if len(t) >= 4 and t not in STOP}


def tracker_declared(tracker_name: str, declared: list[str]) -> bool:
    n = tracker_name.lower()
    toks = _tokens(tracker_name)
    for d in declared:
        dl = d.lower()
        if dl in n or n in dl or toks & _tokens(d):
            return True
    return False


def _f(fid, ftype, severity, title, detail, evidence, status):
    return {"id": fid, "type": ftype, "severity": severity, "title": title, "detail": detail, "evidence": evidence, "status": status}


def build_findings(result: dict, sigs: dict, declared: dict | None) -> list[dict]:
    have = declared is not None
    d = declared or {}
    d_trackers = d.get("declared_trackers", [])
    d_perms = set(d.get("declared_permissions", []))
    d_data = [x.lower() for x in d.get("declared_data", [])]
    d_domains = d.get("declared_domains", [])
    findings: list[dict] = []
    n = 0

    def nid():
        nonlocal n
        n += 1
        return f"F{n:03d}"

    for t in result.get("trackers", []):
        declared_ok = have and tracker_declared(t["name"], d_trackers)
        generic = set(d.get("generically_disclosed_categories", []))
        if have and declared_ok:
            status, sev = "declared", "info"
        elif have and t["category"] in generic:
            status, sev = "generic_disclosure", "low"
        elif have:
            status = "undeclared"
            sev = "high" if t["category"] in HIGH_CATEGORIES else "medium"
        else:
            status, sev = "not_compared", "info"
        kinds = sorted({e["kind"] for e in t["evidence"]})
        if result["kind"] == "pcapdroid":
            verb = "contacted by the app during the capture (a connection or DNS lookup was recorded)"
        elif "host" in kinds and result["kind"] == "har":
            verb = "network traffic observed"
        else:
            verb = "present in the binary"
        findings.append(_f(
            nid(), "tracker", sev, f"{t['name']} ({t['category']})",
            f"{t['name']} is {verb}. Typical data: {', '.join(t['data']) or 'n/a'}. "
            + ("Not found in the declared tracker list." if status == "undeclared" else "")
            + ("Category is disclosed only generically (vendor not named); confirm the wording is sufficient." if status == "generic_disclosure" else "")
            + (" Vendor role is unconfirmed; investigate before relying on it." if t["category"] == "needs manual review" else ""),
            t["evidence"], status))

    for perm, label in sorted(result.get("permission_data", {}).items()):
        if not have:
            status, sev = "not_compared", "info"
        elif perm in d_perms or any(label.lower() in x or x in label.lower() for x in d_data):
            status, sev = "declared", "info"
        else:
            status = "undeclared"
            sev = "high" if perm in SENSITIVE_PERMS else "medium"
        findings.append(_f(nid(), "permission", sev, f"Permission: {perm}",
                           f"Grants access to {label}." + (" Neither the permission nor this data category appears in the declaration." if status == "undeclared" else ""),
                           [{"kind": "manifest", "value": perm}], status))

    tracker_hosts = {e["value"] for t in result.get("trackers", []) for e in t["evidence"] if e["kind"] == "host"}
    for host, urls in sorted(result.get("hosts", {}).items()):
        if is_benign(host, sigs) or host in tracker_hosts:
            continue
        if have and any(host_matches(host, dd) for dd in d_domains):
            continue
        traffic = result.get("traffic", {}).get(host)
        pii = traffic["pii_like_keys"] if traffic else []
        conn = result.get("connections", {}).get(host)
        seen = (f" Observed: {conn['connections']} connection(s), {conn['dns_lookups']} DNS lookup(s), "
                f"first {conn['first_seen_utc']}, last {conn['last_seen_utc']}.") if conn else ""
        sev = "medium" if pii else "low"
        findings.append(_f(
            nid(), "host", sev if have else "info", f"Contacted/embedded host: {host}",
            ("Host not in declared domains; may be first-party infrastructure - confirm manually. " if have else "") +
            (f"PII-like fields sent: {', '.join(pii)}." if pii else "") + seen,
            [{"kind": "url", "value": u} for u in urls[:3]], "unverified" if have else "not_compared"))

    for label, funcs in result.get("import_signals", {}).items():
        sev = "high" if label in PE_HIGH else "medium" if label != "network_communication" else "info"
        findings.append(_f(nid(), "capability", sev if have else "info", f"Windows API capability: {label.replace('_', ' ')}",
                           "Imported APIs indicate capability, not use. Confirm with dynamic analysis.",
                           [{"kind": "import", "value": f} for f in funcs], "capability" if have else "not_compared"))

    if result.get("uses_cleartext_traffic") in ("true", "0xffffffff", True):
        findings.append(_f(nid(), "security", "medium", "Cleartext (HTTP) traffic permitted",
                           "usesCleartextTraffic is enabled; data may travel unencrypted.", [{"kind": "manifest", "value": "usesCleartextTraffic=true"}], "info"))

    for host, tr in result.get("traffic", {}).items():
        if tr["pii_like_keys"] or tr["uuid_like_values"] or tr["email_like_values"]:
            findings.append(_f(nid(), "data_in_transit", "high" if (tr["pii_like_keys"] and have) else "medium",
                               f"Identifier-like data sent to {host}",
                               f"Keys: {', '.join(tr['pii_like_keys']) or 'none'}; UUID-like values: {tr['uuid_like_values']}; email-like values: {tr['email_like_values']}. Verify against raw capture.",
                               [{"kind": "url", "value": u} for u in tr["sample_urls"]], "observed"))

    # Analyst reviews: a human who has read the code can narrow or correct an automated finding.
    # Each review needs a note; the original rating is kept in the finding for transparency.
    for rv in d.get("analyst_reviews", []):
        key = rv.get("match", "").lower()
        note = rv.get("note", "").strip()
        if not key or not note:
            continue
        for f in findings:
            if f["type"] in ("tracker", "permission", "capability") and f["title"].lower().startswith(key):
                f["original"] = {"severity": f["severity"], "status": f["status"]}
                f["severity"] = rv.get("severity", "info")
                f["status"] = rv.get("status", "reviewed")
                f["detail"] = (f["detail"].rstrip() + " ANALYST REVIEW: " + note).strip()

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda x: (order[x["severity"]], x["id"]))
    return findings
