"""Static analysis of an Android APK with androguard."""
from __future__ import annotations

from .common import extract_hosts, match_trackers

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _name(n) -> str:
    for attr in ("human_friendly", "human_readable"):
        v = getattr(n, attr, None)
        if v:
            return v
    return str(n)


def _signing_info(apk) -> list[dict]:
    """Signing certificates across v1/v2/v3 schemes; never swallow a failure silently."""
    certs, errors = [], []
    seen = set()
    for scheme in ("v1", "v2", "v3", "v31"):
        try:
            found = getattr(apk, f"get_certificates_{scheme}")()
        except Exception as exc:  # report instead of hiding
            errors.append(f"{scheme}: {exc!r}")
            continue
        for c in found:
            fp = c.sha256_fingerprint
            if fp in seen:
                continue
            seen.add(fp)
            certs.append({
                "scheme": scheme, "subject": _name(c.subject), "issuer": _name(c.issuer),
                "sha256": fp, "not_before": str(c.not_valid_before), "not_after": str(c.not_valid_after),
            })
    if not certs and errors:
        certs.append({"error": "; ".join(errors)})
    return certs


def analyze_apk(path: str, sigs: dict) -> dict:
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    apk = APK(path)
    classes: set[str] = set()
    strings: set[str] = set()
    for dex_bytes in apk.get_all_dex():
        dex = DEX(dex_bytes)
        for n in dex.get_classes_names():
            classes.add(n[1:-1].replace("/", ".") if n.startswith("L") and n.endswith(";") else n)
        for s in dex.get_strings():
            strings.add(s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s))

    manifest = apk.get_android_manifest_xml()
    meta = []
    cleartext = None
    if manifest is not None:
        for el in manifest.iter("meta-data"):
            meta.append({"name": el.get(ANDROID_NS + "name"), "value": el.get(ANDROID_NS + "value")})
        app_el = manifest.find("application")
        if app_el is not None:
            cleartext = app_el.get(ANDROID_NS + "usesCleartextTraffic")

    hosts = extract_hosts(strings)
    perms = sorted(apk.get_permissions())
    pmap = sigs.get("permission_data_map", {})
    perm_data = {p: pmap[p] for p in perms if p in pmap}

    signing = _signing_info(apk)

    return {
        "kind": "apk",
        "package": apk.get_package(),
        "app_name": apk.get_app_name(),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "min_sdk": apk.get_min_sdk_version(),
        "target_sdk": apk.get_target_sdk_version(),
        "permissions": perms,
        "permission_data": perm_data,
        "components": {
            "activities": len(apk.get_activities()),
            "services": len(apk.get_services()),
            "receivers": len(apk.get_receivers()),
            "providers": len(apk.get_providers()),
        },
        "meta_data": meta,
        "uses_cleartext_traffic": cleartext,
        "signing": signing,
        "class_count": len(classes),
        "hosts": hosts,
        "trackers": match_trackers(sigs, sorted(classes), hosts, "\n".join(strings)),
    }
