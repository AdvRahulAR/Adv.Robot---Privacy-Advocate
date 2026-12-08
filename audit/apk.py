"""Static analysis of an Android APK with androguard."""
from __future__ import annotations

from .common import extract_hosts, match_trackers

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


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

    signing = []
    try:
        for cert in apk.get_certificates():
            signing.append({"subject": cert.subject.human_readable, "sha256": cert.sha256_fingerprint})
    except Exception:
        pass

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
