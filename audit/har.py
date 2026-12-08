"""Summarise captured traffic (HAR, e.g. from mitmproxy's hardump addon)."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from urllib.parse import urlparse

from .common import host_of, match_trackers

PII_KEY_RE = re.compile(
    r"(adid|gaid|idfa|idfv|advertis\w*_?id|android_?id|imei|imsi|device_?id|serial|mac_?addr\w*|email|phone|msisdn|"
    r"\blat\b|latitude|\blon\b|\blng\b|longitude|geo|location|ip_?addr\w*|fingerprint|user_?id|uid|session_?id|carrier|ssid|bssid|contacts?)",
    re.I,
)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)


def _flatten_keys(obj, prefix="", depth=0):
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            yield key, v
            yield from _flatten_keys(v, key, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:20]:
            yield from _flatten_keys(item, prefix, depth + 1)


def analyze_har(path: str, sigs: dict) -> dict:
    with open(path, encoding="utf-8") as fh:
        har = json.load(fh)
    entries = har.get("log", {}).get("entries", [])
    per_host = defaultdict(lambda: {"requests": 0, "methods": set(), "sample_urls": [], "pii_keys": set(), "uuid_values": 0, "email_values": 0})
    for e in entries:
        req = e.get("request", {})
        url = req.get("url", "")
        host = host_of(url)
        if not host:
            continue
        h = per_host[host]
        h["requests"] += 1
        h["methods"].add(req.get("method", ""))
        if len(h["sample_urls"]) < 3 and url not in h["sample_urls"]:
            h["sample_urls"].append(url)
        texts = []
        for q in req.get("queryString", []) or []:
            name, val = q.get("name", ""), str(q.get("value", ""))
            if PII_KEY_RE.search(name):
                h["pii_keys"].add(name)
            texts.append(val)
        post = (req.get("postData") or {}).get("text") or ""
        for p in (req.get("postData") or {}).get("params", []) or []:
            if PII_KEY_RE.search(p.get("name", "")):
                h["pii_keys"].add(p["name"])
        if post:
            try:
                for key, val in _flatten_keys(json.loads(post)):
                    if PII_KEY_RE.search(key.split(".")[-1]):
                        h["pii_keys"].add(key)
                    if isinstance(val, str):
                        texts.append(val)
            except (ValueError, TypeError):
                texts.append(post[:20000])
        for t in texts:
            h["uuid_values"] += len(UUID_RE.findall(t))
            h["email_values"] += len(EMAIL_RE.findall(t))
    hosts = {}
    out_hosts = {}
    for host, h in per_host.items():
        hosts[host] = h["sample_urls"]
        out_hosts[host] = {
            "requests": h["requests"],
            "methods": sorted(h["methods"]),
            "sample_urls": h["sample_urls"],
            "pii_like_keys": sorted(h["pii_keys"]),
            "uuid_like_values": h["uuid_values"],
            "email_like_values": h["email_values"],
        }
    return {
        "kind": "har",
        "entry_count": len(entries),
        "hosts": hosts,
        "traffic": out_hosts,
        "trackers": match_trackers(sigs, (), hosts, ""),
    }
