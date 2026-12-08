"""Shared helpers: signatures, hashing, URL/host extraction, tracker matching."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

SIG_PATH = Path(__file__).parent / "data" / "trackers.json"
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{4,300}")
MAX_EVIDENCE = 10


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_signatures(path: Path | None = None) -> dict:
    with open(path or SIG_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def hash_file(path: str | Path) -> dict:
    h = {"sha256": hashlib.sha256(), "sha1": hashlib.sha1(), "md5": hashlib.md5()}
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            for x in h.values():
                x.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}


def file_info(path: str | Path) -> dict:
    p = Path(path)
    st = p.stat()
    return {
        "filename": p.name,
        "size_bytes": st.st_size,
        "file_mtime_utc": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        **hash_file(p),
    }


def host_of(url: str) -> str | None:
    try:
        host = urlparse(url).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


def extract_hosts(strings) -> dict[str, list[str]]:
    """Map host -> up to 3 sample URLs, from any iterable of strings."""
    hosts: dict[str, list[str]] = {}
    for s in strings:
        for m in URL_RE.finditer(s):
            url = m.group(0).rstrip(".,;)'\"")
            host = host_of(url)
            if host and "." in host:
                samples = hosts.setdefault(host, [])
                if len(samples) < 3 and url not in samples:
                    samples.append(url)
    return hosts


def host_matches(host: str, domain: str) -> bool:
    domain = domain.split("/")[0]
    return host == domain or host.endswith("." + domain)


def is_benign(host: str, sigs: dict) -> bool:
    return any(host_matches(host, d) for d in sigs.get("benign_domains", []))


def match_trackers(sigs: dict, class_names=(), hosts: dict | None = None, blob: str = "") -> list[dict]:
    """Return tracker matches with the evidence that triggered each one."""
    hosts = hosts or {}
    blob = blob.lower()
    out = []
    for t in sigs["trackers"]:
        ev: list[dict] = []
        for prefix in t.get("code_prefixes", []):
            hits = [c for c in class_names if c == prefix or c.startswith(prefix + ".")]
            if hits:
                ev.append({"kind": "code", "value": f"{prefix}.* ({len(hits)} classes, e.g. {hits[0]})"})
        for d in t.get("domains", []):
            host_part, _, path = d.partition("/")
            seen = False
            for h, urls in hosts.items():
                if host_matches(h, host_part) and (not path or any(d in u for u in urls)):
                    ev.append({"kind": "host", "value": h, "sample": urls[0] if urls else ""})
                    seen = True
                    break
            if not seen and host_part in blob:
                ev.append({"kind": "string", "value": host_part})
        seen_ev, uniq = set(), []
        for e in ev:
            key = (e["kind"], e["value"])
            if key not in seen_ev:
                seen_ev.add(key)
                uniq.append(e)
        ev = uniq
        if ev:
            out.append({
                "name": t["name"],
                "category": t["category"],
                "data": t.get("data", []),
                "evidence": ev[:MAX_EVIDENCE],
            })
    return out


def tool_versions() -> dict:
    v = {"python": sys.version.split()[0], "platform": platform.platform()}
    for mod in ("androguard", "pefile"):
        try:
            import importlib.metadata as md
            v[mod] = md.version(mod)
        except Exception:
            pass
    for tool, flag in (("jadx", "--version"), ("apktool", "--version")):
        exe = shutil.which(tool)
        if exe:
            try:
                r = subprocess.run([exe, flag], capture_output=True, text=True, timeout=60)
                lines = [l for l in r.stdout.splitlines() if l.strip()]
                v[tool] = lines[-1].strip() if lines else "unknown"
            except Exception:
                v[tool] = "present"
    return v
