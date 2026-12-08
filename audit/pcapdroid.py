"""Read a PCAPdroid "connections" CSV export (Connections tab, menu, Download CSV).

Format (PCAPdroid, ConnectionsAdapter.dumpConnectionsCsv / strings.xml connections_csv_fields):
  IPProto,SrcIP,SrcPort,DstIp,DstPort,UID,App,PackageName,Proto,Status,Info,
  BytesSent,BytesRcvd,PktsSent,PktsRcvd,FirstSeen,LastSeen[,Malicious]
Values are written WITHOUT quoting, so an app name containing a comma shifts the columns;
this reader repairs that by folding the surplus fields back into the App column.
`Info` is the TLS SNI, the DNS query or the HTTP host, which is what identifies the server.
The CSV shows WHO was contacted and WHEN, not what was sent.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path

from .common import host_of, match_trackers

HEADER_START = "IPProto,SrcIP,SrcPort,DstIp,DstPort,UID,App,PackageName,Proto,Status,Info"


def is_pcapdroid_csv(head: bytes) -> bool:
    return head.lstrip(b"\xef\xbb\xbf").startswith(b"IPProto,SrcIP,")


def _ts(value: str) -> dt.datetime | None:
    value = value.strip()
    if not value:
        return None
    try:
        t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _utc(t: dt.datetime | None) -> str | None:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def _int(value: str) -> int:
    try:
        return int(value)
    except ValueError:
        return 0


def _hostname(info: str) -> str | None:
    info = info.strip()
    if not info:
        return None
    host = host_of(info) if "://" in info else info.split("/")[0].split(":")[0].lower().rstrip(".")
    if not host or "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None  # a bare IP address names nothing
    except ValueError:
        return host


def parse_rows(path: str) -> tuple[list[dict], int]:
    lines = Path(path).read_text(encoding="utf-8-sig", errors="replace").splitlines()
    if not lines or not lines[0].startswith(HEADER_START):
        raise SystemExit(f"{path}: not a PCAPdroid connections CSV (unexpected header)")
    cols = lines[0].split(",")
    rows, malformed = [], 0
    for line in lines[1:]:
        if not line.strip():
            continue
        parts = line.split(",")
        if len(parts) > len(cols):  # unquoted comma in the app name
            extra = len(parts) - len(cols)
            parts = parts[:6] + [",".join(parts[6:7 + extra])] + parts[7 + extra:]
        if len(parts) < len(cols):
            malformed += 1
            continue
        rows.append(dict(zip(cols, parts)))
    return rows, malformed


def analyze_pcapdroid(path: str, sigs: dict, package: str | None = None, phase: str | None = None) -> dict:
    rows, malformed = parse_rows(path)
    apps: dict[str, int] = {}
    for r in rows:
        apps[r.get("PackageName") or r.get("App") or "unknown"] = apps.get(r.get("PackageName") or r.get("App") or "unknown", 0) + 1
    used = [r for r in rows if not package or r.get("PackageName") == package]

    conns: dict[str, dict] = {}
    unnamed = 0
    starts, ends = [], []
    for r in used:
        first, last = _ts(r.get("FirstSeen", "")), _ts(r.get("LastSeen", ""))
        if first:
            starts.append(first)
        if last or first:
            ends.append(last or first)
        host = _hostname(r.get("Info", ""))
        if not host:
            unnamed += 1
            continue
        c = conns.setdefault(host, {"connections": 0, "dns_lookups": 0, "bytes_sent": 0, "bytes_received": 0, "protocols": set(),
                                    "ports": set(), "first_seen": None, "last_seen": None, "samples": []})
        if r.get("Proto") == "DNS":
            c["dns_lookups"] += 1
        else:
            c["connections"] += 1
        c["bytes_sent"] += _int(r.get("BytesSent", "0"))
        c["bytes_received"] += _int(r.get("BytesRcvd", "0"))
        c["protocols"].add(r.get("Proto", ""))
        c["ports"].add(r.get("DstPort", ""))
        if first and (c["first_seen"] is None or first < c["first_seen"]):
            c["first_seen"] = first
        if (last or first) and (c["last_seen"] is None or (last or first) > c["last_seen"]):
            c["last_seen"] = last or first
        if len(c["samples"]) < 3:
            c["samples"].append(f"{r.get('Proto')} to {r.get('DstIp')}:{r.get('DstPort')} at {_utc(first)}")

    hosts = {h: c["samples"] for h, c in conns.items()}
    connections = {h: {"connections": c["connections"], "dns_lookups": c["dns_lookups"], "bytes_sent": c["bytes_sent"],
                       "bytes_received": c["bytes_received"], "protocols": sorted(p for p in c["protocols"] if p),
                       "first_seen_utc": _utc(c["first_seen"]), "last_seen_utc": _utc(c["last_seen"])} for h, c in sorted(conns.items())}
    return {
        "kind": "pcapdroid",
        "phase": phase,
        "package_filter": package,
        "capture_start_utc": _utc(min(starts)) if starts else None,
        "capture_end_utc": _utc(max(ends)) if ends else None,
        "rows_total": len(rows),
        "rows_used": len(used),
        "rows_malformed": malformed,
        "rows_without_server_name": unnamed,
        "apps_in_capture": dict(sorted(apps.items(), key=lambda kv: -kv[1])),
        "hosts": hosts,
        "connections": connections,
        "trackers": match_trackers(sigs, (), hosts, ""),
    }
