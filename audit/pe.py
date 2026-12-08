"""Static analysis of a Windows PE (.exe/.dll) with pefile."""
from __future__ import annotations

import datetime as dt
import re

from .common import extract_hosts, match_trackers

ASCII_RE = re.compile(rb"[\x20-\x7e]{6,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
MAX_STRINGS = 300_000


def _strings(data: bytes) -> list[str]:
    out = [m.group(0).decode("ascii") for m in ASCII_RE.finditer(data)]
    out += [m.group(0).decode("utf-16le") for m in UTF16_RE.finditer(data)]
    return out[:MAX_STRINGS]


def analyze_pe(path: str, sigs: dict) -> dict:
    import pefile

    with open(path, "rb") as fh:
        data = fh.read()
    pe = pefile.PE(data=data)

    imports: dict[str, list[str]] = {}
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, []) or []:
            dll = entry.dll.decode("ascii", "replace").lower()
            names = imports.setdefault(dll, [])
            for imp in entry.imports:
                if imp.name:
                    names.append(imp.name.decode("ascii", "replace"))

    all_imports = {n for names in imports.values() for n in names}
    signals = {}
    for label, funcs in sigs.get("pe_import_signals", {}).items():
        hit = sorted(all_imports.intersection(funcs))
        if hit:
            signals[label] = hit

    version = {}
    for fi in getattr(pe, "FileInfo", []) or []:
        for entry in fi:
            for st in getattr(entry, "StringTable", []) or []:
                for k, v in st.entries.items():
                    version[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")

    strings = _strings(data)
    hosts = extract_hosts(strings)
    ts = pe.FILE_HEADER.TimeDateStamp
    dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    return {
        "kind": "pe",
        "machine": hex(pe.FILE_HEADER.Machine),
        "compile_timestamp_utc": dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None,
        "version_info": version,
        "authenticode_signed": len(dirs) > 4 and dirs[4].Size > 0,
        "dotnet": len(dirs) > 14 and dirs[14].VirtualAddress != 0,
        "sections": [{"name": s.Name.rstrip(b"\x00").decode("ascii", "replace"), "entropy": round(s.get_entropy(), 2)} for s in pe.sections],
        "imported_dlls": sorted(imports),
        "import_signals": signals,
        "hosts": hosts,
        "trackers": match_trackers(sigs, (), hosts, "\n".join(strings)),
        "string_count": len(strings),
    }
