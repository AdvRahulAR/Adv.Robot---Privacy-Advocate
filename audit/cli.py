from __future__ import annotations

import argparse
import json
import sys
import zipfile

from . import apk, compare, dashboard, har, pcapdroid, pe, report
from .common import load_signatures


def _quiet_logs():
    try:
        from loguru import logger
        logger.remove()
    except ImportError:
        pass


def _detect(path: str) -> str:
    with open(path, "rb") as fh:
        head = fh.read(32)
    if pcapdroid.is_pcapdroid_csv(head):
        return "pcapdroid"
    if head[:2] == b"MZ":
        return "pe"
    if head[:2] == b"PK":
        with zipfile.ZipFile(path) as z:
            if "AndroidManifest.xml" in z.namelist():
                return "apk"
    raise SystemExit(f"{path}: not an APK, Windows PE file or PCAPdroid CSV")


def _load_declared(path):
    if not path:
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _run(kind: str, args) -> int:
    _quiet_logs()
    sigs = load_signatures(args.signatures)
    declared = _load_declared(args.declared)
    analyzer = {"apk": apk.analyze_apk, "pe": pe.analyze_pe, "har": har.analyze_har, "pcapdroid": pcapdroid.analyze_pcapdroid}[kind]
    extra = {"package": getattr(args, "package", None), "phase": getattr(args, "phase", None)} if kind == "pcapdroid" else {}
    result = analyzer(args.file, sigs, **extra)
    findings = compare.build_findings(result, sigs, declared)
    out = report.write_outputs(args.file, result, findings, declared, args.out, sys.argv)
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    print(f"{kind.upper()} analysed -> {out}")
    print("findings:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="audit", description="Static/traffic privacy-compliance audit of APK, .exe and HAR captures.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, helptext in (("analyze", "analyse an APK, Windows PE or PCAPdroid CSV (auto-detected)"), ("har", "analyse a captured HAR file"),
                           ("pcapdroid", "analyse a PCAPdroid connections CSV export")):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("file")
        p.add_argument("--declared", help="JSON declaration of what the privacy notice discloses (see templates/declared.example.json)")
        p.add_argument("--out", default="out", help="output root directory (default: out)")
        p.add_argument("--signatures", help="alternative signature file")
        if name in ("analyze", "pcapdroid"):
            p.add_argument("--package", help="PCAPdroid only: keep rows of this Android package (e.g. com.example.app)")
            p.add_argument("--phase", help="PCAPdroid only: label for this capture phase, e.g. 'P1 first launch, before sign-in'")
    v = sub.add_parser("verify", help="re-check output hashes against custody.json")
    v.add_argument("outdir")
    d = sub.add_parser("dashboard", help="build a static HTML dashboard from an audit output directory")
    d.add_argument("outdir", help="an out/<name>_<sha12> directory produced by analyze or har")
    d.add_argument("--dest", help="where to write index.html (default: <outdir>/dashboard)")
    args = ap.parse_args(argv)
    if args.cmd == "dashboard":
        dest = dashboard.build(args.outdir, args.dest)
        print(f"dashboard written -> {dest}/index.html (self-contained; also netlify.toml with noindex/CSP headers)")
        return 0
    if args.cmd == "verify":
        problems = report.verify(args.outdir)
        print("OK: all outputs match custody.json" if not problems else "\n".join(problems))
        return 1 if problems else 0
    kind = {"har": "har", "pcapdroid": "pcapdroid"}.get(args.cmd) or _detect(args.file)
    return _run(kind, args)


if __name__ == "__main__":
    raise SystemExit(main())
