import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from audit import cli, compare, report  # noqa: E402
from audit.common import extract_hosts, host_matches, load_signatures, match_trackers  # noqa: E402

FIX = Path(__file__).parent / "fixtures"
SIGS = load_signatures()


def run(args, tmp_path):
    assert cli.main([*args, "--out", str(tmp_path)]) == 0
    (out,) = [p for p in tmp_path.iterdir() if p.is_dir()]
    return out, json.loads((out / "findings.json").read_text())


def test_host_matching():
    assert host_matches("api2.amplitude.com", "amplitude.com")
    assert not host_matches("notamplitude.com", "amplitude.com")


def test_extract_hosts():
    h = extract_hosts(["see https://graph.facebook.com/v1/x, and http://localhost:8080/a"])
    assert "graph.facebook.com" in h


def test_match_trackers_by_code_and_dedupes():
    t = match_trackers(SIGS, ["com.appsflyer.AppsFlyerLib"], {"api2.amplitude.com": ["https://api2.amplitude.com/x"]}, "")
    names = {x["name"] for x in t}
    assert {"AppsFlyer", "Amplitude"} <= names
    amp = next(x for x in t if x["name"] == "Amplitude")
    assert len(amp["evidence"]) == len({(e["kind"], e["value"]) for e in amp["evidence"]})


def test_declared_matching():
    assert compare.tracker_declared("Google Analytics / Firebase Analytics", ["Firebase Analytics"])
    assert not compare.tracker_declared("AppsFlyer", ["Firebase Analytics"])


def test_apk_with_declaration(tmp_path):
    out, findings = run(["analyze", str(FIX / "demo_tracker_app.apk"), "--declared", str(FIX / "declared_demo.json")], tmp_path)
    undeclared = {f["title"] for f in findings if f["status"] == "undeclared"}
    assert any("Facebook" in t for t in undeclared)
    assert any("AppsFlyer" in t for t in undeclared)
    assert any("READ_CONTACTS" in t for t in undeclared)
    declared = {f["title"] for f in findings if f["status"] == "declared"}
    assert any("CAMERA" in t for t in declared)
    assert not any("demo-backend" in f["title"] for f in findings)  # declared first-party host is skipped


def test_apk_without_declaration_never_says_undeclared(tmp_path):
    _, findings = run(["analyze", str(FIX / "demo_tracker_app.apk")], tmp_path)
    assert findings and all(f["status"] != "undeclared" for f in findings)


def test_har_flags_identifiers(tmp_path):
    _, findings = run(["har", str(FIX / "capture_demo.har"), "--declared", str(FIX / "declared_demo.json")], tmp_path)
    transit = [f for f in findings if f["type"] == "data_in_transit"]
    assert any("graph.facebook.com" in f["title"] for f in transit)
    assert any("lat" in f["detail"] for f in transit)


def test_custody_verify_detects_tampering(tmp_path):
    out, _ = run(["analyze", str(FIX / "demo_tracker_app.apk")], tmp_path)
    assert report.verify(str(out)) == []
    (out / "report.md").write_text("edited", encoding="utf-8")
    assert report.verify(str(out)) == ["modified: report.md"]


def test_rejects_non_binary(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"hello world")
    with pytest.raises(SystemExit):
        cli.main(["analyze", str(f), "--out", str(tmp_path / "o")])


def test_generic_category_disclosure_and_new_signatures():
    classes = ["com.microsoft.clarity.Clarity", "com.rudderstack.sdk.Foo", "com.stripe.android.Bar", "com.truecaller.android.sdk.X"]
    names = {x["name"]: x for x in match_trackers(SIGS, classes, {}, "")}
    assert names["Microsoft Clarity"]["category"] == "session replay"
    assert "RudderStack" in names and "Truecaller SDK" in names
    result = {"kind": "apk", "trackers": list(names.values()), "permission_data": {}, "hosts": {}}
    declared = {"declared_trackers": [], "generically_disclosed_categories": ["payments"]}
    by = {f["title"].split(" (")[0]: f for f in compare.build_findings(result, SIGS, declared)}
    assert by["Stripe"]["status"] == "generic_disclosure" and by["Stripe"]["severity"] == "low"
    assert by["Microsoft Clarity"]["status"] == "undeclared" and by["Microsoft Clarity"]["severity"] == "high"

def test_signing_info_never_silently_empty():
    from audit.apk import analyze_apk
    r = analyze_apk(str(FIX / "demo_tracker_app.apk"), SIGS)
    assert isinstance(r["signing"], list)  # unsigned fixture: empty, but no crash


def test_dashboard_is_generic_self_contained_and_escaped(tmp_path):
    out, _ = run(["analyze", str(FIX / "demo_tracker_app.apk"), "--declared", str(FIX / "declared_demo.json")], tmp_path)
    assert cli.main(["dashboard", str(out)]) == 0
    html = (out / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert "DemoApp" in html and "__DATA__" not in html and "__TITLE__" not in html
    assert "com.demo.app" in html  # content comes from the audit output, not the template
    assert "<script src" not in html and "http://" not in html.split('<script id="data"')[0]  # no external loads
    assert "noindex" in html
    toml = (out / "dashboard" / "netlify.toml").read_text(encoding="utf-8")
    assert "X-Robots-Tag" in toml and "Content-Security-Policy" in toml


@pytest.mark.parametrize("args", [["har", str(FIX / "capture_demo.har")]])
def test_dashboard_builds_for_har_without_declaration(tmp_path, args):
    out, _ = run(args, tmp_path)
    assert cli.main(["dashboard", str(out), "--dest", str(tmp_path / "site")]) == 0
    assert "nothing is compared" in (tmp_path / "site" / "index.html").read_text(encoding="utf-8")


def test_analyst_review_narrows_finding_and_keeps_original():
    result = {"kind": "apk", "trackers": match_trackers(SIGS, ["com.appsflyer.AppsFlyerLib", "com.facebook.appevents.X"], {}, ""),
              "permission_data": {}, "hosts": {}}
    declared = {"declared_trackers": [], "analyst_reviews": [
        {"match": "Facebook", "severity": "info", "note": "Only Facebook Login is used; auto event logging disabled."},
        {"match": "AppsFlyer", "note": ""}]}  # a review without a note is ignored
    by = {f["title"].split(" (")[0]: f for f in compare.build_findings(result, SIGS, declared)}
    fb = by["Facebook / Meta SDK"]
    assert fb["severity"] == "info" and fb["status"] == "reviewed" and "ANALYST REVIEW" in fb["detail"]
    assert fb["original"]["status"] == "undeclared" and fb["original"]["severity"] == "high"
    assert by["AppsFlyer"]["status"] == "undeclared"


PCAP = FIX / "pcapdroid_demo.csv"


def test_pcapdroid_parses_aggregates_and_tolerates_commas_in_app_name():
    from audit import pcapdroid
    r = pcapdroid.analyze_pcapdroid(str(PCAP), SIGS)
    assert r["rows_total"] == 8 and r["rows_malformed"] == 0
    assert r["apps_in_capture"]["com.other.browser"] == 2  # "Other, Inc. Browser" shifted the columns but was repaired
    c = r["connections"]["launches.appsflyersdk.com"]
    assert c["connections"] == 2 and c["dns_lookups"] == 0 and c["bytes_sent"] == 2500
    assert c["first_seen_utc"] == "2026-12-08T07:30:03Z"  # +05:30 converted to UTC
    d = r["connections"]["app-measurement.com"]
    assert d["dns_lookups"] == 1 and d["connections"] == 1
    assert r["rows_without_server_name"] == 1  # the row with an empty Info


def test_pcapdroid_package_filter_excludes_other_apps():
    from audit import pcapdroid
    r = pcapdroid.analyze_pcapdroid(str(PCAP), SIGS, package="com.demo.app", phase="P1 first launch")
    assert r["rows_used"] == 6 and "www.clarity.ms" not in r["connections"] and "tracker.unrelated.example" not in r["connections"]
    assert r["phase"] == "P1 first launch"
    assert not any(t["name"] == "Microsoft Clarity" for t in r["trackers"])  # belonged to the other app


def test_pcapdroid_cli_autodetect_findings_and_dashboard(tmp_path):
    out, findings = run(["analyze", str(PCAP), "--package", "com.demo.app", "--phase", "P1",
                         "--declared", str(FIX / "declared_demo.json")], tmp_path)
    titles = {f["title"].rsplit(" (", 1)[0]: f for f in findings if f["type"] == "tracker"}
    assert titles["AppsFlyer"]["status"] == "undeclared" and "contacted by the app" in titles["AppsFlyer"]["detail"]
    assert report.verify(str(out)) == []
    assert cli.main(["dashboard", str(out)]) == 0
    html = (out / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert "PCAPdroid connections" in html and "content not visible" in html


def test_pcapdroid_rejects_other_csv(tmp_path):
    f = tmp_path / "x.csv"
    f.write_text("a,b,c\n1,2,3\n", encoding="utf-8")
    from audit import pcapdroid
    with pytest.raises(SystemExit):
        pcapdroid.analyze_pcapdroid(str(f), SIGS)
