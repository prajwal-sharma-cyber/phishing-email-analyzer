import sys; sys.path.insert(0, "src")
from auth_results import parse_auth_results

PASS = "mx.example.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com"
FAIL = "mx.example.com; spf=fail smtp.mailfrom=evil-example.invalid; dkim=fail header.d=evil-example.invalid; dmarc=fail header.from=example.com"

def test_aligned_pass_is_authenticated():
    r = parse_auth_results(PASS, "example.com")
    assert r["verdict"] == "AUTHENTICATED" and r["risk"] == "LOW" and r["aligned"]

def test_dmarc_fail_is_spoof_likely():
    r = parse_auth_results(FAIL, "example.com")
    assert r["verdict"] == "SPOOF_LIKELY" and r["risk"] == "HIGH"
    assert set(r["failed"]) == {"spf", "dkim", "dmarc"}

def test_missing_header_is_flagged_not_passed():
    r = parse_auth_results("", "example.com")
    assert r["verdict"] == "NO_RESULTS" and r["risk"] == "MEDIUM"

def test_subdomain_alignment_counts():
    h = "mx; spf=pass smtp.mailfrom=mail.example.com; dmarc=pass header.from=example.com"
    assert parse_auth_results(h, "example.com")["aligned"]

def test_single_softfail_is_partial():
    h = "mx; spf=softfail smtp.mailfrom=example.com; dkim=pass header.d=example.com"
    r = parse_auth_results(h, "example.com")
    assert r["verdict"] == "PARTIAL_FAILURE" and r["failed"] == ["spf"]
