import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from url_risk import score_url

def test_legit_brand_domain_low():
    assert score_url("https://microsoft.com/en-au")["verdict"] == "LOW"

def test_credential_ip_url_high():
    r = score_url("http://microsoft.verify-login.xyz@185.10.2.3/login")
    assert r["verdict"] == "HIGH" and r["score"] >= 50

def test_brand_in_subdomain_flagged():
    r = score_url("https://paypal.secure-check.example.com/login")
    assert any("brand" in x for x in r["reasons"]) and r["verdict"] in {"MEDIUM", "HIGH"}

def test_punycode_flagged():
    assert any("punycode" in x for x in score_url("https://xn--pypal-4ve.com/")["reasons"])
