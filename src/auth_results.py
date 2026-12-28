"""SPF / DKIM / DMARC Authentication-Results parser.

Reads the Authentication-Results header a receiving mail server stamps on a
message and turns it into a plain verdict a tier-1 analyst can act on:
which checks passed, which failed, and whether the authenticated domain
aligns with the visible From domain (the DMARC alignment idea). A message
that fails DMARC *and* comes from a lookalike From domain is a strong
spoofing signal (MITRE ATT&CK T1566.002 Spearphishing Link / T1585.002
Establish Accounts: Email Accounts for the sending side). Offline parsing
of headers you already have; no DNS lookups, nothing is sent anywhere.
"""
from __future__ import annotations

import argparse
import email
import json
import re
import sys
from email import policy

RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
DOMAIN_RE = re.compile(r"(?:header\.from|smtp\.mailfrom|header\.d)\s*=\s*([^;\s]+)", re.IGNORECASE)


def parse_auth_results(header: str, from_domain: str = "") -> dict:
    """Parse one Authentication-Results header value into a verdict."""
    checks = {m.group(1).lower(): m.group(2).lower() for m in RESULT_RE.finditer(header or "")}
    auth_domains = sorted({d.strip().strip('"').lower() for d in DOMAIN_RE.findall(header or "")})
    from_domain = (from_domain or "").strip().lower()
    aligned = bool(from_domain) and any(
        d == from_domain or d.endswith("." + from_domain) for d in auth_domains)
    failed = [k for k, v in checks.items() if v in ("fail", "softfail", "permerror")]
    if not checks:
        verdict, risk = "NO_RESULTS", "MEDIUM"
    elif checks.get("dmarc") == "pass" and aligned:
        verdict, risk = "AUTHENTICATED", "LOW"
    elif "dmarc" in failed or len(failed) >= 2:
        verdict, risk = "SPOOF_LIKELY", "HIGH"
    elif failed:
        verdict, risk = "PARTIAL_FAILURE", "MEDIUM"
    else:
        verdict, risk = "CHECKS_PASS_UNALIGNED", "MEDIUM"
    return {"checks": checks, "auth_domains": auth_domains,
            "from_domain": from_domain, "aligned": aligned,
            "failed": sorted(failed), "verdict": verdict, "risk": risk}


def analyse_eml(path: str) -> dict:
    with open(path, "rb") as fh:
        msg = email.message_from_binary_file(fh, policy=policy.default)
    from_addr = str(msg.get("From", ""))
    m = re.search(r"@([A-Za-z0-9.-]+)", from_addr)
    header = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
    return parse_auth_results(header, m.group(1) if m else "")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Parse SPF/DKIM/DMARC Authentication-Results from an .eml file.")
    p.add_argument("eml", help="path to a saved .eml message")
    args = p.parse_args(argv)
    result = analyse_eml(args.eml)
    print(json.dumps(result, indent=2))
    return 1 if result["risk"] == "HIGH" else 0


if __name__ == "__main__":
    raise SystemExit(main())
