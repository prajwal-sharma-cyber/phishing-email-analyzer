"""Offline URL risk scoring for phishing triage (defensive, no fetching).

Scores a URL string only: IP-literal hosts, punycode, credential-in-URL,
brand names in subdomains of unrelated domains, risky TLDs, deep subdomains
and login/verify bait words. Never resolves or visits the URL.
"""
import ipaddress, re
from urllib.parse import urlparse
BRANDS = ["microsoft", "outlook", "office365", "paypal", "apple", "amazon", "google", "bank"]
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "loan", "work"}
BAIT = ["login", "verify", "secure", "update", "confirm", "signin", "password"]

def score_url(url):
    reasons, score = [], 0
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    if "@" in parsed.netloc:
        score += 30; reasons.append("credentials-in-url (@ before host)")
    try:
        ipaddress.ip_address(host); score += 30; reasons.append("IP-literal host")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        score += 25; reasons.append("punycode host (possible homograph)")
    labels = host.split(".")
    if len(labels) >= 4:
        score += 10; reasons.append(f"deep subdomain ({len(labels)} labels)")
    if labels and labels[-1] in RISKY_TLDS:
        score += 15; reasons.append(f"risky TLD .{labels[-1]}")
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
    for brand in BRANDS:
        if brand in host and brand not in registrable:
            score += 30; reasons.append(f"brand '{brand}' outside registrable domain")
            break
    bait = [w for w in BAIT if w in (parsed.path + "?" + parsed.query).lower()]
    if bait:
        score += 10; reasons.append("bait words: " + ",".join(sorted(set(bait))))
    if parsed.scheme == "http":
        score += 5; reasons.append("plain http")
    verdict = "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
    return {"url": url, "score": score, "verdict": verdict, "reasons": reasons}

if __name__ == "__main__":
    for u in ["https://microsoft.com/en-au", "http://microsoft.verify-login.xyz@185.10.2.3/login"]:
        r = score_url(u); print(r["verdict"], r["score"], u, "-", "; ".join(r["reasons"]) or "clean")
