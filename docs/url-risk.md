# URL risk scoring

`src/url_risk.py` scores a URL string offline — it never fetches, resolves
or visits it. Signals: credentials-in-URL, IP-literal host, punycode,
brand name outside the registrable domain, risky TLD, deep subdomains,
login/verify bait words, plain http. Supports MITRE T1566 phishing triage.

## How to access / run
```bash
git clone https://github.com/prajwal-sharma-cyber/phishing-email-analyzer.git
cd phishing-email-analyzer
python3 src/url_risk.py
python3 -m pytest tests/test_url_risk.py -q
```
Sample output: `HIGH 85 http://microsoft.verify-login.xyz@185.10.2.3/login - ...`
