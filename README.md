# Phishing Email Analyzer

![tests](https://github.com/prajwal-sharma-cyber/phishing-email-analyzer/actions/workflows/tests.yml/badge.svg) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

A command-line tool that does the first ten minutes of a SOC analyst's phishing triage automatically. Give it a saved `.eml` file and it checks authentication, sender spoofing, routing, links, attachments and language, then gives a verdict and writes a Markdown report.

Standard library only. Nothing in the email is opened, clicked or executed.

## How to access this project

**Who it's for:** SOC/IT support analysts triaging reported phishing, and staff who want to understand why an email looks suspicious. Relevant ATT&CK technique: T1566 Phishing.

**You need:** Python 3.10+; standard library only.

1. Open the repository on GitHub and read this README top to bottom — the sample output below shows what you should see.
2. Clone it and run the included synthetic sample (no real data needed):

```bash
git clone https://github.com/prajwal-sharma-cyber/phishing-email-analyzer.git
cd phishing-email-analyzer
python src/email_analyzer.py samples/02-credential-phish.eml
```

3. Compare your terminal output with **Sample output** below, then explore the linked `docs/` guides and run the tests (`python -m pytest -q` where tests are included).

## What it checks

| Area | Checks |
|---|---|
| Authentication | SPF, DKIM and DMARC results from `Authentication-Results` |
| Sender | `From` vs `Reply-To` vs `Return-Path`; display name claiming a brand the address does not belong to |
| Routing | `Received` chain, originating IP, missing reverse DNS |
| Links | plain HTTP, raw IPs, punycode, risky TLDs, look-alike brands (`micros0ft`), link text showing a different domain |
| Attachments | SHA-256 hash (to search in VirusTotal yourself), macro and script types, double extensions such as `.pdf.zip` |
| Language | urgency and threats, requests to verify passwords or "enable content" |

Each finding adds points. **0-3 CLEAN, 4-7 SUSPICIOUS, 8+ MALICIOUS.**

QR-code phishing ("quishing") sample: `05-qr-code-phish.eml`, with a manual triage checklist in [docs/qr-phishing-triage.md](docs/qr-phishing-triage.md). The analyser scores the headers, sender and language around the QR code; it does not decode QR images yet.

## Quick start

```bash
git clone https://github.com/prajwal-sharma-cyber/phishing-email-analyzer.git
cd phishing-email-analyzer

python src/email_analyzer.py samples/02-credential-phish.eml
python src/email_analyzer.py samples/ --report reports/
```

## Sample output

```text
02-credential-phish.eml
Subject: URGENT: Your mailbox will be suspended within 24 hours
From:    Microsoft 365 Security <no-reply@microsoft.com>
VERDICT: MALICIOUS  (score 22)
------------------------------------------------------------------------
 [X] auth       SPF fail
 [!] auth       DKIM none
 [X] auth       DMARC fail
 [X] sender     Reply-To (outlook-support.example-bulk.top) differs from From (microsoft.com) - replies go to someone else
 [X] links      look-alike of 'microsoft' in micros0ft-365-verify.example-bulk.top
 [X] links      link text shows login.microsoftonline.com but goes to micros0ft-365-verify.example-bulk.top
 [!] language   Urgency / pressure: act now, immediately, permanent, suspended, urgent
```

The `From` header says microsoft.com, but DMARC failed, so Microsoft did not send it. That one line is the most important finding in most phishing investigations.

## Analysing your own emails safely

1. In Gmail: open the email > three dots > **Download message** (saves `.eml`).
   In Outlook on the web: open the email > **...** > **Download** (or forward it as an attachment to yourself and save the attachment).
2. Run `python src/email_analyzer.py path/to/message.eml --report reports/`.
3. Read `reports/<name>.md`. Search any attachment hash on VirusTotal **by hash only** - do not upload files that might contain personal data.

> Do not commit real emails to GitHub. They contain names, addresses and sometimes personal information.

## Project structure

```text
phishing-email-analyzer/
├── samples/            three safe sample emails (clean, credential phish, malicious attachment)
├── src/email_analyzer.py
├── tests/test_analyzer.py
└── requirements.txt    (standard library only)
```

## STIX 2.1 export

Indicators from an analysed email can be exported as a STIX 2.1 bundle for a
SIEM or threat-intel platform, with stable IDs so re-exports do not create
duplicates:

```bash
python src/stix_export.py samples/sample_indicators.json > bundle.json
```

Details: [docs/stix-export.md](docs/stix-export.md).

## SPF / DKIM / DMARC verdicts

Parse the `Authentication-Results` header into a spoofing verdict with
From-domain alignment:

```bash
python3 src/auth_results.py samples/06-spoofed-auth-fail.eml
```

Sample output:

```json
{"checks": {"spf": "fail", "dkim": "fail", "dmarc": "fail"}, "verdict": "SPOOF_LIKELY", "risk": "HIGH"}
```

See [docs/auth-results.md](docs/auth-results.md).

## Ideas to extend it

- Look up attachment hashes with the VirusTotal API (free key)
- Parse `.msg` files with the `extract-msg` package
- Extract QR codes from images ("quishing")

## Disclaimer

Sample emails are fictional and use reserved `.example` domains and RFC 5737 IP addresses. Attachments in the samples are harmless text with risky-looking names.

## URL risk scoring (new)
`src/url_risk.py` scores URL strings offline (never fetches them):
IP-literal hosts, punycode, credentials-in-URL, brand-in-subdomain and
bait words, for MITRE T1566 triage. Run `python3 src/url_risk.py`.
See [docs/url-risk.md](docs/url-risk.md).

## Attachment-risk scoring (new)
`src/attachment_risk.py` scores attachment filenames offline (double
extensions, executables, macro Office files, archives) for MITRE T1566.001
triage — it never opens the file. Run
`python3 src/attachment_risk.py invoice.pdf.exe`. See
[docs/attachment-risk.md](docs/attachment-risk.md).
