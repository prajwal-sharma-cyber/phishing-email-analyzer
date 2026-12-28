# SPF / DKIM / DMARC Authentication-Results

The receiving mail server already did the hard work: it stamps an
`Authentication-Results` header with SPF, DKIM and DMARC outcomes.
`src/auth_results.py` turns that header into an analyst verdict, including
whether the authenticated domain aligns with the visible From domain.

```bash
python3 src/auth_results.py samples/06-spoofed-auth-fail.eml
```

Sample output:

```json
{"checks": {"spf": "fail", "dkim": "fail", "dmarc": "fail"}, "verdict": "SPOOF_LIKELY", "risk": "HIGH"}
```

Verdicts: `AUTHENTICATED` (DMARC pass + aligned), `SPOOF_LIKELY` (DMARC
fail or 2+ failures), `PARTIAL_FAILURE`, `CHECKS_PASS_UNALIGNED`, and
`NO_RESULTS` when the header is missing — missing is flagged, never
treated as a pass. Exit code 1 on HIGH risk. Fully offline: no DNS
lookups and the message never leaves your machine. Related MITRE ATT&CK:
T1566 Phishing (the spoofed message is the delivery mechanism).
