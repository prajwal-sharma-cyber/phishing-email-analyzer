"""The QR-phish sample must score MALICIOUS on its headers and language,
even though the analyser cannot decode the QR image itself.

Run from the repository root:  python -m pytest test_qr_sample.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from email_analyzer import analyse  # noqa: E402

def test_qr_phish_sample_is_malicious():
    report = analyse(Path(__file__).parent / "05-qr-code-phish.eml")
    assert report.verdict == "MALICIOUS"
    details = " ".join(f.detail for f in report.findings)
    assert "DMARC fail" in details
