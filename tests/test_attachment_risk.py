import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from attachment_risk import score_attachment

def test_double_extension_high():
    r = score_attachment("invoice.pdf.exe")
    assert r["risk"] == "HIGH" and any("double extension" in x for x in r["reasons"])

def test_macro_office_medium_or_higher():
    assert score_attachment("Q4-report.xlsm")["score"] >= 30

def test_plain_document_low():
    r = score_attachment("meeting-notes.docx")
    assert r["risk"] == "LOW" and r["reasons"] == []

def test_archive_flagged_for_sandbox():
    assert score_attachment("photos.zip")["risk"] == "MEDIUM"
