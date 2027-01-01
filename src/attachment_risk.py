"""Offline attachment-risk scorer for phishing triage (MITRE T1566.001).

Scores attachment *filenames* only — it never opens, downloads or executes
anything. Flags double extensions (invoice.pdf.exe), executable/script
types, macro-enabled Office formats, archive-borne payload hints, and
right-to-left override characters used to disguise the real extension.
"""
import sys
EXECUTABLE = {".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js",
              ".jar", ".msi", ".hta", ".lnk", ".iso", ".img"}
MACRO_OFFICE = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}
ARCHIVE = {".zip", ".rar", ".7z", ".gz"}
DOC_LIKE = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png"}

def score_attachment(name):
    low = name.strip().lower()
    reasons, score = [], 0
    if "\u202e" in name:
        reasons.append("right-to-left override disguises the real extension"); score += 50
    parts = low.rsplit(".", 2)
    ext = "." + parts[-1] if len(parts) > 1 else ""
    if len(parts) == 3 and ("." + parts[1]) in DOC_LIKE and ext in EXECUTABLE | MACRO_OFFICE:
        reasons.append(f"double extension ({parts[1]} then {ext[1:]})"); score += 40
    if ext in EXECUTABLE:
        reasons.append(f"executable/script attachment type {ext}"); score += 40
    elif ext in MACRO_OFFICE:
        reasons.append(f"macro-enabled Office format {ext}"); score += 30
    elif ext in ARCHIVE:
        reasons.append("archive can hide a payload; inspect contents in a sandbox"); score += 15
    verdict = "HIGH" if score >= 40 else "MEDIUM" if score >= 15 else "LOW"
    return {"attachment": name, "score": score, "risk": verdict, "reasons": reasons}

SAMPLE = ["invoice.pdf.exe", "Q4-report.xlsm", "photos.zip", "meeting-notes.docx"]

if __name__ == "__main__":
    names = sys.argv[1:] or SAMPLE
    for n in names:
        r = score_attachment(n)
        print(f"{r['risk']:6} {r['score']:3} {r['attachment']}"
              + (f" — {'; '.join(r['reasons'])}" if r["reasons"] else ""))
