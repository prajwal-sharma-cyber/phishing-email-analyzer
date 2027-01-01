# Attachment-risk scoring (T1566.001)

`src/attachment_risk.py` scores attachment filenames offline for phishing
triage — double extensions (`invoice.pdf.exe`), executable/script types,
macro-enabled Office formats, archives that can hide payloads, and
right-to-left override characters that disguise the true extension. It
never opens or executes the attachment.

How to access / run:

```bash
git clone https://github.com/prajwal-sharma-cyber/phishing-email-analyzer.git
cd phishing-email-analyzer
python3 src/attachment_risk.py invoice.pdf.exe Q4-report.xlsm meeting-notes.docx
python3 -m pytest tests/test_attachment_risk.py
```

Sample output:

```text
HIGH    80 invoice.pdf.exe — double extension (pdf then exe); executable/script attachment type .exe
MEDIUM  30 Q4-report.xlsm — macro-enabled Office format .xlsm
LOW      0 meeting-notes.docx
```

Combine with the SPF/DKIM/DMARC and URL-risk checks before deciding: a
HIGH attachment from a failing-auth sender is a delete-and-hunt, not a
sandbox curiosity. Sample names are fictional.
