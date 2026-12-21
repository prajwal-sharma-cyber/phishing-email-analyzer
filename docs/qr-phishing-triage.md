# QR-code phishing (quishing) triage

Sample `05-qr-code-phish.eml` is the text half of a QR phish: the real
payload would be a QR image, because a QR code hides the destination URL
from link scanners and pushes the victim onto a phone, where the address
bar is small and endpoint protection is usually absent.

## What the analyser can and cannot see

It scores everything around the QR code -- authentication failures,
look-alike sender domain, Reply-To mismatch, urgency, and any fallback
link in the body. It does **not** decode QR images yet (see the README
roadmap), so a clean score never clears an email whose only call to
action is "scan this".

## Manual checklist

1. Never scan the code with a personal phone. Decode it offline (for
   example `zbarimg` on the saved image in a VM) or read the URL from a
   screenshot tool that shows the destination without opening it.
2. Check the decoded domain the same way as any link: look-alike brand,
   risky TLD, raw IP, URL shortener.
3. Search the mailbox for other recipients and for the same sender or
   image hash; QR campaigns are usually sent in bulk.
4. Ask the reporter whether they scanned it and entered credentials. If
   yes, treat it as credential compromise: reset password, revoke
   sessions, check MFA enrolment and mailbox rules.
5. Record the decoded URL, sender domain and originating IP in the
   ticket so the next analyst can search for them.
