# Phishing triage checklist

The first ten minutes, in order:

1. **Preserve** the original `.eml` with full headers — do not forward it
   inline, forwarding strips evidence.
2. **Authenticate:** check SPF, DKIM and DMARC results and whether the
   Reply-To domain differs from the From domain.
3. **Sender:** display-name spoofing, look-alike domains, newly registered
   domains, free-mail addresses impersonating executives (BEC).
4. **Links:** hover/inspect the real URL; look-alike brands, URL shorteners,
   credential-harvest paths. Never click from a production workstation.
5. **Attachments:** macro documents, double extensions, archives containing
   executables. Record SHA-256 hashes for the case file.
6. **Scope:** search the mail gateway for other recipients of the same
   sender/subject/hash; check whether anyone replied, clicked or paid.
7. **Contain:** block sender/domain/URL at the gateway, purge delivered
   copies, reset credentials and revoke sessions for anyone who entered them.
8. **Document:** verdict, indicators, affected users, actions taken, and
   report back to the user who reported it — positive reinforcement keeps
   reports coming.
