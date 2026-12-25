# STIX 2.1 export

Analysing one email helps one analyst. Exporting its indicators as a
[STIX 2.1](https://oasis-open.github.io/cti-documentation/stix/intro) bundle
lets a SIEM or threat-intel platform block the same sender, URL and hashes
everywhere else.

```bash
python src/stix_export.py samples/sample_indicators.json > bundle.json
```

Input is a JSON object mapping indicator kind to values: `email`, `url`,
`domain`, `ipv4`, `sha256` (attachment hash). Design choices worth knowing:

- **Stable IDs** — each indicator ID is a uuid5 of its kind and value, so
  re-exporting the same email does not create duplicates downstream.
- **No lookups** — only indicators you pass in are exported. Nothing is
  fetched, resolved or uploaded.
- **Refuses unsafe values** — a value containing a quote is rejected rather
  than escaped into a STIX pattern, so a crafted URL cannot break out of
  the pattern syntax.

Defang indicators before sharing them in chat or tickets; the bundle itself
is meant for machines, not for clicking.
