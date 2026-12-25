"""Export phishing indicators as a STIX 2.1 bundle.

After analysing a suspicious email, the indicators (sender, URLs, domains,
attachment hashes) are only useful to other tools if they travel in a format
those tools read. STIX 2.1 is that format for threat intelligence platforms.

IDs are derived with uuid5 from the indicator value, so re-exporting the same
email produces the same bundle IDs instead of duplicates. Only indicators
you pass in are exported - nothing is fetched or looked up.
"""
from __future__ import annotations

import json
import sys
import uuid

_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")  # RFC 4122 DNS ns

_PATTERNS = {
    "email": "[email-addr:value = '{value}']",
    "url": "[url:value = '{value}']",
    "domain": "[domain-name:value = '{value}']",
    "ipv4": "[ipv4-addr:value = '{value}']",
    "sha256": "[file:hashes.'SHA-256' = '{value}']",
}


def _indicator(kind: str, value: str) -> dict:
    if kind not in _PATTERNS:
        raise ValueError(f"unsupported indicator kind: {kind!r}")
    if "'" in value:
        raise ValueError(f"indicator value contains a quote, refusing to export: {value!r}")
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid5(_NAMESPACE, kind + ':' + value)}",
        "pattern": _PATTERNS[kind].format(value=value),
        "pattern_type": "stix",
        "indicator_types": ["malicious-activity"],
        "name": f"Phishing {kind}: {value}",
    }


def build_bundle(indicators: dict[str, list[str]]) -> dict:
    """indicators maps kind -> values, e.g. {"url": ["https://..."], ...}.

    Duplicate values collapse to one indicator. Empty kinds are ignored.
    """
    objects, seen = [], set()
    for kind, values in indicators.items():
        for value in values:
            value = value.strip()
            if not value or (kind, value) in seen:
                continue
            seen.add((kind, value))
            objects.append(_indicator(kind, value))
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(_NAMESPACE, json.dumps(sorted(seen)))}",
        "objects": objects,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python src/stix_export.py indicators.json > bundle.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        indicators = json.load(fh)
    print(json.dumps(build_bundle(indicators), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
