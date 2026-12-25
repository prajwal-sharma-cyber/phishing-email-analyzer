import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from stix_export import build_bundle


def test_bundle_contains_one_indicator_per_value():
    bundle = build_bundle({"url": ["https://login.example.test/"], "domain": ["example.test"]})
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) == 2
    assert bundle["objects"][0]["pattern_type"] == "stix"


def test_ids_are_stable_across_exports():
    first = build_bundle({"email": ["attacker@example.test"]})
    second = build_bundle({"email": ["attacker@example.test"]})
    assert first == second


def test_duplicates_collapse_and_empties_are_ignored():
    bundle = build_bundle({"domain": ["example.test", "example.test", "  "], "url": []})
    assert len(bundle["objects"]) == 1


def test_unknown_kind_is_rejected():
    with pytest.raises(ValueError):
        build_bundle({"phone": ["+61 400 000 000"]})


def test_quoted_value_is_refused_not_escaped_into_a_pattern():
    with pytest.raises(ValueError):
        build_bundle({"url": ["https://example.test/' OR '1'='1"]})
