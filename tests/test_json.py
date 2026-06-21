"""Tests for JSON/ECS normalisation in ``from_json`` and the elastic mapping."""

from __future__ import annotations

import json
from pathlib import Path

from syslogcef.converters import from_json, to_cef
from syslogcef.mappings import get_mapping
from syslogcef.utils import flatten

DATA_DIR = Path(__file__).parent / "data" / "json"


def _load(name: str) -> dict:
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))


def test_flatten_nested_and_arrays():
    flat = flatten({"source": {"ip": "1.2.3.4"}, "tags": ["a", "b"], "n": [1, 2]})
    assert flat["source.ip"] == "1.2.3.4"
    assert flat["tags"] == "a, b"
    assert flat["n"] == "1, 2"


def test_flatten_list_of_objects_is_indexed():
    flat = flatten({"items": [{"k": "v0"}, {"k": "v1"}]})
    assert flat["items.0.k"] == "v0"
    assert flat["items.1.k"] == "v1"


def test_from_json_nested_does_not_leak_dict_repr():
    event = from_json(_load("ecs_nested.json"))
    # Nested objects must be flattened, never serialised as Python dict reprs.
    assert all("{" not in v and "'" not in v for v in event.fields.values())
    assert event.fields["source.ip"] == "10.0.0.5"
    assert event.host == "win-dc-01"
    assert event.timestamp is not None and event.timestamp.tzinfo is not None


def test_elastic_mapping_maps_ecs_fields():
    event = from_json(_load("ecs_nested.json"))
    result = get_mapping("elastic").map(event)
    ext = result.extensions
    assert result.signature_id == "4625"
    assert ext["src"] == "10.0.0.5"
    assert ext["spt"] == "51344"
    assert ext["dst"] == "10.0.0.9"
    assert ext["dpt"] == "3389"
    assert ext["suser"] == "alice"
    assert ext["proto"] == "tcp"
    assert ext["act"] == "logon-failed"
    assert ext["deviceHostName"] == "win-dc-01"


def test_elastic_severity_from_log_level():
    event = from_json(_load("ecs_nested.json"))
    # log.level "warning" -> CEF severity 6, overriding any default.
    assert get_mapping("elastic").map(event).severity == 6


def test_ecs_alias_resolves_to_elastic():
    assert get_mapping("ecs") is get_mapping("elastic")


def test_from_json_generic_missing_and_null_fields():
    event = from_json(_load("generic.json"))
    assert event.host == "app-server-1"
    assert event.app_name == "authd"
    # null values are dropped; zero is preserved.
    assert "details" not in event.fields
    assert event.fields["count"] == "0"


def test_from_json_cisco_ecs_fixture_full_pipeline():
    data = json.loads((DATA_DIR.parent / "cisco-ios.json").read_text(encoding="utf-8"))
    event = from_json(data[0])
    cef = to_cef(event, "Cisco", "IOS", "1.0", get_mapping("elastic"))
    assert cef.startswith("CEF:0|Cisco|IOS|1.0|IPACCESSLOGRP|")
    assert "src=198.51.100.197" in cef
    assert "dst=224.0.0.22" in cef


def test_from_json_empty_message_falls_back_to_payload():
    event = from_json({"foo": "bar"})
    assert "foo" in event.message
