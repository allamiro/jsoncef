from __future__ import annotations

import json

from jsoncef.converters import convert_line, from_json, select_mapping, to_cef
from jsoncef.mappings import get_mapping
from jsoncef.utils import flatten_json

ECS_EVENT = {
    "@timestamp": "2026-08-11T09:15:00Z",
    "ecs": {"version": "8.11.0"},
    "message": "Connection denied",
    "event": {
        "action": "connection_denied",
        "category": ["network"],
        "code": "FW-1001",
        "severity": 7,
        "outcome": "failure",
    },
    "host": {"name": "fw01.example.com"},
    "source": {"ip": "10.1.1.1", "port": 51515, "user": {"name": "alice"}},
    "destination": {"ip": "203.0.113.9", "port": 443},
    "network": {"transport": "tcp"},
    "rule": {"name": "deny-outbound"},
}


def test_flatten_json_nested_and_lists():
    flat = flatten_json({"a": {"b": {"c": 1}}, "tags": ["x", "y"], "top": "v"})
    assert flat == {"a.b.c": 1, "tags": "x, y", "top": "v"}


def test_from_json_flattens_ecs_fields():
    event = from_json(ECS_EVENT)
    assert event.host == "fw01.example.com"
    assert event.fields["source.ip"] == "10.1.1.1"
    assert event.message == "Connection denied"


def test_ecs_mapping_produces_cef_keys():
    event = from_json(ECS_EVENT)
    cef = to_cef(event, "Vendor", "Product", "1.0", get_mapping("ecs"))
    assert "|FW-1001|" in cef
    assert "|7|" in cef
    assert "src=10.1.1.1" in cef
    assert "dst=203.0.113.9" in cef
    assert "spt=51515" in cef
    assert "dpt=443" in cef
    assert "suser=alice" in cef
    assert "act=connection_denied" in cef
    assert "proto=tcp" in cef
    assert "cat=network" in cef
    assert "cs1Label=ruleName" in cef
    assert "cs1=deny-outbound" in cef


def test_convert_line_autodetects_ecs():
    cef = convert_line(json.dumps(ECS_EVENT))
    assert "src=10.1.1.1" in cef
    assert "act=connection_denied" in cef


def test_select_mapping_defaults_for_plain_json():
    event = from_json({"message": "hi", "host": "h1"})
    assert select_mapping(event).name == "default"


def test_ecs_log_level_severity():
    event = from_json(
        {
            "@timestamp": "2026-08-11T09:15:00Z",
            "log": {"level": "error"},
            "event": {"action": "boom"},
            "message": "x",
        }
    )
    result = get_mapping("ecs").map(event)
    assert result.severity == 7
