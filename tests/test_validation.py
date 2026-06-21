"""Tests for the deterministic CEF/event validation layer."""

from __future__ import annotations

from datetime import datetime, timezone

from syslogcef.converters import convert_line
from syslogcef.utils import ParsedEvent
from syslogcef.validation import is_valid_cef, validate_cef, validate_event


def test_valid_cef_passes():
    line = "CEF:0|Vendor|Product|1.0|100|Test event|5|src=1.2.3.4 msg=hello"
    assert validate_cef(line) == []
    assert is_valid_cef(line)


def test_valid_cef_without_extension():
    assert is_valid_cef("CEF:0|Vendor|Product|1.0|100|Test|5")


def test_missing_prefix_is_invalid():
    problems = validate_cef("not a cef line")
    assert any("prefix" in p for p in problems)


def test_too_few_header_fields_is_invalid():
    problems = validate_cef("CEF:0|Vendor|Product|1.0")
    assert any("header fields" in p for p in problems)


def test_severity_out_of_range_is_invalid():
    problems = validate_cef("CEF:0|V|P|1.0|sig|name|42|a=b")
    assert any("severity" in p for p in problems)


def test_embedded_newline_detected():
    problems = validate_cef("CEF:0|V|P|1.0|sig|na\nme|5|a=b")
    assert any("newline" in p for p in problems)


def test_real_conversion_output_is_valid():
    cef = convert_line('{"message": "hi", "host": "h"}', source="default")
    assert is_valid_cef(cef)


def test_validate_event_flags_naive_timestamp():
    event = ParsedEvent(
        timestamp=datetime(2023, 1, 1, 0, 0, 0),
        host=None,
        app_name=None,
        priority=None,
        message="x",
    )
    assert any("naive" in p for p in validate_event(event))


def test_validate_event_ok():
    event = ParsedEvent(
        timestamp=datetime(2023, 1, 1, tzinfo=timezone.utc),
        host="h",
        app_name="a",
        priority=30,
        message="x",
    )
    assert validate_event(event) == []
