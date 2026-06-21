from __future__ import annotations

from syslogcef.cef import (
    CEFHeader,
    build_cef,
    escape_cef_extension,
    escape_cef_header,
    format_extensions,
    log_level_to_severity,
    priority_to_severity,
)


def test_escape_cef_header():
    # A single backslash escapes to two; pipe escapes; equals is not special in headers.
    assert escape_cef_header("vendor|name=1\\") == "vendor\\|name=1\\\\"


def test_escape_cef_header_newline():
    assert escape_cef_header("line1\nline2") == "line1\\nline2"


def test_escape_cef_extension_specials():
    assert escape_cef_extension("a=b\\c") == "a\\=b\\\\c"


def test_escape_cef_extension_newline():
    # Embedded newlines must be encoded so a record stays on one line.
    assert escape_cef_extension("l1\nl2\rl3") == "l1\\nl2\\rl3"


def test_format_extensions_keeps_zero_drops_empty():
    out = format_extensions({"cnt": "0", "empty": "", "name": "x"})
    assert "cnt=0" in out
    assert "empty=" not in out
    assert "name=x" in out


def test_log_level_to_severity():
    assert log_level_to_severity("critical") == 9
    assert log_level_to_severity("warning") == 6
    assert log_level_to_severity("informational") == 3
    assert log_level_to_severity("unknown-level") is None
    assert log_level_to_severity(None) is None


def test_build_cef_with_extensions():
    header = CEFHeader(
        device_vendor="Vendor",
        device_product="Product",
        device_version="1.0",
        signature_id="100",
        name="Test",
        severity=5,
    )
    cef = build_cef(header, {"msg": "hello", "src": "1.2.3.4"})
    assert cef.startswith("CEF:0|Vendor|Product|1.0|100|Test|5 ")
    assert "msg=hello" in cef
    assert "src=1.2.3.4" in cef


def test_priority_to_severity_bounds():
    for priority in range(0, 192):
        sev = priority_to_severity(priority)
        assert 0 <= sev <= 10
