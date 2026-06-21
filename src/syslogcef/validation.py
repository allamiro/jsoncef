"""Deterministic validation of CEF records and canonical events.

This is a lightweight, dependency-free structural validator. It checks the shape
of a CEF string and the basic invariants of a :class:`ParsedEvent`; it is not a
full ArcSight conformance test, but it catches the failures that matter for a
log pipeline: missing header fields, out-of-range severity, unescaped delimiters
and split records.
"""

from __future__ import annotations

import re

from .utils import ParsedEvent

__all__ = ["validate_cef", "is_valid_cef", "validate_event"]

# CEF:Version|Vendor|Product|Version|SignatureID|Name|Severity|Extension
_CEF_PREFIX = re.compile(r"^CEF:(?P<version>\d+)\|")


def validate_cef(line: str) -> list[str]:
    """Return a list of structural problems with a CEF string (empty == valid)."""

    problems: list[str] = []
    if "\n" in line.rstrip("\n") or "\r" in line.rstrip("\r"):
        problems.append("record contains an embedded newline/carriage return")
    match = _CEF_PREFIX.match(line)
    if not match:
        problems.append("missing 'CEF:<version>|' prefix")
        return problems

    # Split into the 7 header fields, honouring backslash-escaped pipes.
    header, _, _extension = _split_header(line)
    if len(header) < 7:
        problems.append(f"expected 7 header fields, found {len(header)}")
        return problems

    severity_raw = header[6]
    try:
        severity = int(severity_raw)
    except ValueError:
        problems.append(f"severity is not an integer: {severity_raw!r}")
    else:
        if not 0 <= severity <= 10:
            problems.append(f"severity {severity} outside 0-10 range")

    for index, label in ((1, "deviceVendor"), (2, "deviceProduct"), (5, "name")):
        if not header[index]:
            problems.append(f"empty required header field: {label}")
    return problems


def _split_header(line: str) -> tuple[list[str], str, str]:
    """Split a CEF line into header fields, the raw header, and the extension."""

    fields: list[str] = []
    current: list[str] = []
    escaped = False
    rest = ""
    body = line[len("CEF:") :]
    for i, char in enumerate(body):
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == "|":
            fields.append("".join(current))
            current = []
            if len(fields) == 7:
                rest = body[i + 1 :]
                break
            continue
        current.append(char)
    else:
        fields.append("".join(current))
    # Strip the trailing severity+space that may have leaked when no extension.
    if len(fields) == 7 and not rest:
        last = fields[6]
        if " " in last:
            fields[6], _, rest = last.partition(" ")
    return fields, "|".join(fields), rest


def is_valid_cef(line: str) -> bool:
    return not validate_cef(line)


def validate_event(event: ParsedEvent) -> list[str]:
    """Return a list of problems with a canonical event (empty == valid)."""

    problems: list[str] = []
    if not isinstance(event.message, str):
        problems.append("message must be a string")
    if event.priority is not None and not 0 <= event.priority <= 191:
        problems.append(f"syslog priority {event.priority} outside 0-191 range")
    if event.timestamp is not None and event.timestamp.tzinfo is None:
        problems.append("timestamp is timezone-naive")
    return problems
