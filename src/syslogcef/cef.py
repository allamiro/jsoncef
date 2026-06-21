from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .utils import sanitize_text

__all__ = [
    "CEFHeader",
    "escape_cef_header",
    "escape_cef_extension",
    "format_extensions",
    "priority_to_severity",
    "log_level_to_severity",
    "build_cef",
]


@dataclass(slots=True)
class CEFHeader:
    device_vendor: str
    device_product: str
    device_version: str
    signature_id: str
    name: str
    severity: int
    version: int = 0

    def as_str(self) -> str:
        severity = max(0, min(self.severity, 10))
        parts = [
            f"CEF:{self.version}",
            escape_cef_header(self.device_vendor),
            escape_cef_header(self.device_product),
            escape_cef_header(self.device_version),
            escape_cef_header(self.signature_id),
            escape_cef_header(self.name),
            str(severity),
        ]
        return "|".join(parts)


# Per the ArcSight CEF specification, in the header (prefix) only the pipe and
# backslash characters are special. A literal newline cannot appear in a header,
# so we encode it defensively to keep each record on a single line.
_HEADER_ESCAPE = str.maketrans({"\\": r"\\", "|": r"\|", "\n": r"\n", "\r": r"\r"})
# In an extension value, backslash and equals are special. Records are
# line-oriented, so embedded newlines/carriage returns must be encoded or they
# would split a single event across multiple lines.
_EXTENSION_ESCAPE = str.maketrans({"\\": r"\\", "=": r"\=", "\n": r"\n", "\r": r"\r"})


def escape_cef_header(value: str) -> str:
    """Escape a CEF header field (single backslash -> ``\\``, ``|`` -> ``\\|``)."""

    return sanitize_text(value).translate(_HEADER_ESCAPE)


def escape_cef_extension(value: str) -> str:
    """Escape a CEF extension value (``\\``, ``=`` and newlines)."""

    return sanitize_text(value).translate(_EXTENSION_ESCAPE)


def normalize_extension_key(key: str) -> str:
    normalized = [ch for ch in key if ch.isalnum() or ch in {"_", "-"}]
    if not normalized:
        return "cs1"
    if normalized[0].isdigit():
        normalized.insert(0, "f")
    return "".join(normalized)[:1023]


def format_extensions(pairs: Mapping[str, str] | Iterable[tuple[str, str]]) -> str:
    if isinstance(pairs, Mapping):
        items = [(str(key), str(value)) for key, value in pairs.items()]
    else:
        items = list(pairs)
    return " ".join(
        f"{normalize_extension_key(key)}={escape_cef_extension(str(value))}"
        for key, value in items
        if value is not None and value != ""
    )


def priority_to_severity(priority: int | None) -> int:
    if priority is None:
        return 3
    # RFC5424: priority = facility * 8 + severity (0 emerg - 7 debug)
    syslog_severity = priority % 8
    mapping = {
        0: 10,
        1: 9,
        2: 8,
        3: 7,
        4: 5,
        5: 3,
        6: 2,
        7: 1,
    }
    return mapping.get(syslog_severity, 3)


# Textual log levels (syslog words, ECS ``log.level``, common vendor variants)
# mapped to the CEF 0-10 severity scale.
_LOG_LEVEL_SEVERITY = {
    "emerg": 10,
    "emergency": 10,
    "panic": 10,
    "alert": 9,
    "crit": 9,
    "critical": 9,
    "fatal": 9,
    "err": 7,
    "error": 7,
    "warn": 6,
    "warning": 6,
    "notice": 4,
    "info": 3,
    "information": 3,
    "informational": 3,
    "debug": 1,
    "trace": 1,
}


def log_level_to_severity(level: str | None) -> int | None:
    """Map a textual log level (e.g. ``warning``, ``critical``) to CEF 0-10.

    Returns ``None`` when the level is unknown so callers can fall back to other
    severity signals deterministically.
    """

    if not level:
        return None
    return _LOG_LEVEL_SEVERITY.get(str(level).strip().lower())


def build_cef(
    header: CEFHeader,
    extensions: Mapping[str, str] | Iterable[tuple[str, str]] | None = None,
) -> str:
    payload = header.as_str()
    if extensions:
        payload += " " + format_extensions(extensions)
    return payload
