from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone, tzinfo
from typing import Any


@dataclass(slots=True)
class ParsedEvent:
    """Representation of a normalized event ready for CEF encoding."""

    timestamp: datetime | None
    host: str | None
    app_name: str | None
    priority: int | None
    message: str
    fields: dict[str, Any] = field(default_factory=dict)
    raw: Mapping[str, Any] | None = None
    source: str | None = None

    def copy_with_fields(self, **extra: Any) -> ParsedEvent:
        combined = dict(self.fields)
        combined.update(extra)
        return ParsedEvent(
            timestamp=self.timestamp,
            host=self.host,
            app_name=self.app_name,
            priority=self.priority,
            message=self.message,
            fields=combined,
            raw=self.raw,
            source=self.source,
        )


def sanitize_text(value: Any) -> str:
    """Return a UTF-8 safe string."""

    if value is None:
        return ""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    else:
        text = str(value)
    return text.replace("\u0000", "?")


def safe_int(value: Any) -> int | None:
    try:
        if isinstance(value, bool) or value is None:
            return None
        return int(str(value).strip())
    except (ValueError, TypeError):
        return None


def safe_float(value: Any) -> float | None:
    try:
        if isinstance(value, bool) or value is None:
            return None
        return float(str(value).strip())
    except (ValueError, TypeError):
        return None


def flatten_json(data: Mapping[str, Any], parent: str = "", sep: str = ".") -> dict[str, Any]:
    """Flatten nested JSON objects into dot-separated keys (``source.ip`` style)."""

    items: dict[str, Any] = {}
    for key, value in data.items():
        full_key = f"{parent}{sep}{key}" if parent else str(key)
        if isinstance(value, Mapping):
            items.update(flatten_json(value, full_key, sep))
        elif isinstance(value, (list, tuple)):
            if all(not isinstance(item, (Mapping, list, tuple)) for item in value):
                items[full_key] = ", ".join(str(item) for item in value)
            else:
                items[full_key] = json.dumps(value, default=str)
        else:
            items[full_key] = value
    return items


def ensure_tz(dt: datetime | None, default_tz: tzinfo | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        if default_tz is not None:
            return dt.replace(tzinfo=default_tz)
        return dt.replace(tzinfo=timezone.utc)
    return dt


__all__ = [
    "ParsedEvent",
    "sanitize_text",
    "safe_int",
    "safe_float",
    "flatten_json",
    "ensure_tz",
]
