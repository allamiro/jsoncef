from __future__ import annotations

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


def flatten(
    value: Any,
    parent_key: str = "",
    sep: str = ".",
) -> dict[str, Any]:
    """Flatten nested JSON into a single dict of dotted keys.

    Mirrors how Elasticsearch/ECS represents documents so that both nested
    (``{"source": {"ip": "1.2.3.4"}}``) and pre-flattened (``{"source.ip": ...}``)
    inputs collapse to the same canonical ``source.ip`` key. Lists of scalars are
    joined with ``", "``; lists of objects are indexed (``tag.0``, ``tag.1``).
    """

    items: dict[str, Any] = {}
    if isinstance(value, Mapping):
        for key, val in value.items():
            new_key = f"{parent_key}{sep}{key}" if parent_key else str(key)
            items.update(flatten(val, new_key, sep))
    elif isinstance(value, (list, tuple)):
        if all(not isinstance(item, (Mapping, list, tuple)) for item in value):
            items[parent_key] = ", ".join(sanitize_text(item) for item in value)
        else:
            for index, item in enumerate(value):
                items.update(flatten(item, f"{parent_key}{sep}{index}", sep))
    else:
        items[parent_key] = value
    return items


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
    "flatten",
    "sanitize_text",
    "safe_int",
    "safe_float",
    "ensure_tz",
]
