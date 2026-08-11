from __future__ import annotations

import json
from collections.abc import Iterable
from collections.abc import Mapping as MappingABC
from datetime import datetime, tzinfo
from typing import Any

from ._datetime import smart_parse
from .cef import CEFHeader, build_cef
from .mappings import get_mapping
from .mappings.base import Mapping
from .parsing import ParsedSyslog
from .parsing import parse_syslog as _parse_syslog
from .utils import ParsedEvent, ensure_tz, flatten_json, sanitize_text

__all__ = ["convert_line", "parse_syslog", "from_json", "select_mapping", "to_cef"]


DEFAULT_VENDOR = "JSONCEF"
DEFAULT_PRODUCT = "jsoncef"
DEFAULT_VERSION = "0.2.0"


def parse_syslog(line: str, *, default_tz: tzinfo | None = None) -> ParsedSyslog:
    return _parse_syslog(line, default_tz=default_tz)


def from_json(event: MappingABC[str, Any], *, default_tz: tzinfo | None = None) -> ParsedEvent:
    flat = flatten_json(event)
    timestamp = _parse_timestamp(flat)
    if timestamp:
        timestamp = ensure_tz(timestamp, default_tz)
    host = _coalesce(flat, ["host.name", "host.hostname", "host", "hostname", "deviceHostName"])
    app = _coalesce(flat, ["app", "appname", "process", "program", "process.name"])
    priority = None
    for priority_key in ("priority", "log.syslog.priority"):
        if priority_key in flat:
            try:
                priority = int(flat[priority_key])
            except (TypeError, ValueError):
                priority = None
            break
    message = sanitize_text(flat.get("message") or flat.get("msg") or json.dumps(event))
    fields = {key: value for key, value in flat.items() if value is not None}
    return ParsedEvent(
        timestamp=timestamp,
        host=host,
        app_name=app,
        priority=priority,
        message=message,
        fields={k: sanitize_text(v) for k, v in fields.items()},
        raw=event,
        source=app or host,
    )


def _parse_timestamp(event: MappingABC[str, Any]) -> datetime | None:
    for key in ("timestamp", "time", "@timestamp", "eventTime"):
        value = event.get(key)
        if not value:
            continue
        parsed = smart_parse(str(value))
        if parsed is not None:
            return parsed
    return None


def _coalesce(data: MappingABC[str, Any], keys: Iterable[str]) -> str | None:
    for key in keys:
        value = data.get(key)
        if value:
            return sanitize_text(value)
    return None


def to_cef(
    event: ParsedEvent,
    vendor: str,
    product: str,
    version: str,
    mapping: Mapping,
) -> str:
    mapping_result = mapping.map(event)
    severity = max(0, min(mapping_result.severity, 10))
    header = CEFHeader(
        device_vendor=vendor,
        device_product=product,
        device_version=version,
        signature_id=mapping_result.signature_id,
        name=mapping_result.name,
        severity=severity,
    )
    extensions = {
        "deviceVendor": vendor,
        "deviceProduct": product,
        "deviceVersion": version,
    }
    if event.timestamp:
        extensions["end"] = event.timestamp.isoformat()
    if event.host:
        extensions["deviceHostName"] = event.host
    if event.app_name:
        extensions["deviceProcessName"] = event.app_name
    if event.priority is not None:
        extensions["syslogSeverity"] = str(event.priority % 8)
    extensions.update(mapping_result.extensions)
    return build_cef(header, extensions)


def convert_line(
    line: str,
    source: str | None = None,
    mapping: Mapping | None = None,
    *,
    vendor: str = DEFAULT_VENDOR,
    product: str = DEFAULT_PRODUCT,
    version: str = DEFAULT_VERSION,
    default_tz: tzinfo | None = None,
    strict: bool = False,
) -> str:
    try:
        parsed_event = _parse_line_to_event(line, default_tz=default_tz)
        mapping_obj = select_mapping(parsed_event, source, mapping)
        return to_cef(parsed_event, vendor, product, version, mapping_obj)
    except Exception as exc:
        if strict:
            raise
        fallback_event = ParsedEvent(
            timestamp=None,
            host=None,
            app_name=None,
            priority=None,
            message=line.strip(),
            fields={
                "flexString1": "parse_error",
                "cs1Label": "error",
                "cs1": sanitize_text(str(exc)),
            },
            raw=None,
            source=source,
        )
        mapping_obj = mapping or get_mapping("default")
        return to_cef(fallback_event, vendor, product, version, mapping_obj)


def select_mapping(
    event: ParsedEvent,
    source: str | None = None,
    mapping: Mapping | None = None,
) -> Mapping:
    """Resolve the mapping for an event: explicit mapping, named source, or auto-detect."""

    if mapping is not None:
        return mapping
    if source:
        return get_mapping(source)
    return get_mapping("ecs" if _looks_like_ecs(event) else "default")


def _looks_like_ecs(event: ParsedEvent) -> bool:
    if event.raw is None:
        return False
    fields = event.fields
    if "ecs.version" in fields:
        return True
    return "@timestamp" in fields and any(
        key.startswith(("source.", "destination.", "event.", "host.", "client.", "server."))
        for key in fields
    )


def _parse_line_to_event(
    line: str,
    *,
    default_tz: tzinfo | None,
) -> ParsedEvent:
    trimmed = line.strip()
    if trimmed.startswith("{"):
        data = json.loads(trimmed)
        if not isinstance(data, MappingABC):
            raise ValueError("JSON log line must be an object")
        return from_json(data, default_tz=default_tz)
    syslog = parse_syslog(line, default_tz=default_tz)
    return syslog.as_event()
