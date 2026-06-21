from __future__ import annotations

import json
import logging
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
from .utils import ParsedEvent, ensure_tz, flatten, sanitize_text

__all__ = ["convert_line", "parse_syslog", "from_json", "to_cef"]


DEFAULT_VENDOR = "JSON-SYSLOG"
DEFAULT_PRODUCT = "syslogcef"
DEFAULT_VERSION = "0.1.0"

logger = logging.getLogger("syslogcef")


def parse_syslog(line: str, *, default_tz: tzinfo | None = None) -> ParsedSyslog:
    return _parse_syslog(line, default_tz=default_tz)


def from_json(event: MappingABC[str, Any], *, default_tz: tzinfo | None = None) -> ParsedEvent:
    # Flatten nested JSON (real Elasticsearch ``_source`` documents) and
    # pre-flattened dotted documents to the same canonical key space, so ECS
    # fields such as ``source.ip`` are addressable regardless of input shape.
    flat = flatten(event)
    timestamp = _parse_timestamp(flat)
    if timestamp:
        timestamp = ensure_tz(timestamp, default_tz)
    host = _coalesce(
        flat,
        ["host", "hostname", "deviceHostName", "host.name", "observer.name", "log.source.address"],
    )
    app = _coalesce(
        flat,
        ["app", "appname", "process", "program", "process.name", "service.type", "event.module"],
    )
    priority = _coalesce_int(flat, ["priority"])
    message = sanitize_text(flat.get("message") or flat.get("msg") or json.dumps(event))
    fields = {
        key: sanitize_text(value)
        for key, value in flat.items()
        if value is not None and value != ""
    }
    return ParsedEvent(
        timestamp=timestamp,
        host=host,
        app_name=app,
        priority=priority,
        message=message,
        fields=fields,
        raw=event,
        source=app or host,
    )


def _parse_timestamp(fields: MappingABC[str, Any]) -> datetime | None:
    for key in ("timestamp", "time", "@timestamp", "eventTime", "event.created", "event.start"):
        value = fields.get(key)
        if not value:
            continue
        parsed = smart_parse(str(value))
        if parsed is not None:
            return parsed
    return None


def _coalesce_int(data: MappingABC[str, Any], keys: Iterable[str]) -> int | None:
    for key in keys:
        if key in data:
            try:
                return int(data[key])
            except (TypeError, ValueError):
                return None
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
    # Vendor/product/version belong to the CEF header (set above) and must not be
    # duplicated as extension keys, which are reserved for event attributes.
    extensions: dict[str, str] = {}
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
        mapping_obj = mapping or get_mapping(source)
        return to_cef(parsed_event, vendor, product, version, mapping_obj)
    except Exception as exc:
        if strict:
            raise
        logger.warning("falling back for unparseable line: %s", exc)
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
