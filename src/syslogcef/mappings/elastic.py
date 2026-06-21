"""Mapping for Elastic Common Schema (ECS) events.

Elastic Beats/Logstash/Agent emit a source-agnostic schema (ECS) using dotted
field names such as ``source.ip`` and ``event.code``. This mapping translates the
well-known ECS fields into their canonical CEF counterparts deterministically,
which works across vendor modules (Cisco, system, network, etc.) because they all
normalise to ECS upstream.
"""

from __future__ import annotations

from ..cef import log_level_to_severity, priority_to_severity
from ..utils import ParsedEvent, sanitize_text
from .base import BaseMapping, MappingResult

__all__ = ["ElasticMapping", "mapping"]

# ECS field -> CEF extension key. Order is irrelevant; only present keys are emitted.
_FIELD_MAP = {
    "source.ip": "src",
    "source.address": "src",
    "source.port": "spt",
    "source.bytes": "out",
    "source.user.name": "suser",
    "source.domain": "shost",
    "source.mac": "smac",
    "destination.ip": "dst",
    "destination.address": "dst",
    "destination.port": "dpt",
    "destination.bytes": "in",
    "destination.user.name": "duser",
    "destination.domain": "dhost",
    "destination.mac": "dmac",
    "network.transport": "proto",
    "network.protocol": "app",
    "user.name": "suser",
    "url.original": "request",
    "url.full": "request",
    "http.request.method": "requestMethod",
    "process.name": "deviceProcessName",
    "process.pid": "dpid",
}


def _first(fields: dict[str, object], keys: list[str], default: str = "") -> str:
    for key in keys:
        value = fields.get(key)
        if value not in (None, ""):
            return sanitize_text(value)
    return default


def _ecs_severity(fields: dict[str, object], priority: int | None) -> int:
    # Prefer the textual ECS log level, then a numeric event.severity that looks
    # like a syslog level (0-7), then the syslog PRI, then a sane default.
    level = log_level_to_severity(_first(fields, ["log.level", "log.syslog.severity.name"]) or None)
    if level is not None:
        return level
    raw = _first(fields, ["event.severity", "log.syslog.severity.code"])
    if raw.isdigit():
        numeric = int(raw)
        if 0 <= numeric <= 7:
            return priority_to_severity(numeric)
        if 0 <= numeric <= 10:
            return numeric
    return priority_to_severity(priority)


class ElasticMapping(BaseMapping):
    name = "elastic"

    def map(self, event: ParsedEvent) -> MappingResult:
        fields = event.fields
        signature = _first(
            fields,
            ["event.code", "event.action", "event.id", "event.dataset"],
            "ecs",
        )
        name = _first(
            fields,
            ["event.action", "rule.name", "event.dataset"],
            sanitize_text(event.message) or "Elastic Event",
        )
        severity = _ecs_severity(fields, event.priority)

        extensions: dict[str, str] = {"msg": sanitize_text(event.message)}
        host = _first(
            fields, ["host.name", "observer.name", "log.source.address"], event.host or ""
        )
        if host:
            extensions["deviceHostName"] = host

        for source_key, cef_key in _FIELD_MAP.items():
            if source_key in fields:
                extensions.setdefault(cef_key, sanitize_text(fields[source_key]))

        action = _first(fields, ["event.action", "event.outcome"])
        if action:
            extensions["act"] = action
        outcome = _first(fields, ["event.outcome"])
        if outcome:
            extensions["outcome"] = outcome
        category = _first(fields, ["event.category"])
        if category:
            extensions["cs1Label"] = "ecsCategory"
            extensions["cs1"] = category
        dataset = _first(fields, ["event.dataset", "event.module"])
        if dataset:
            extensions["cs2Label"] = "ecsDataset"
            extensions["cs2"] = dataset

        return MappingResult(
            signature_id=signature,
            name=name,
            severity=severity,
            extensions=extensions,
        )


mapping = ElasticMapping()
