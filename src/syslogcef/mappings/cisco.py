from __future__ import annotations

from ..cef import priority_to_severity
from ..utils import ParsedEvent, sanitize_text
from .base import BaseMapping, MappingResult

__all__ = ["CiscoMapping", "mapping"]


class CiscoMapping(BaseMapping):
    name = "cisco"

    def map(self, event: ParsedEvent) -> MappingResult:
        fields = event.fields
        signature = sanitize_text(_first(fields, ["message_id", "event_id", "event.code"], "cisco"))
        message = sanitize_text(fields.get("msg", event.message))
        name = sanitize_text(_first(fields, ["event", "event.action"], message)) or "Cisco Event"
        severity = _severity_from_message(message, event.priority)
        extensions: dict[str, str] = {
            "deviceHostName": sanitize_text(
                event.host or _first(fields, ["host.name", "log.source.address"], "")
            ),
            "deviceProcessName": sanitize_text(event.app_name or ""),
            "msg": message,
        }
        for key in ("src", "dst", "src_ip", "dst_ip", "spt", "dpt", "sport", "dport", "proto"):
            if key in fields:
                normalized_key = _NORMALIZED_KEYS.get(key, key)
                extensions.setdefault(normalized_key, sanitize_text(fields[key]))
        # ECS dotted keys (Cisco events forwarded through Elastic/Beats).
        for ecs_key, cef_key in _ECS_KEYS.items():
            if ecs_key in fields:
                extensions.setdefault(cef_key, sanitize_text(fields[ecs_key]))
        action = _first(fields, ["action", "event.action", "event.outcome"])
        if action:
            extensions["act"] = sanitize_text(action)
        return MappingResult(
            signature_id=signature,
            name=name,
            severity=severity,
            extensions=extensions,
        )


def _severity_from_message(message: str, priority: int | None) -> int:
    lowered = message.lower()
    if any(token in lowered for token in ["deny", "blocked", "teardown"]):
        return 8
    if "allow" in lowered or "permitted" in lowered:
        return 3
    return priority_to_severity(priority)


def _first(fields: dict[str, object], keys: list[str], default: str = "") -> str:
    for key in keys:
        value = fields.get(key)
        if value not in (None, ""):
            return sanitize_text(value)
    return default


_NORMALIZED_KEYS = {
    "src_ip": "src",
    "dst_ip": "dst",
    "sport": "spt",
    "dport": "dpt",
}

_ECS_KEYS = {
    "source.ip": "src",
    "source.port": "spt",
    "destination.ip": "dst",
    "destination.port": "dpt",
    "network.transport": "proto",
}


mapping = CiscoMapping()
