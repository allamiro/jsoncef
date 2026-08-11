from __future__ import annotations

from ..cef import priority_to_severity
from ..utils import ParsedEvent, safe_int, sanitize_text
from .base import BaseMapping, MappingResult

__all__ = ["EcsMapping", "mapping", "ECS_TO_CEF"]


ECS_TO_CEF: dict[str, str] = {
    "source.ip": "src",
    "source.port": "spt",
    "source.mac": "smac",
    "source.bytes": "in",
    "source.domain": "shost",
    "source.user.name": "suser",
    "client.ip": "src",
    "client.port": "spt",
    "destination.ip": "dst",
    "destination.port": "dpt",
    "destination.mac": "dmac",
    "destination.bytes": "out",
    "destination.domain": "dhost",
    "destination.user.name": "duser",
    "server.ip": "dst",
    "server.port": "dpt",
    "host.name": "dvchost",
    "host.ip": "dvc",
    "user.name": "suser",
    "user_agent.original": "requestClientApplication",
    "url.original": "request",
    "http.request.method": "requestMethod",
    "network.transport": "proto",
    "event.action": "act",
    "event.outcome": "outcome",
    "event.category": "cat",
    "event.reason": "reason",
    "file.name": "fname",
    "file.path": "filePath",
    "file.size": "fsize",
    "file.hash.md5": "fileHash",
    "process.name": "deviceProcessName",
    "process.pid": "dvcpid",
}

_LOG_LEVEL_SEVERITY: dict[str, int] = {
    "debug": 1,
    "info": 3,
    "informational": 3,
    "notice": 4,
    "warn": 5,
    "warning": 5,
    "err": 7,
    "error": 7,
    "crit": 9,
    "critical": 9,
    "alert": 9,
    "fatal": 10,
    "emerg": 10,
    "emergency": 10,
}


class EcsMapping(BaseMapping):
    """Map Elastic Common Schema (ECS) events onto canonical CEF extension keys."""

    name = "ecs"

    def map(self, event: ParsedEvent) -> MappingResult:
        fields = event.fields
        signature = sanitize_text(
            fields.get("event.code")
            or fields.get("event.id")
            or fields.get("event.dataset")
            or "ecs"
        )
        name = (
            sanitize_text(
                fields.get("event.action") or fields.get("event.dataset") or event.message
            )[:512]
            or "ECS Event"
        )
        extensions: dict[str, str] = {"msg": sanitize_text(event.message)}
        for ecs_key, cef_key in ECS_TO_CEF.items():
            value = fields.get(ecs_key)
            if value is not None and value != "" and cef_key not in extensions:
                extensions[cef_key] = sanitize_text(value)
        if "rule.name" in fields:
            extensions["cs1Label"] = "ruleName"
            extensions["cs1"] = sanitize_text(fields["rule.name"])
        if "ecs.version" in fields:
            extensions["cs2Label"] = "ecsVersion"
            extensions["cs2"] = sanitize_text(fields["ecs.version"])
        return MappingResult(
            signature_id=signature,
            name=name,
            severity=self._severity(event),
            extensions=extensions,
        )

    def _severity(self, event: ParsedEvent) -> int:
        ecs_severity = safe_int(event.fields.get("event.severity"))
        if ecs_severity is not None:
            return max(0, min(ecs_severity, 10))
        level = sanitize_text(event.fields.get("log.level", "")).lower()
        if level in _LOG_LEVEL_SEVERITY:
            return _LOG_LEVEL_SEVERITY[level]
        return priority_to_severity(event.priority)


mapping = EcsMapping()
