# Mappings

A mapping turns a canonical `ParsedEvent` into a `MappingResult`
(`signature_id`, `name`, `severity`, `extensions`). Built-in mappings live in
`src/syslogcef/mappings/` and are selected with `--source`.

| Source | Best for |
| --- | --- |
| `default` | Generic JSON / unknown syslog; preserves all fields |
| `cisco` | Cisco ASA/IOS syslog **and** Cisco-via-Elastic (ECS keys) |
| `linux` | Linux auth/auditd syslog |
| `f5` | F5 BIG-IP client/server addressing |
| `vmware` | vCenter/ESXi user and VM identifiers |
| `elastic` / `ecs` | Any Elastic Common Schema JSON (Beats/Logstash/Agent) |

## The ECS / `elastic` mapping

Elastic emits a source-agnostic schema (ECS) with dotted keys such as
`source.ip`, `destination.port`, `event.code`, `log.level`. `from_json` flattens
nested documents to those keys, and the `elastic` mapping translates the
well-known ones to CEF:

| ECS field | CEF key |
| --- | --- |
| `source.ip` / `source.address` | `src` |
| `source.port` | `spt` |
| `source.user.name` / `user.name` | `suser` |
| `destination.ip` / `destination.address` | `dst` |
| `destination.port` | `dpt` |
| `network.transport` | `proto` |
| `event.code` (then `event.action`, `event.dataset`) | signature id |
| `event.action` / `event.outcome` | `act` |
| `event.category` | `cs1Label`/`cs1` |
| `log.level` / `event.severity` | CEF severity |

Severity resolution order: textual `log.level` -> numeric `event.severity`
(0-7 treated as syslog, 0-10 used directly) -> syslog PRI -> default `3`.

## Adding a new source

1. Create `src/syslogcef/mappings/<name>.py` subclassing `BaseMapping` and
   implementing `map(self, event) -> MappingResult`.
2. Register it in `mappings/__init__.py` (`_REGISTRY`), optionally with aliases.
3. Add a fixture under `tests/data/` and a test asserting the expected CEF.
4. Document it in the table above.

Keep mappings deterministic and use `cef` severity helpers rather than ad-hoc
numbers. Only emit extension keys that are present; never invent values.

## Override files

`--mapping-file <json|yaml>` merges extra extension keys onto any mapping. Values
support Python format strings over event fields, e.g.
`{"externalId": "{event.sequence}"}`. Missing fields fall back to the literal
template instead of raising.
