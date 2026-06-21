# Architecture

`syslogcef` converts syslog and JSON events into ArcSight CEF through a small,
deterministic pipeline. Every stage is pure and independently testable.

```
Input line
  -> format detection        (converters._parse_line_to_event)
  -> parser                   (parsing.parse_syslog  |  converters.from_json)
  -> canonical event model    (utils.ParsedEvent)
  -> source mapping           (mappings/*)
  -> CEF serializer           (cef.build_cef / CEFHeader)
  -> validation (optional)    (validation.validate_cef)
  -> output
```

## Layers

| Layer | Module | Responsibility |
| --- | --- | --- |
| Format detection | `converters._parse_line_to_event` | JSON vs syslog by leading `{` or CLI `--format` |
| Syslog parser | `parsing.py` | RFC3164/RFC5424, PRI, timestamps, structured data, key/value |
| JSON parser / normalizer | `converters.from_json` + `utils.flatten` | Flatten nested ECS docs and arrays to canonical dotted keys |
| Canonical model | `utils.ParsedEvent` | Vendor-neutral event: timestamp, host, app, priority, message, fields |
| Mapping | `mappings/` | Translate a `ParsedEvent` into CEF signature/name/severity/extensions |
| Severity | `cef.priority_to_severity`, `cef.log_level_to_severity` | Deterministic severity from syslog PRI or textual log level |
| Serializer | `cef.py` | Build header + extensions with strict escaping |
| Validation | `validation.py` | Structural checks on emitted CEF and canonical events |
| CLI | `cli.py` | Streaming I/O, watch mode, worker pool, stats, validation, overrides |

## Canonical event model

`ParsedEvent` is the single contract between parsers and mappings. Both the
syslog parser (`ParsedSyslog.as_event`) and the JSON parser (`from_json`) emit it,
so a mapping never needs to know which input format produced the event. This is
what keeps the CLI and library output identical.

## Why this shape

- **Deterministic first.** No probabilistic logic is on the conversion path.
- **Source-specific mappings are data, not control flow.** Adding a vendor means
  adding a `Mapping`, not editing the core.
- **Escaping is centralised** in `cef.py` so every field is escaped exactly once,
  the same way, everywhere.

See [mappings.md](mappings.md) for how to add a source and
[ml-roadmap.md](ml-roadmap.md) for the optional, assistive ML layer.
