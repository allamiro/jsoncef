# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-08-11
### Changed
- Renamed the project, package, and CLI from `syslogcef` to `jsoncef` to
  avoid colliding with the standalone
  [syslogcef](https://github.com/allamiro/syslogcef) project; this repo now
  focuses on JSON (including Elastic ECS) to CEF conversion.
- `--source` now defaults to automatic selection: ECS events use the new
  `ecs` mapping, everything else the `default` mapping.
- Default CEF header vendor/product are now `JSONCEF`/`jsoncef`.

### Added
- Elastic Common Schema (ECS) support: nested JSON flattening to
  dot-notation fields, an `ecs` mapping translating ~35 ECS fields to
  canonical CEF keys, severity from `event.severity`/`log.level`, and
  automatic ECS detection (`ecs.version` or `@timestamp` plus ECS field
  groups).
- `select_mapping()` public API and `flatten_json()` utility.
- ECS sample data (`samples/ecs.ndjson`) and a dedicated ECS test module.

### Fixed
- CEF output now places the required `|` separator between the severity
  header field and the extension block (previously a space).
- Backslashes are escaped as `\\` per the CEF specification (previously
  quadrupled), `=` is no longer wrongly escaped in header fields, and
  CR/LF are neutralized in both header and extension values so log
  content cannot split records.

### Removed
- Bundled MaxMind GeoLite2 archives (`Elastic/mmdb/`, unused and not
  redistributable), the duplicate top-level `json-logs/`/`syslog-logs/`
  sample directories (fixtures live in `tests/data/`), and the legacy
  `syslog-to-cef.py` wrapper (`elk-json-to-cef.py` lives on as
  `json-to-cef.py`).

## [0.1.0] - 2024-06-06
### Added
- Initial Python package layout with `syslogcef` module and CLI.
- RFC3164/RFC5424 parsers with key/value and structured data extraction.
- CEF encoder with deterministic severity mapping and escaping.
- Mapping framework plus default, Cisco, Linux, F5 and VMware implementations.
- Streaming CLI with watch mode, worker pool, stats and mapping overrides.
- Test suite covering parsing, encoding, converters and CLI.
- Pre-commit configuration, CI workflow, benchmark helper and updated documentation.
