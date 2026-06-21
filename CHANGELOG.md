# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Fixed
- CEF escaping: a single backslash now escapes to `\\` (was `\\\\`); embedded newlines/carriage returns in headers and extension values are encoded so a record can never split across lines.
- Nested JSON (real Elasticsearch `_source` documents) is flattened to canonical dotted keys instead of leaking Python dict reprs into CEF fields, including the `name` header.
- Arrays are flattened deterministically (scalars joined, objects indexed) rather than rendered as Python list reprs.

### Added
- `elastic`/`ecs` mapping for Elastic Common Schema events (source/destination/ports/user/action/category, signature from `event.code`).
- Severity derivation from `log.level`/`event.severity` (`cef.log_level_to_severity`).
- `utils.flatten` for nested JSON/ECS normalisation.
- `validation` module (`validate_cef`, `is_valid_cef`, `validate_event`) plus CLI `--validate` and `--log-level` flags.
- Cisco mapping now also recognises ECS dotted keys (Cisco-via-Elastic).
- Docs: `docs/architecture.md`, `docs/mappings.md`, `docs/ml-roadmap.md`, `docs/development.md`; JSON fixtures under `tests/data/json/`.

### Changed
- `deviceVendor`/`deviceProduct`/`deviceVersion` are no longer duplicated as extension keys; they live in the CEF header only.

## [0.1.0] - 2024-06-06
### Added
- Initial Python package layout with `syslogcef` module and CLI.
- RFC3164/RFC5424 parsers with key/value and structured data extraction.
- CEF encoder with deterministic severity mapping and escaping.
- Mapping framework plus default, Cisco, Linux, F5 and VMware implementations.
- Streaming CLI with watch mode, worker pool, stats and mapping overrides.
- Test suite covering parsing, encoding, converters and CLI.
- Pre-commit configuration, CI workflow, benchmark helper and updated documentation.
