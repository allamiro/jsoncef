# Development

## Branch policy

- Never commit to `main`. All work happens on a development branch (current:
  `last-dev`).
- Do not merge, rewrite, or force-push `main`.
- Commit messages and generated files must **not** contain any AI co-author
  footer.

## Environment

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]" python-dateutil pyyaml
```

`python-dateutil` and `PyYAML` are optional at runtime (datetime parsing has a
stdlib fallback; YAML overrides require PyYAML) but recommended for development.

## Checks

Run before and after changes:

```bash
pytest
ruff check src tests
black --check src tests
isort --check-only src tests
mypy src
```

Auto-fix formatting:

```bash
black src tests
ruff check --fix src tests
isort src tests
```

## Tests and fixtures

- Unit/feature tests live in `tests/` (`test_cef.py`, `test_json.py`,
  `test_parsing.py`, `test_converters.py`, `test_validation.py`, `test_cli.py`).
- Fixtures live in `tests/data/` (syslog samples) and `tests/data/json/`
  (ECS/generic JSON). Add a fixture + assertion for every new source or bug fix.

## Adding a source

See [mappings.md](mappings.md).
