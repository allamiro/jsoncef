#!/usr/bin/env python3
"""Compatibility wrapper for the legacy elk-json-to-cef script; use the jsoncef CLI."""

from jsoncef.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
