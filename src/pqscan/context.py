"""Classify a file path as production / test / example / vendored."""
from __future__ import annotations

import re

_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "testing", "fixtures", "e2e"}
_EXAMPLE_DIRS = {"example", "examples", "demo", "demos", "sample", "samples", "docs", "doc", "tutorial"}
_VENDOR_DIRS = {"vendor", "vendored", "third_party", "third-party", "thirdparty", "external", "extern"}
_TEST_FILE = re.compile(r"(^test_.*\.py$)|(_test\.(py|go|js|ts)$)|(\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs)$)|(^conftest\.py$)")


def classify_path(relpath: str) -> str:
    parts = relpath.replace("\\", "/").split("/")
    dirs, name = [p.lower() for p in parts[:-1]], parts[-1]
    if any(d in _VENDOR_DIRS for d in dirs):
        return "vendored"
    if any(d in _TEST_DIRS for d in dirs) or _TEST_FILE.search(name):
        return "test"
    if any(d in _EXAMPLE_DIRS for d in dirs):
        return "example"
    return "production"
