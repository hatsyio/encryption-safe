#!/bin/sh
# The full CI suite. Runs inside the `ci` image (make ci) or locally through uv (make check).
set -eu
echo "==> ruff check" && ruff check .
echo "==> ruff format --check" && ruff format --check .
echo "==> mypy" && mypy
echo "==> pytest" && pytest
