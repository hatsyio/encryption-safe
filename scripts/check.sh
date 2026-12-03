#!/bin/sh
# The full CI suite. Runs inside the `ci` image (make ci) or locally through uv (make check).
set -eu

if ! command -v gitleaks >/dev/null 2>&1; then
  echo "gitleaks is not installed: run 'make ci' (Docker) or 'brew install gitleaks'" >&2
  exit 1
fi
if [ ! -d .git ]; then
  echo ".git not found: the secret scan needs the commit history (compose mounts it for 'make ci')" >&2
  exit 1
fi

echo "==> ruff check" && ruff check .
echo "==> ruff format --check" && ruff format --check .
echo "==> mypy" && mypy
echo "==> pytest" && pytest
echo "==> uv audit (known vulnerabilities in locked dependencies)"
uv audit --frozen --preview-features audit-command
echo "==> gitleaks (working tree)" && gitleaks dir . --no-banner --redact
echo "==> gitleaks (git history, all branches)" && gitleaks git . --no-banner --redact --log-opts="--all"
