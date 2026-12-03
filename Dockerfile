# syntax=docker/dockerfile:1
# Debian trixie ships OpenSSL 3.5, the first release with ML-KEM groups for TLS.
FROM ghcr.io/astral-sh/uv:0.13.9 AS uv

FROM python:3.13.18-slim-trixie AS base
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1
WORKDIR /app
# Fail the build early if the image ever loses the OpenSSL CLI.
RUN openssl version

FROM base AS runtime
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev
USER 10001
ENTRYPOINT ["encryption-safe"]
CMD ["scan", "--domains", "domains.csv", "--out", "reports"]

FROM base AS ci
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-install-project
COPY . .
RUN uv sync --frozen && chown -R 10001:10001 /app
USER 10001
CMD ["sh", "scripts/check.sh"]
