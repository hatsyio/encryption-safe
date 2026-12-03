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
ARG TARGETARCH
# git: gitleaks reads the commit history from the .git directory that compose mounts.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/install_release_binary.py /tmp/install_release_binary.py
RUN python /tmp/install_release_binary.py gitleaks "$TARGETARCH" /usr/local/bin \
    && python /tmp/install_release_binary.py actionlint "$TARGETARCH" /usr/local/bin \
    && python /tmp/install_release_binary.py shellcheck "$TARGETARCH" /usr/local/bin \
    && gitleaks version && actionlint -version && shellcheck --version
ENV UV_CACHE_DIR=/tmp/uv-cache \
    HOME=/tmp \
    GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0=safe.directory \
    GIT_CONFIG_VALUE_0=/app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-install-project
COPY . .
# The CI container runs as the host user (see docker-compose.yml), so caches must be writable.
RUN uv sync --frozen && chmod -R a+rwX /app /tmp/uv-cache
CMD ["sh", "scripts/check.sh"]
