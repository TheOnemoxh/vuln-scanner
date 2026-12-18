# syntax=docker/dockerfile:1
FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY webprobe ./webprobe
RUN uv sync --frozen --no-dev --extra browser --no-editable

FROM python:3.13-slim
LABEL org.opencontainers.image.title="webprobe" \
      org.opencontainers.image.description="Web vulnerability scanner for applications you own" \
      org.opencontainers.image.source="https://github.com/TheOnemoxh/vuln-scanner" \
      org.opencontainers.image.licenses="MIT"
ENV PATH=/app/.venv/bin:$PATH \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PYTHONUNBUFFERED=1
COPY --from=build /app/.venv /app/.venv
RUN apt-get update \
 && apt-get install -y --no-install-recommends libatomic1 \
 && playwright install --with-deps --only-shell chromium \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 scanner \
 && mkdir /work && chown scanner /work
USER scanner
WORKDIR /work
ENTRYPOINT ["webprobe"]
CMD ["--help"]
