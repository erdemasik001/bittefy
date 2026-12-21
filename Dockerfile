# Bittefy: API + explorer + CLI. Base image pinned by digest, like the rebuild recipes.
FROM python:3.11-slim@sha256:d53230baf257e695b3d3096b8bfe47bb24ebde171eb74b9d3c5164cf017849cf

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1
RUN pip install --no-cache-dir "uv==0.14.0"

WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
# Demo cases (`bittefy demo seed`) are built from the test fixtures; the fixture code is
# parsed by the analyzer and never imported or run.
COPY tests/fixtures ./tests/fixtures
RUN uv sync --frozen --no-dev

RUN useradd --create-home --uid 10001 bittefy && mkdir /data && chown bittefy /data
USER bittefy
ENV PATH=/app/.venv/bin:$PATH BITTEFY_DB=/data/bittefy.db HF_HOME=/data/hf
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
ENTRYPOINT ["bittefy"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
