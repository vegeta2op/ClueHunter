# Standard multi-arch (linux/amd64 + linux/arm64) Dockerfile for ClueHunter
# Zero Node, zero gcc, zero ffmpeg (pure-Python mutagen handles audio probing).

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000 \
    CLUEHUNTER_DB_PATH=/var/lib/cluehunter/cluehunter.db \
    CLUEHUNTER_CACHE_DIR=/var/lib/cluehunter/cache/sarvam \
    CLUEHUNTER_LOOKUP_CACHE_DIR=/var/lib/cluehunter/cache/lookups \
    CLUEHUNTER_TEST_MODE=1 \
    CLUEHUNTER_JSON_LOGS=1

WORKDIR /app

# Create unprivileged runtime user and writable state directory
RUN groupadd --system appuser \
    && useradd --system --gid appuser --home-dir /app --shell /usr/sbin/nologin appuser \
    && mkdir -p /var/lib/cluehunter/cache/sarvam /var/lib/cluehunter/cache/lookups \
    && chown -R appuser:appuser /var/lib/cluehunter

# Install package dependencies first for better Docker layer caching
COPY pyproject.toml ./
COPY app ./app
RUN pip install --no-cache-dir .

# Copy static frontend and synthetic demo artifacts (data/answer_key.json excluded via .dockerignore)
COPY web ./web
COPY data/samples ./data/samples
COPY data/fixtures ./data/fixtures
COPY data/demo_records.json data/demo_hunts.json data/demo_warnings.json data/eval_summary.json data/benchmark_summary.json ./data/

RUN chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/health', timeout=3)"

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers"]
