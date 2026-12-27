# The page opener on its own: standard library only, no database, no API keys. Build it from the repository root.
FROM python:3.12-slim

# RES_OPTIONS: ask again after 1 second when a name lookup gets lost, not after the usual 5
ENV PYTHONUNBUFFERED=1 PORT=10000 RES_OPTIONS="timeout:1 attempts:3 single-request-reopen"

WORKDIR /srv
COPY app/__init__.py app/sandbox_worker.py ./app/
COPY opener/__init__.py opener/server.py ./opener/
RUN python -m compileall -q app opener

USER nobody
EXPOSE 10000
CMD ["python", "-m", "opener.server"]
