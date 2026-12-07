FROM python:3.11-slim

WORKDIR /app/agent

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/agent \
    SENTINEL_WATCH_PATH=/sandbox \
    SENTINEL_SANDBOX_ROOT=/sandbox \
    SENTINEL_BACKUP_PATH=/var/lib/sentinel/backup

COPY agent/requirements.txt /app/agent/requirements.txt
RUN pip install --no-cache-dir -r /app/agent/requirements.txt

COPY agent/ /app/agent/

RUN mkdir -p /sandbox /var/lib/sentinel/backup /app/agent/.sentinel

CMD ["sh", "-c", "python -m sentinel_agent.cli init-sandbox --path /sandbox && exec python -m sentinel_agent.cli run --server-url ${SENTINEL_SERVER_URL:-http://server:8000} --watch-path /sandbox"]
