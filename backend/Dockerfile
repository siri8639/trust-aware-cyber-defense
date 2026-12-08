# Backend image (FastAPI + the seven agents). Build from the project root:
#   docker compose --profile app build backend
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app/backend
COPY backend/requirements.txt ./requirements.txt
RUN pip install -r requirements.txt

COPY backend/ ./
COPY datasets/sample_logs/ /app/datasets/sample_logs/

# Run as an unprivileged user; uploads, reports, models and the knowledge base live in /app/data (a volume).
RUN useradd --create-home --uid 10001 tacd \
    && mkdir -p /app/data \
    && chown -R tacd:tacd /app/data
USER tacd

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/system/live', timeout=3)"
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
