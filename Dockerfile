# SentinelX Backend & AI Engine Dockerfile
FROM python:3.11-slim

WORKDIR /app

# System dependencies for psycopg, reportlab, and optional tshark/scapy
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./backend/
COPY ai_engine/ ./ai_engine/
COPY network_monitor/ ./network_monitor/
COPY prevention/ ./prevention/
COPY database/ ./database/
COPY saved_models/ ./saved_models/
COPY datasets/samples/ ./datasets/samples/

RUN mkdir -p /app/reports /app/datasets/raw /app/datasets/processed /app/logs

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health').read()"

CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
