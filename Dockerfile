# ForenX — Digital Forensics & Incident Investigation Platform
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FORENX_ENV=production \
    FORENX_INSTANCE_DIR=/app/instance \
    FORENX_STORAGE_DIR=/app/storage

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# State (SQLite DB, evidence vault, reports, secret key) lives in volumes.
RUN mkdir -p /app/instance /app/storage/evidence /app/storage/reports /app/storage/exports /app/storage/tmp \
    && useradd --create-home --uid 10001 forenx \
    && chown -R forenx:forenx /app

USER forenx

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health').status==200 else 1)"

CMD ["uvicorn", "forenx.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
