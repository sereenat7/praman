FROM python:3.12.16-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEBHOOK_DATA_DIR=/data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY webhook_sink_app.py .

RUN useradd --system --uid 10002 --no-create-home webhook \
 && mkdir -p /data && chown 10002 /data
USER 10002
VOLUME ["/data"]

EXPOSE 9000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/healthz', timeout=3)"]
CMD ["uvicorn", "webhook_sink_app:app", "--host", "0.0.0.0", "--port", "9000"]
