FROM python:3.12.16-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY labbank_app.py .

RUN useradd --system --uid 10001 --no-create-home labbank
USER 10001

EXPOSE 80
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1/healthz', timeout=3)"]
CMD ["uvicorn", "labbank_app:app", "--host", "0.0.0.0", "--port", "80", "--no-server-header"]
