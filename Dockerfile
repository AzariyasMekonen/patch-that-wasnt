FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

RUN mkdir -p /output

COPY tools/gen_artifacts.py tools/gen_artifacts.py
COPY generate.py generate.py

ENTRYPOINT ["python", "/app/generate.py"]
