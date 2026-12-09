# capa Capabilities -- self-contained: the standalone capa release (rules
# embedded) plus the xbin SDK and the worker.
FROM python:3.11-slim
WORKDIR /app

ARG CAPA_VERSION=10.0.0
RUN apt-get update && apt-get install -y --no-install-recommends wget unzip ca-certificates && \
    wget -q https://github.com/mandiant/capa/releases/download/v${CAPA_VERSION}/capa-v${CAPA_VERSION}-linux.zip -O /tmp/capa.zip && \
    unzip -q /tmp/capa.zip -d /usr/local/bin && rm /tmp/capa.zip && chmod +x /usr/local/bin/capa && \
    apt-get purge -y wget unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir "grpcio>=1.62.0" "protobuf>=6.33.5" "redis==5.0.1" "requests==2.31.0" pyelftools

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY capa_capabilities_worker.py .

ENV XBIN_ORCHESTRATOR=localhost:50051 \
    PYTHONUNBUFFERED=1
CMD ["python", "capa_capabilities_worker.py"]
