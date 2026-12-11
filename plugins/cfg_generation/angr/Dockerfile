# angr CFG -- a thin layer over `xbin-angr:latest` (built by
# plugins/_bases/angr/build.sh), which carries a pinned angr (an unpinned
# install pulls a bitstring that no longer has ConstBitStream), the SDK's
# transport dependencies and the family's shared helpers. Here: the xbin SDK
# and the worker.
FROM xbin-angr:latest
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY angr_worker.py .
ENV XBIN_ORCHESTRATOR=localhost:50051
ENV ANGR_LOG_LEVEL=INFO
CMD ["python", "angr_worker.py"]
