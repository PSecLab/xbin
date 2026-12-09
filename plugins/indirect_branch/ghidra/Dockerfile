# Ghidra Indirect Branches -- a thin layer over `xbin-ghidra:latest` (built by
# plugins/_bases/ghidra/build.sh), which carries Ghidra (headless, through PyGhidra), the SDK's
# transport dependencies and the family's shared helpers. Here: the xbin SDK and
# the worker.
FROM xbin-ghidra:latest
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY ghidra_branches_worker.py .
ENV XBIN_ORCHESTRATOR=localhost:50051
CMD ["python", "ghidra_branches_worker.py"]
