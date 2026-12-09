# DWARF Prototypes -- a thin layer over `xbin-lief:latest` (built by
# plugins/_bases/lief/build.sh), which carries pyelftools, the SDK's
# transport dependencies and the family's shared helpers. Here: the xbin SDK and
# the worker.
FROM xbin-lief:latest
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY dwarf_prototype_worker.py .
ENV XBIN_ORCHESTRATOR=localhost:50051
CMD ["python", "dwarf_prototype_worker.py"]
