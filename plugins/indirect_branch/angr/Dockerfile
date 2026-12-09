# angr Indirect Branches -- a thin layer over `xbin-angr:latest` (built by
# plugins/_bases/angr/build.sh), which carries angr, the SDK's
# transport dependencies and the family's shared helpers. Here: the xbin SDK and
# the worker.
FROM xbin-angr:latest
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY angr_branches_worker.py .
ENV XBIN_ORCHESTRATOR=localhost:50051
CMD ["python", "angr_branches_worker.py"]
