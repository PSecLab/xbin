# radare2 Properties -- a thin layer over `xbin-radare:latest` (built by
# plugins/_bases/radare/build.sh), which carries radare2, the SDK's
# transport dependencies and the family's shared helpers. Here: the xbin SDK and
# the worker.
FROM xbin-radare:latest
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY radare_properties_worker.py .
ENV XBIN_ORCHESTRATOR=localhost:50051
CMD ["python", "radare_properties_worker.py"]
