# Decompilation Validator -- a thin layer over `xbin-verification:latest` (built by
# plugins/_bases/verification/build.sh), which carries capstone, unicorn,
# pyelftools, the SDK's transport dependencies and the shared verification
# helpers. Here: the xbin SDK and the worker.
FROM xbin-verification:latest
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY decompilation_validator.py .
ENV XBIN_ORCHESTRATOR=localhost:50051
CMD ["python", "decompilation_validator.py"]
