# Runtime for an operator-installed BIND (see README): the native libraries its
# FastDyn/QEMU build and Julia link against, a C toolchain (FastDyn compiles its
# replay runtime per run), and the xbin SDK. BIND itself is host-mounted.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-pip ca-certificates git build-essential pkg-config \
      libglib2.0-0t64 libglib2.0-dev libcjson1 libcjson-dev libpcre2-8-0 \
      libpixman-1-0 libgtk-3-0t64 libsdl2-2.0-0 libslirp0 libfdt1 libnuma1 libseccomp2 libsnappy1v5 \
      libepoxy0 libgbm1 libusb-1.0-0 libasound2t64 libpulse0 libsndio7.0 libcurl4t64 libssh-4 \
      libdw1t64 libbpf1 libdecor-0-0 libncursesw6 libjpeg8 libpng16-16t64 libudev1 libcap2 libxss1 \
      libgnutls30t64 libzstd1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --break-system-packages .
COPY bind_recovery_worker.py modelica_export.py ./
ENV XBIN_ORCHESTRATOR=localhost:50051
CMD ["python3", "bind_recovery_worker.py"]
