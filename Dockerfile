# ===========================================================================
# PQC IoT Security Gateway — Docker Image
# ===========================================================================
# Multi-stage build:
#   Stage 1 — Compile liboqs C library from source
#   Stage 2 — Install Python dependencies + liboqs-python
# ===========================================================================

# ---------- Stage 1: Build liboqs C library ----------
FROM ubuntu:22.04 AS liboqs-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake gcc g++ make git ca-certificates libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Build liboqs from main (matches latest liboqs-python from PyPI)
RUN git clone --depth 1 \
        https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
    && cd /tmp/liboqs \
    && mkdir build && cd build \
    && cmake -DBUILD_SHARED_LIBS=ON \
             -DCMAKE_INSTALL_PREFIX=/usr/local \
             -DOQS_BUILD_ONLY_LIB=ON \
             .. \
    && make -j$(nproc) \
    && make install

# ---------- Stage 2: Python runtime ----------
FROM python:3.10-slim-bookworm

# Copy liboqs shared libraries from builder
COPY --from=liboqs-builder /usr/local/lib/liboqs* /usr/local/lib/
COPY --from=liboqs-builder /usr/local/include/oqs /usr/local/include/oqs
RUN ldconfig

# Install Python dependencies
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy application code
COPY iot_node.py gateway.py cloud_server.py test_crypto.py /app/
COPY run_benchmark.py plot_results.py /app/

WORKDIR /app

# Default: print help
CMD ["python3", "--version"]
