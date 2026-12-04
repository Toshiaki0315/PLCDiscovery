# PLC Discovery Tool - Docker Image
# Multi-stage build for optimized image size

FROM python:3.11-slim AS base

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Unprivileged user the images run as (uid 1000: usually the first user of
# a Linux host, so a bind-mounted output directory is writable)
RUN useradd --uid 1000 --user-group --no-create-home --shell /usr/sbin/nologin app

# ---------------------------------------------------
# Builder stage: Install Python dependencies
# ---------------------------------------------------
FROM base AS builder

# The compiler is needed to build netifaces only: it stays in this stage and
# is not part of the images that are run. libc6-dev: the C headers
# (stdlib.h), which gcc does not bring with --no-install-recommends
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Installed under /install and copied to /usr/local below (not /root/.local):
# the packages stay usable when the container runs as another user.
# requirements.lock: the tested versions, checked against their hashes
COPY requirements.lock requirements-optional.txt ./
RUN pip install --prefix=/install --require-hashes -r requirements.lock \
    && pip install --prefix=/install --no-deps -r requirements-optional.txt

# ---------------------------------------------------
# Production stage
# ---------------------------------------------------
FROM base AS production

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# Copy application code
COPY plc_discovery/ ./plc_discovery/
COPY plc_scanner.py .
COPY plc_config.example.yaml .
COPY type_mapping.example.json .

# Output directory. The default output path ./plc_scan_results points to
# /app/output, the directory mounted in README / docker-compose (results
# were otherwise written inside the container and lost with --rm)
RUN mkdir -p /app/output && ln -s /app/output /app/plc_scan_results && chown app:app /app/output

# Not root: a flaw in the tool or a library cannot take over the container
# as root. Discovery then skips the ARP scan (raw sockets need root) and
# takes MAC addresses from the ARP cache; data collection is not affected.
#   Your own user id (Linux, if it is not 1000):
#     docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd)/plc_scan_results:/app/output" plc-scanner ...
#   ARP scan of discovery (with --network host):  docker run --rm --user root ...
USER app

# Default command
ENTRYPOINT ["python", "plc_scanner.py"]
CMD ["--help"]

# ---------------------------------------------------
# Development stage (includes dev dependencies)
# ---------------------------------------------------
FROM base AS development

# A compiler for packages without a wheel (development only)
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements-dev.txt ./
RUN pip install -r requirements.txt -r requirements-dev.txt

COPY . .

# Create output directory
RUN mkdir -p /app/output

CMD ["python", "-m", "pytest", "tests/", "-v"]

# ---------------------------------------------------
# Simulator stage
# ---------------------------------------------------
FROM base AS simulator

COPY --from=builder /install /usr/local

COPY simulators/ ./simulators/
COPY plc_discovery/ ./plc_discovery/

# Simulator ports (see simulators/run_all.py): SLMP, Modbus, EtherNet/IP, S7, FINS
EXPOSE 5001 1502 44818 44819 44820 1102 9600/tcp 9600/udp

# Inside the container the simulators must listen on all interfaces;
# docker-compose publishes them on the host's loopback only
USER app
CMD ["python", "simulators/run_all.py", "--host", "0.0.0.0"]


