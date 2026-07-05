# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  WebShield — Dockerfile                                                  ║
# ║  Copyright (c) 2026 Alaa Mahmoud El-Badawi                              ║
# ║  For authorized security research only.                                  ║
# ╚══════════════════════════════════════════════════════════════════════════╝
#
# Build:
#   docker build -t webshield:latest .
#
# Run (basic scan):
#   docker run --rm -v $(pwd)/reports:/app/reports webshield:latest https://example.com
#
# Run (with Playwright browser support):
#   docker build --build-arg WITH_BROWSER=true -t webshield:browser .
#   docker run --rm -v $(pwd)/reports:/app/reports webshield:browser https://example.com --browser
#
# Run against Burp Suite proxy on host machine (Linux):
#   docker run --rm --add-host=host.docker.internal:host-gateway \
#     -v $(pwd)/reports:/app/reports \
#     webshield:latest https://example.com --proxy http://host.docker.internal:8080 --no-ssl-verify
#

# ── Stage 1: Builder ─────────────────────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build

# Install build deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for layer caching
COPY requirements.txt requirements-optional.txt ./

# Install core requirements
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ── Stage 2: Runtime ─────────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

LABEL maintainer="Alaa Mahmoud El-Badawi"
LABEL description="WebShield — Advanced Web Application Vulnerability Scanner"
LABEL version="3.1.0"
LABEL usage="docker run --rm -v \$(pwd)/reports:/app/reports webshield https://example.com"

# Security: run as non-root user
RUN groupadd -r webshield && useradd -r -g webshield -m webshield

# Runtime deps (lxml, cryptography need shared libs)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libffi8 \
    libssl3 \
    libxml2 \
    libxslt1.1 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy installed Python packages from builder
COPY --from=builder /install /usr/local

WORKDIR /app

# Copy the scanner source
COPY --chown=webshield:webshield . .

# Create reports output directory
RUN mkdir -p /app/reports && chown webshield:webshield /app/reports

# Optional: Playwright browser support (controlled by build arg)
ARG WITH_BROWSER=false
RUN if [ "$WITH_BROWSER" = "true" ]; then \
    pip install --no-cache-dir playwright && \
    playwright install --with-deps chromium; \
fi

USER webshield

# Default output directory volume
VOLUME ["/app/reports"]

# Health check — verifies the tool loads correctly
HEALTHCHECK --interval=60s --timeout=10s --start-period=5s --retries=1 \
    CMD python main.py --list-scanners > /dev/null 2>&1 || exit 1

# Default: show help
ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
