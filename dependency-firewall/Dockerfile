
# depfw container image.
#
# Supply-chain hardening:
# - Base image pinned by digest
# - Dependencies installed with hash verification
# - Binary-only dependency installation
# - Runs as an unprivileged user

FROM FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app \
    DEPFW_POLICY=/app/policy/policy.yaml \
    DEPFW_INTERNAL_PACKAGES=/app/source-security/internal_packages.txt

ARG PIP_INDEX_URL=https://pypi.org/simple/

WORKDIR /app

COPY requirements.lock .

RUN pip install --require-hashes --only-binary=:all: --index-url "${PIP_INDEX_URL}" -r requirements.lock

COPY depfw ./depfw
COPY policy ./policy

RUN useradd --system --uid 10001 --no-create-home --home-dir /app depfw \
 && mkdir -p /app/data /app/internal-registry \
 && chown depfw /app/data /app/internal-registry

USER 10001

EXPOSE 8100 8101 8102 8103

VOLUME ["/app/data", "/app/internal-registry"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8100/health', timeout=4).status == 200 else 1)"]

ENTRYPOINT ["python", "-m", "depfw.cli"]

CMD ["serve", "--host", "0.0.0.0", "--policy", "/app/policy/policy.yaml"]
