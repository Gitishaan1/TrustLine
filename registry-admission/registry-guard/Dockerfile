# registry-guard image (WS4). Build context = repository root (see docker-compose.yml),
# because the guard reuses evidence/trustline_evidence for the event format.
FROM python:3.11.10-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv
COPY registry-admission/registry-guard/requirements.txt ./requirements.txt
RUN pip install --no-deps -r requirements.txt

COPY evidence/trustline_evidence ./trustline_evidence
COPY registry-admission/registry-guard/registry_guard ./registry_guard

# Never run as root inside the container.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin guard
USER 10001

EXPOSE 5000
CMD ["uvicorn", "registry_guard.main:app", "--host", "0.0.0.0", "--port", "5000", "--no-server-header", "--timeout-keep-alive", "75"]
