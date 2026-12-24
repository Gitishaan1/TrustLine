# decision-reporter image (WS4). Build context = repository root (see docker-compose.yml).
FROM python:3.11.10-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv
COPY registry-admission/decision-reporter/requirements.txt ./requirements.txt
RUN pip install --no-deps -r requirements.txt

COPY evidence/trustline_evidence ./trustline_evidence
COPY registry-admission/decision-reporter/decision_reporter ./decision_reporter

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin reporter \
 && mkdir -p /state && chown 10001 /state
USER 10001

CMD ["python", "-m", "decision_reporter.main"]
