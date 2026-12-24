# R3 sample app: the smallest image that shows reproducible-build practice.
# Real targets are the VulnMart services (vulnmart/*); this one needs no WS1 code.
#  * base image pinned (use a digest in real releases: python:3.11.10-slim-bookworm@sha256:...)
#  * no package downloads during the build (those change over time)
#  * no timestamps written by our own steps; BuildKit's rewrite-timestamp
#    sets every file time to SOURCE_DATE_EPOCH
FROM python:3.11.10-slim-bookworm
ARG SOURCE_DATE_EPOCH
WORKDIR /app
COPY app.py /app/app.py
USER 10001
CMD ["python", "/app/app.py"]
