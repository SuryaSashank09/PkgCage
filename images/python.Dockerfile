# PkgCage Python Sandbox Image (non-root user, strace, offline pip install + import)
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

RUN apt-get update && apt-get install -y --no-install-recommends strace ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 sandbox && useradd -u 10001 -g 10001 -m -s /bin/sh sandbox \
    && mkdir -p /work /home/sandbox/.aws \
    && chown -R sandbox:sandbox /work /home/sandbox

USER 10001:10001
WORKDIR /work
