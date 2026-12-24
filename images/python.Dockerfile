# PkgCage Python Sandbox Image (non-root user, strace, offline pip install + import)
FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends strace ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 sandbox && useradd -u 10001 -g 10001 -m -s /bin/sh sandbox \
    && mkdir -p /work /home/sandbox/.aws \
    && chown -R sandbox:sandbox /work /home/sandbox

USER 10001:10001
WORKDIR /work
