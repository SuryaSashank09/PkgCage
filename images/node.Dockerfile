# PkgCage Node.js Sandbox Image (non-root user, strace, offline npm install + import)
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e

RUN apt-get update && apt-get install -y --no-install-recommends strace ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 sandbox && useradd -u 10001 -g 10001 -m -s /bin/sh sandbox \
    && mkdir -p /work /home/sandbox/.aws \
    && chown -R sandbox:sandbox /work /home/sandbox

USER 10001:10001
WORKDIR /work
