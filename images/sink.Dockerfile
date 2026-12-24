# PkgCage Sink Container (fake DNS + HTTP + TLS recorder, zero forwarding)
FROM python:3.12-slim-bookworm

RUN groupadd -r sink && useradd -r -g sink -u 10002 sink \
    && mkdir -p /opt/pkgcage /var/log/pkgcage \
    && chown -R sink:sink /var/log/pkgcage

COPY backend/app/sink_server.py /opt/pkgcage/sink_server.py

USER root
EXPOSE 53/udp 80/tcp 443/tcp
ENTRYPOINT ["python3", "/opt/pkgcage/sink_server.py"]
