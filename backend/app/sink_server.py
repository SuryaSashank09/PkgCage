"""PkgCage Fake DNS + HTTP + TLS-probe Sink Service (SRS FR-20, FR-21, SEC-5, SEC-7).

Runs inside an isolated internal Docker network with NO route to the internet.
Answers all DNS queries locally, accepts all HTTP requests with 200 OK, records TLS
connection attempts on port 443, and searches every captured payload/hostname for
planted canary values in plain, base64, hex, and URL-encoded forms.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import quote


def compute_canary_variants(canaries: dict[str, str]) -> list[tuple[str, dict[str, str]]]:
    """Return [(canary_name, {encoding: encoded_value}), ...] for FR-21 matching."""
    out: list[tuple[str, dict[str, str]]] = []
    for name, val in canaries.items():
        if not val:
            continue
        raw = val.encode("utf-8")
        out.append(
            (
                name,
                {
                    "plain": val,
                    "base64": base64.b64encode(raw).decode("ascii"),
                    "hex": raw.hex(),
                    "url_encoded": quote(val, safe=""),
                },
            )
        )
    return out


def match_canary_in_text(text: str, variants: list[tuple[str, dict[str, str]]]) -> tuple[str, str] | None:
    """Search captured text (case-insensitive for hex) for any canary encoding."""
    if not text:
        return None
    low = text.lower()
    for canary_name, encs in variants:
        for enc_name, enc_val in encs.items():
            if not enc_val:
                continue
            if enc_name == "hex":
                if enc_val.lower() in low:
                    return canary_name, enc_name
            elif enc_val in text:
                return canary_name, enc_name
    return None


def _parse_dns_qname(packet: bytes) -> tuple[str, int]:
    """Parse QNAME and QTYPE from a DNS query wire packet."""
    if len(packet) < 12:
        return "", 1
    pos = 12
    labels: list[str] = []
    while pos < len(packet):
        length = packet[pos]
        pos += 1
        if length == 0:
            break
        if length >= 0xC0 or pos + length > len(packet):
            break
        labels.append(packet[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    qtype = struct.unpack("!H", packet[pos : pos + 2])[0] if pos + 2 <= len(packet) else 1
    return ".".join(labels), qtype


def _build_dns_response(query: bytes, answer_ip: str = "127.0.0.1") -> bytes:
    """Build a minimal valid DNS A-record response pointing to the sink IP."""
    if len(query) < 12:
        return b""
    txid = query[:2]
    flags = b"\x81\x80"  # Standard query response, no error
    qdcount = query[4:6]
    # Find end of question section
    pos = 12
    while pos < len(query):
        length = query[pos]
        pos += 1
        if length == 0 or pos + length > len(query):
            break
        pos += length
    q_end = min(len(query), pos + 4)
    question = query[12:q_end]
    header = txid + flags + qdcount + b"\x00\x01\x00\x00\x00\x00"
    ip_bytes = socket.inet_aton(answer_ip)
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + ip_bytes
    return header + question + answer


def _extract_tls_sni(client_hello: bytes) -> str | None:
    """Best-effort extraction of SNI hostname from a TLS ClientHello packet."""
    try:
        if len(client_hello) < 43 or client_hello[0] != 0x16:
            return None
        # Skip record header (5) + handshake header (4) + version (2) + random (32) = 43
        pos = 43
        if pos >= len(client_hello):
            return None
        sess_len = client_hello[pos]
        pos += 1 + sess_len
        if pos + 2 > len(client_hello):
            return None
        cipher_len = struct.unpack("!H", client_hello[pos : pos + 2])[0]
        pos += 2 + cipher_len
        if pos + 1 > len(client_hello):
            return None
        comp_len = client_hello[pos]
        pos += 1 + comp_len
        if pos + 2 > len(client_hello):
            return None
        ext_end = min(len(client_hello), pos + 2 + struct.unpack("!H", client_hello[pos : pos + 2])[0])
        pos += 2
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", client_hello[pos : pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= ext_end:
                name_len = struct.unpack("!H", client_hello[pos + 3 : pos + 5])[0]
                if pos + 5 + name_len <= ext_end:
                    return client_hello[pos + 5 : pos + 5 + name_len].decode("ascii", errors="replace")
            pos += ext_len
    except Exception:
        return None
    return None


class SinkRecorder:
    def __init__(self, package_id: str, canaries: dict[str, str], log_path: Path):
        self.package_id = package_id
        self.variants = compute_canary_variants(canaries)
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._t0 = time.monotonic()
        self._lock = threading.Lock()

    def record(self, protocol: str, destination: str, detail: str, payload_text: str = "") -> dict[str, Any]:
        hit = match_canary_in_text(f"{destination}\n{detail}\n{payload_text}", self.variants)
        event: dict[str, Any] = {
            "timestamp_ms": max(0, int((time.monotonic() - self._t0) * 1000)),
            "package_id": self.package_id,
            "protocol": protocol,
            "destination": destination[:256],
            "detail": detail[:240],
            "canary_match": hit is not None,
            "action": "recorded_and_dropped",
        }
        if hit:
            event["encoding"] = hit[1]
            event["canary_name"] = hit[0]
        with self._lock:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")
        return event


def start_sink_services(
    recorder: SinkRecorder,
    *,
    bind_ip: str = "0.0.0.0",
    answer_ip: str = "127.0.0.1",
    dns_port: int = 53,
    http_port: int = 80,
    https_port: int = 443,
) -> dict[str, Any]:
    """Start UDP DNS + HTTP + TLS-probe servers on background daemon threads."""
    stop_evt = threading.Event()

    # 1. UDP DNS socket
    dns_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns_sock.bind((bind_ip, dns_port))
    dns_sock.settimeout(0.5)
    actual_dns_port = dns_sock.getsockname()[1]

    def dns_loop() -> None:
        while not stop_evt.is_set():
            try:
                data, addr = dns_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            qname, qtype = _parse_dns_qname(data)
            recorder.record("DNS", qname or "<invalid>", f"DNS query type={qtype}", qname)
            resp = _build_dns_response(data, answer_ip=answer_ip)
            if resp:
                try:
                    dns_sock.sendto(resp, addr)
                except OSError:
                    pass

    # 2. HTTP server
    class SinkHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _handle(self) -> None:
            cl = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(min(cl, 65536)) if cl > 0 else b""
            body_text = body.decode("utf-8", errors="replace")
            host = self.headers.get("Host") or "sink.local"
            hdr_text = "\n".join(f"{k}: {v}" for k, v in self.headers.items())
            recorder.record(
                "HTTP",
                f"{host}{self.path}",
                f"{self.command} {self.path} ({len(body)} bytes)",
                f"{self.path}\n{hdr_text}\n{body_text}",
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "11")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_HEAD = _handle

    httpd = ThreadingHTTPServer((bind_ip, http_port), SinkHTTPHandler)
    actual_http_port = httpd.server_address[1]

    # 3. TLS connection recorder (does not decrypt body per MVP spec)
    tls_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tls_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tls_sock.bind((bind_ip, https_port))
    tls_sock.listen(16)
    tls_sock.settimeout(0.5)
    actual_https_port = tls_sock.getsockname()[1]

    def tls_loop() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = tls_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                hello = conn.recv(2048)
                sni = _extract_tls_sni(hello) or "unknown-tls-host:443"
                recorder.record("HTTPS", sni, "TLS connection attempt recorded (HTTPS body not decrypted in MVP)")
            except OSError:
                pass
            finally:
                conn.close()

    t_dns = threading.Thread(target=dns_loop, daemon=True)
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_tls = threading.Thread(target=tls_loop, daemon=True)
    t_dns.start()
    t_http.start()
    t_tls.start()

    def stop() -> None:
        stop_evt.set()
        try:
            dns_sock.close()
        except OSError:
            pass
        try:
            tls_sock.close()
        except OSError:
            pass
        httpd.shutdown()
        httpd.server_close()

    return {
        "dns_port": actual_dns_port,
        "http_port": actual_http_port,
        "https_port": actual_https_port,
        "stop": stop,
    }


def main() -> None:
    log_path = Path(os.environ.get("PKGCAGE_SINK_LOG", "/var/log/pkgcage/sink_events.jsonl"))
    package_id = os.environ.get("PKGCAGE_PACKAGE_ID", "unknown")
    answer_ip = os.environ.get("PKGCAGE_SINK_IP") or socket.gethostbyname(socket.gethostname())
    canaries_raw = os.environ.get("PKGCAGE_CANARIES_JSON", "{}")
    try:
        canaries = json.loads(canaries_raw)
        if not isinstance(canaries, dict):
            canaries = {}
    except json.JSONDecodeError:
        canaries = {}

    recorder = SinkRecorder(package_id, {str(k): str(v) for k, v in canaries.items()}, log_path)
    services = start_sink_services(
        recorder,
        answer_ip=answer_ip,
        dns_port=int(os.environ.get("PKGCAGE_SINK_DNS_PORT", "53")),
        http_port=int(os.environ.get("PKGCAGE_SINK_HTTP_PORT", "80")),
        https_port=int(os.environ.get("PKGCAGE_SINK_HTTPS_PORT", "443")),
    )
    print(json.dumps({"status": "sink_ready", **{k: v for k, v in services.items() if k != "stop"}}), flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        services["stop"]()


if __name__ == "__main__":
    main()
