#!/usr/bin/env python3
"""Servidor HTTPS externo con certificado autofirmado para pruebas de JA4/JA4X."""
import http.server
import json
import ssl
from datetime import datetime, timezone


class StatusHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = json.dumps({
            "service": "ext-https",
            "status": "ok",
            "path": self.path,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        print(f"[ext-https] {self.address_string()} - {fmt % args}", flush=True)


def main():
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 443), StatusHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile="/certs/server.crt", keyfile="/certs/server.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print("[ext-https] Escuchando HTTPS (TLS 1.2/1.3, cert autofirmado) en :443", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
