"""Exposure stage-4 service entry point.

A dependency-free HTTP server (stdlib `http.server`) over the durable `Store` and
`Service`. It binds `$PORT` (the harness starts the image with `-e PORT=<port>`),
answers `GET /health` with `{"status": "ok"}`, serves the operations dashboard at
`GET /dashboard` as text/html, and routes every other request to the service. One
thread serves each connection; the service serialises state access, so up to 50
concurrent requests stay correct and inside the 1 s budget.

State lives in a SQLite file on the container's disk, which survives a restart of
the container (spec §2), including one that gives the process no chance to shut
down. The event log, the acceptances and the per-day history live in the same
file, so `as_of` and `known` reads survive that restart too.
"""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import service
from store import Store

_HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EXPOSURE_DB") or os.path.join(_HERE, "exposure.db")

STORE = Store(DB_PATH)
SVC = service.Service(STORE)


class Handler(BaseHTTPRequestHandler):
    """Routes each request; every response carries Content-Length for keep-alive."""

    protocol_version = "HTTP/1.1"
    server_version = "exposure-stage4"

    def log_message(self, *args):  # keep the container log quiet
        pass

    # ---- plumbing -------------------------------------------------------------------------

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        return self.rfile.read(length) if length > 0 else b""

    def _send(self, status: int, body) -> None:
        if body is None:
            data, content_type = b"", None
        elif isinstance(body, service.Html):
            data, content_type = body.text.encode("utf-8"), "text/html; charset=utf-8"
        elif isinstance(body, str):
            data, content_type = body.encode("utf-8"), "application/json; charset=utf-8"
        else:
            data = json.dumps(body).encode("utf-8")
            content_type = "application/json; charset=utf-8"
        self.send_response(status)
        if data:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)
            self.wfile.flush()

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        query = {k: v[0] for k, v in
                 parse_qs(parsed.query, keep_blank_values=True).items()}
        headers = {k.lower(): v for k, v in self.headers.items()}
        raw = self._read_body()
        try:
            status, body = SVC.handle(method, path, query, headers, raw)
        except service.ApiError as exc:
            status, body = exc.status, exc.body()
        except Exception as exc:  # a 5xx here is a bug, but never leak a broken pipe
            try:
                status, body = 500, {"error": {"code": "internal_error",
                                               "message": str(exc)}}
            except Exception:
                status, body = 500, None
        try:
            self._send(status, body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


class Server(ThreadingHTTPServer):
    """Threaded server with a listen backlog deep enough for the harness.

    The spec allows 50 requests in flight; the stdlib default backlog of 5 drops
    connections (SYN retries add seconds, or a reset) well below that.
    """

    request_queue_size = 256
    daemon_threads = True


def main() -> int:
    port = int(os.environ.get("PORT") or 8080)
    server = Server(("0.0.0.0", port), Handler)
    print(f"exposure stage-4 listening on :{port} (db={DB_PATH})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
