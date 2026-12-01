"""Shared pytest fixtures.

`http_server` spins a real localhost HTTP server on an ephemeral port so
plugins and the template engine can be exercised fully offline. Returns
`(base_url, register)` where `register(path, status, headers, body)` wires a
response for an exact path.
"""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest


@pytest.fixture
def http_server():
    routes = {}

    def register(path, status=200, headers=None, body=""):
        routes[path] = (status, headers or {}, body)

    def _lookup(path):
        route = routes.get(path)
        if route is None:
            route = routes.get(path.split("?", 1)[0])
        return route

    class Handler(BaseHTTPRequestHandler):
        def _write(self, with_body):
            route = _lookup(self.path)
            if route is None:
                self.send_response(404)
                self.end_headers()
                if with_body:
                    self.wfile.write(b"not found")
                return
            status, headers, body = route
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            if with_body:
                if isinstance(body, str):
                    body = body.encode()
                self.wfile.write(body)

        def do_GET(self):
            self._write(True)

        def do_POST(self):
            self._write(True)

        def do_HEAD(self):
            self._write(False)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        yield base, register
    finally:
        server.shutdown()
        server.server_close()
