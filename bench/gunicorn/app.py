"""Deterministic WSGI fixture for the local Gunicorn benchmark."""

import hashlib
import os


def application(environ, start_response):
    method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
    if method == "GET" and path == "/fixture":
        status, data = "200 OK", b"sandsmith-wsgi"
    elif method == "POST" and path == "/digest":
        length = int(environ.get("CONTENT_LENGTH") or 0)
        data = hashlib.sha256(environ["wsgi.input"].read(length)).hexdigest().encode()
        status = "200 OK"
    else:
        status, data = "404 Not Found", b"not found"
    start_response(status, [("Content-Type", "text/plain"),
                            ("Content-Length", str(len(data))),
                            ("X-Bench-Worker", str(os.getpid()))])
    return [data]
