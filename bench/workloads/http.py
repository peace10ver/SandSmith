"""Static HTTP workloads for nginx, lighttpd and Caddy."""
import os
import http.client

HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")  # kubescape_record.py targets a kind node


def request(port, method, path, headers=None):
    client = http.client.HTTPConnection(HOST, port, timeout=3)
    try:
        client.request(method, path, headers=headers or {})
        response = client.getresponse()
        return response.status, response.read()
    except http.client.HTTPException as exc:
        raise RuntimeError(f"HTTP response was incomplete or invalid: {exc}") from exc
    finally:
        client.close()


def require(actual, expected):
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, got {actual!r}")


def ready(port):
    require(request(port, "GET", "/index.html"), (200, b"SandSmith training page\n"))


def train(port, iterations):
    for _ in range(iterations):
        require(request(port, "GET", "/index.html"),
                (200, b"SandSmith training page\n"))


def held_out_get(port):
    require(request(port, "GET", "/held-out.txt"), (200, b"SandSmith held-out content\n"))


def head(port):
    require(request(port, "HEAD", "/held-out.txt"), (200, b""))


def range_request(port):
    require(request(port, "GET", "/held-out.txt", {"Range": "bytes=0-7"}), (206, b"SandSmit"))


def missing(port):
    status, _ = request(port, "GET", "/does-not-exist")
    require(status, 404)


TESTS = [held_out_get, head, range_request, missing]
