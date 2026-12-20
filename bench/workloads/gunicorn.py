"""Gunicorn WSGI workloads using real HTTP worker processes."""

import hashlib
import http.client
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")
active_container = None


@contextmanager
def fixture(name):
    global active_container
    active_container = name
    try:
        yield ()
    finally:
        active_container = None


def operator(command):
    result = subprocess.run(["docker", "exec", "-u", "65534:65534", active_container,
                             "sh", "-ec", command],
                            text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return result.stdout.strip()


def workers():
    processes = operator('read -r pid </tmp/gunicorn.pid; '
                         'read -r children <"/proc/$pid/task/$pid/children" || :; '
                         'printf "%s" "$children"')
    children = set(processes.split())
    if not children:
        raise RuntimeError("No Gunicorn worker child processes found")
    return children


def request(port, method="GET", path="/fixture", data=None):
    client = http.client.HTTPConnection(HOST, port, timeout=3)
    try:
        client.request(method, path, body=data)
        response = client.getresponse()
        return response.status, response.read(), response.getheader("X-Bench-Worker")
    except http.client.HTTPException as exc:
        raise RuntimeError(f"Invalid WSGI response: {exc}") from exc
    finally:
        client.close()


def require(actual, expected):
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, got {actual!r}")


def ready(port):
    require(request(port)[:2], (200, b"sandsmith-wsgi"))


def train(port, iterations):
    for _ in range(iterations):
        ready(port)


def post_body(port):
    payload = b"0123456789abcdef" * (8 << 10)
    require(request(port, "POST", "/digest", payload)[:2],
            (200, hashlib.sha256(payload).hexdigest().encode()))


def worker_recycle(port):
    original_workers = workers()
    observed = set()
    for _ in range(220):
        status, body, worker = request(port)
        require((status, body), (200, b"sandsmith-wsgi"))
        if worker:
            observed.add(worker)
    if not observed - original_workers:
        raise RuntimeError("No replacement worker observed after max_requests recycling")


def graceful_hup(port):
    original_workers = workers()
    with ThreadPoolExecutor(max_workers=1) as executor:
        reload = executor.submit(operator, 'read -r pid </tmp/gunicorn.pid; kill -HUP "$pid"')
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status, body, worker = request(port)
            require((status, body), (200, b"sandsmith-wsgi"))
            if worker and worker not in original_workers:
                reload.result()
                return
            time.sleep(0.1)
        reload.result()
    raise RuntimeError("No replacement worker observed after HUP")


TESTS = [post_body, worker_recycle, graceful_hup]
