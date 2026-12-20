"""HAProxy workloads with local HTTP origins outside the recorded process tree."""

import http.client
import os
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")
CONFIG = Path(__file__).resolve().parents[1] / "haproxy" / "haproxy.cfg"
active_fixture = None


class Origin(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, gateway, label):
        super().__init__((gateway, 0), OriginHandler)
        self.label = label
        self.healthy = True

    def handle_error(self, request, client_address):
        # HAProxy health checks may close/reset after reading only the status.
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


class OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = b"healthy" if self.path == "/health" else self.server.label.encode()
        self.send_response(200 if self.server.healthy else 503)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def docker(*args, timeout=10):
    result = subprocess.run(["docker", *args], text=True, capture_output=True,
                            timeout=timeout)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return result.stdout.strip()


@contextmanager
def running_origin(gateway, label):
    server = Origin(gateway, label)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@contextmanager
def fixture(name):
    global active_fixture
    gateway = docker("network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}")
    # Bind fixture origins only to the Docker bridge. Each run gets fresh random
    # ports and a private config mount; origins never inherit target tracing.
    with ExitStack() as stack:
        primary = stack.enter_context(running_origin(gateway, "origin-a"))
        backup = stack.enter_context(running_origin(gateway, "origin-b"))
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="sandsmith-haproxy-")))
        config = directory / "haproxy.cfg"
        config.write_text(CONFIG.read_text())
        config.chmod(0o644)
        directory.chmod(0o755)
        active_fixture = (name, primary, config)
        try:
            yield ("-e", f"BENCH_ORIGIN_A={gateway}:{primary.server_port}",
                   "-e", f"BENCH_ORIGIN_B={gateway}:{backup.server_port}",
                   "--mount", f"type=bind,source={config},target=/bench/haproxy.cfg,readonly")
        finally:
            active_fixture = None


def get(client):
    client.request("GET", "/fixture")
    response = client.getresponse()
    return response.status, response.read(), response.getheader("X-Bench-Generation"), response.getheader("X-Bench-Worker")


def request(port):
    client = http.client.HTTPConnection(HOST, port, timeout=3)
    try:
        return get(client)
    except http.client.HTTPException as exc:
        raise RuntimeError(f"Invalid HTTP response: {exc}") from exc
    finally:
        client.close()


def require(actual, expected):
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, got {actual!r}")


def ready(port):
    require(request(port)[:3], (200, b"origin-a", "initial"))


def train(port, iterations):
    for _ in range(iterations):
        ready(port)


def keepalive(port):
    def client_workload():
        client = http.client.HTTPConnection(HOST, port, timeout=3)
        try:
            for _ in range(20):
                require(get(client)[:3], (200, b"origin-a", "initial"))
        except http.client.HTTPException as exc:
            raise RuntimeError(f"Invalid keepalive response: {exc}") from exc
        finally:
            client.close()
    with ThreadPoolExecutor(max_workers=4) as executor:
        for result in executor.map(lambda _: client_workload(), range(4)):
            pass


def wait_origin(port, expected):
    deadline = time.monotonic() + 5
    actual = None
    while time.monotonic() < deadline:
        actual = request(port)[:2]
        if actual == (200, expected):
            return
        time.sleep(0.1)
    raise RuntimeError(f"origin did not switch to {expected!r}; last response: {actual!r}")


def backend_failover(port):
    _, primary, _ = active_fixture
    primary.healthy = False
    try:
        wait_origin(port, b"origin-b")
        for _ in range(10):
            require(request(port)[:2], (200, b"origin-b"))
    finally:
        primary.healthy = True
        wait_origin(port, b"origin-a")


def graceful_reload(port):
    name, _, config = active_fixture
    previous = request(port)[3]
    if not previous:
        raise RuntimeError("HAProxy did not report the serving worker ID")
    config.write_text(CONFIG.read_text().replace("X-Bench-Generation initial", "X-Bench-Generation reloaded"))
    # The operator command runs outside the recorded target process, just as
    # an administrator would signal the master in a real deployment.
    with ThreadPoolExecutor(max_workers=1) as executor:
        reload = executor.submit(docker, "exec", "-u", "65534:65534", name,
                                 "sh", "-ec", 'read -r pid </tmp/haproxy.pid; kill -USR2 "$pid"')
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status, body, generation, worker = request(port)
            require((status, body), (200, b"origin-a"))
            if generation == "reloaded" and worker and worker != previous:
                reload.result()
                return
            time.sleep(0.1)
        reload.result()
    raise RuntimeError("HAProxy did not serve the new configuration from a replacement worker")


TESTS = [keepalive, backend_failover, graceful_reload]
