"""Apache httpd static workloads with a real graceful configuration reload."""

import http.client
import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path


HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")
CONFIG = Path(__file__).resolve().parents[1] / "apache" / "httpd.conf"
active_fixture = None


@contextmanager
def fixture(name):
    global active_fixture
    with tempfile.TemporaryDirectory(prefix="sandsmith-apache-") as directory:
        config = Path(directory) / "httpd.conf"
        config.write_text(CONFIG.read_text())
        config.chmod(0o644)
        Path(directory).chmod(0o755)
        active_fixture = name, config
        try:
            yield ("--mount", f"type=bind,source={config},target=/bench/httpd.conf,readonly")
        finally:
            active_fixture = None


def require(actual, expected):
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, got {actual!r}")


def exchange(client, method, path, headers=None):
    try:
        client.request(method, path, headers=headers or {})
        response = client.getresponse()
        return response.status, response.read(), response.getheader("X-Bench-Generation")
    except http.client.HTTPException as exc:
        raise RuntimeError(f"Invalid Apache response: {exc}") from exc


def request(port, method="GET", path="/index.html", headers=None):
    client = http.client.HTTPConnection(HOST, port, timeout=3)
    try:
        return exchange(client, method, path, headers)
    finally:
        client.close()


def ready(port):
    require(request(port), (200, b"SandSmith training page\n", "initial"))


def train(port, iterations):
    for _ in range(iterations):
        ready(port)


def range_request(port):
    require(request(port, "GET", "/large.bin", {"Range": "bytes=10-99"}),
            (206, b"\x00" * 90, "initial"))


def keepalive(port):
    client = http.client.HTTPConnection(HOST, port, timeout=3)
    try:
        for _ in range(20):
            require(exchange(client, "GET", "/held-out.txt"),
                    (200, b"SandSmith held-out content\n", "initial"))
        require(exchange(client, "HEAD", "/held-out.txt"), (200, b"", "initial"))
        require(exchange(client, "GET", "/does-not-exist")[0], 404)
    finally:
        client.close()


def reload_master(name):
    result = subprocess.run(["docker", "exec", "-u", "65534:65534", name,
                             "sh", "-ec", 'read -r pid </tmp/httpd.pid; kill -USR1 "$pid"'],
                            text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())


def graceful_reload(port):
    name, config = active_fixture
    config.write_text(CONFIG.read_text().replace("X-Bench-Generation initial", "X-Bench-Generation reloaded"))
    with ThreadPoolExecutor(max_workers=1) as executor:
        reload = executor.submit(reload_master, name)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status, body, generation = request(port)
            require((status, body), (200, b"SandSmith training page\n"))
            if generation == "reloaded":
                reload.result()
                return
            time.sleep(0.1)
        reload.result()
    raise RuntimeError("Apache did not serve the new configuration")


TESTS = [range_request, keepalive, graceful_reload]
