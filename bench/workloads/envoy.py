"""Envoy: proxied GET for training; upstream retry, concurrency and TLS handshake held out.

Origins run on the Docker bridge outside the recorded process tree, as for HAProxy."""
import http.client
import ssl
import subprocess
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from workloads.http import HOST, require

CONFIG = Path(__file__).resolve().parents[1] / "envoy" / "envoy.yaml"
active = {}
READY_TIMEOUT = 60


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        status, body = 200, self.server.label.encode()
        if self.server.fail_next > 0:
            self.server.fail_next -= 1
            status, body = 503, b"failing"
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


@contextmanager
def origin(gateway, label, context=None):
    server = ThreadingHTTPServer((gateway, 0), Handler)
    server.daemon_threads, server.label, server.fail_next = True, label, 0
    if context is not None:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def fixture(name):
    gateway = subprocess.check_output(
        ["docker", "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"], text=True).strip()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="sandsmith-envoy-")))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                        "/CN=origin.sandsmith.test", "-keyout", directory / "key.pem", "-out", directory / "cert.pem"],
                       check=True, capture_output=True, timeout=30)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "cert.pem", directory / "key.pem")
        plain = stack.enter_context(origin(gateway, "origin"))
        secure = stack.enter_context(origin(gateway, "origin-tls", context))
        config = directory / "envoy.yaml"
        config.write_text(CONFIG.read_text().replace("ORIGIN_HOST", gateway)
                          .replace("ORIGIN_PORT", str(plain.server_port)).replace("TLS_PORT", str(secure.server_port)))
        config.chmod(0o644)
        directory.chmod(0o755)
        active["origin"] = plain
        try:
            yield ("--mount", f"type=bind,source={config},target=/bench/envoy.yaml,readonly")
        finally:
            active.clear()


def get(port, path="/fixture"):
    client = http.client.HTTPConnection(HOST, port, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        return response.status, response.read()
    except http.client.HTTPException as exc:
        raise RuntimeError(f"invalid HTTP response: {exc}") from exc
    finally:
        client.close()


def ready(port):
    require(get(port), (200, b"origin"))


def train(port, iterations):
    for _ in range(iterations):
        ready(port)


def upstream_retry(port):
    active["origin"].fail_next = 1  # the first upstream attempt fails; Envoy must retry
    require(get(port), (200, b"origin"))


def upstream_concurrency(port):
    with ThreadPoolExecutor(max_workers=16) as pool:
        for result in pool.map(lambda _: get(port), range(64)):
            require(result, (200, b"origin"))


def tls_handshake(port):
    require(get(port, "/tls"), (200, b"origin-tls"))


TESTS = [upstream_retry, upstream_concurrency, tls_handshake]
