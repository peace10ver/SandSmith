"""Jetty 12 (ee10): static GET for training; upload (JSP compiled on first use),
concurrency and JIT warm-up held out."""
import http.client
from concurrent.futures import ThreadPoolExecutor

from workloads.http import HOST, request, require

READY_TIMEOUT = 180
PAGE = (200, b"SandSmith training page\n")


def ready(port):
    require(request(port, "GET", "/index.html"), PAGE)


def train(port, iterations):
    for _ in range(iterations):
        ready(port)


def upload(port):
    body = b"x" * (1024 * 1024)
    client = http.client.HTTPConnection(HOST, port, timeout=30)
    try:
        client.request("POST", "/upload.jsp", body, {"Content-Type": "application/octet-stream"})
        response = client.getresponse()
        require((response.status, response.read().strip()), (200, b"received %d" % len(body)))
    finally:
        client.close()


def concurrency(port):
    with ThreadPoolExecutor(max_workers=32) as pool:
        for result in pool.map(lambda _: request(port, "GET", "/index.html"), range(256)):
            require(result, PAGE)


def jit_warmup(port):
    # Enough requests on one path for HotSpot's tiered compilers to emit new code.
    for _ in range(3000):
        require(request(port, "GET", "/index.html"), PAGE)


TESTS = [upload, concurrency, jit_warmup]
