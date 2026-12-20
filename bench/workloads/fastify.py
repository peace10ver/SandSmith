"""Fastify: JSON GET for training; file stream, HTTP pipelining and POST held out."""
import http.client
import json
import socket

from workloads.http import HOST, request, require


def ready(port):
    require(request(port, "GET", "/json"), (200, b'{"hello":"sandsmith"}'))


def train(port, iterations):
    for _ in range(iterations):
        ready(port)


def file_stream(port):
    require(request(port, "GET", "/file"), (200, b"SandSmith held-out content\n"))


def pipelining(port):
    one = f"GET /json HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()
    with socket.create_connection((HOST, port), timeout=5) as conn:
        conn.sendall(one * 3)  # three requests before reading any response
        data = b""
        while data.count(b'{"hello":"sandsmith"}') < 3:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    require(data.count(b"HTTP/1.1 200"), 3)


def post_echo(port):
    body = json.dumps({"held": "out", "n": 7})
    client = http.client.HTTPConnection(HOST, port, timeout=5)
    try:
        client.request("POST", "/echo", body, {"Content-Type": "application/json"})
        response = client.getresponse()
        require((response.status, json.loads(response.read())), (200, {"held": "out", "n": 7}))
    finally:
        client.close()


TESTS = [file_stream, pipelining, post_echo]
