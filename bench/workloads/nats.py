"""Core NATS and file-backed JetStream workloads over real TCP connections."""

import hashlib
import json
import os
import socket
import uuid
from contextlib import contextmanager


HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")


def require(actual, expected):
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, got {actual!r}")


class Client:
    def __init__(self, sock, reader):
        self.sock = sock
        self.reader = reader
        self.sid = 0

    def send(self, data):
        self.sock.sendall(data)

    def line(self):
        while True:
            line = self.reader.readline(65536)
            if not line.endswith(b"\r\n"):
                raise RuntimeError("Invalid or closed NATS connection")
            line = line[:-2]
            if line == b"PING":
                self.send(b"PONG\r\n")
                continue
            if line.startswith(b"-ERR"):
                raise RuntimeError(line.decode(errors="replace"))
            return line

    def flush(self):
        self.send(b"PING\r\n")
        require(self.line(), b"PONG")

    def subscribe(self, subject, once=False):
        self.sid += 1
        self.send(f"SUB {subject} {self.sid}\r\n".encode())
        if once:
            self.send(f"UNSUB {self.sid} 1\r\n".encode())
        self.flush()
        return self.sid

    def publish(self, subject, payload, reply=None):
        prefix = f"PUB {subject} {reply} {len(payload)}" if reply else f"PUB {subject} {len(payload)}"
        self.send(prefix.encode() + b"\r\n" + payload + b"\r\n")

    def message(self, sid):
        parts = self.line().split()
        if len(parts) not in (4, 5) or parts[0] != b"MSG":
            raise RuntimeError(f"Unexpected NATS message: {parts!r}")
        require(parts[2], str(sid).encode())
        length = int(parts[-1])
        if not 0 <= length <= 2 << 20:
            raise RuntimeError(f"Invalid NATS message size: {length}")
        data = self.reader.read(length)
        require(len(data), length)
        require(self.reader.read(2), b"\r\n")
        reply = parts[3].decode() if len(parts) == 5 else None
        return parts[1].decode(), reply, data

    def request(self, subject, payload):
        inbox = f"_INBOX.{uuid.uuid4().hex}"
        sid = self.subscribe(inbox, once=True)
        self.publish(subject, payload, reply=inbox)
        return self.message(sid)

    def api(self, subject, message):
        _, _, response = self.request(subject, json.dumps(message).encode())
        data = json.loads(response)
        if data.get("error"):
            raise RuntimeError(f"JetStream {subject}: {data['error']!r}")
        return data


@contextmanager
def connect(port):
    with socket.create_connection((HOST, port), timeout=3) as sock:
        with sock.makefile("rb") as reader:
            client = Client(sock, reader)
            info = client.line()
            if not info.startswith(b"INFO "):
                raise RuntimeError(f"Expected NATS INFO, got {info!r}")
            client.send(b'CONNECT {"verbose":false,"pedantic":true,"headers":false}\r\n')
            client.flush()
            yield client


def ready(port):
    with connect(port):
        pass


def train(port, iterations):
    with connect(port) as reader, connect(port) as writer:
        sid = reader.subscribe("bench.train")
        for index in range(iterations):
            data = f"train-{index}".encode()
            writer.publish("bench.train", data)
            require(reader.message(sid), ("bench.train", None, data))


def request_reply(port):
    with connect(port) as responder, connect(port) as requester:
        responder_sid = responder.subscribe("bench.request")
        inbox = "_INBOX.bench.request"
        requester_sid = requester.subscribe(inbox)
        for index in range(50):
            data = f"request-{index}".encode()
            requester.publish("bench.request", data, reply=inbox)
            subject, reply, received = responder.message(responder_sid)
            require((subject, reply, received), ("bench.request", inbox, data))
            responder.publish(reply, b"reply:" + received)
            require(requester.message(requester_sid), (inbox, None, b"reply:" + data))


def pull_and_ack(client, payload):
    _, reply, actual = client.request("$JS.API.CONSUMER.MSG.NEXT.BENCH.DURABLE",
                                      b'{"batch":1,"expires":1000000000}')
    require(actual, payload)
    if not reply or not reply.startswith("$JS.ACK."):
        raise RuntimeError(f"JetStream did not provide an ACK subject: {reply!r}")
    # Request an ACK confirmation so reconnect cannot race the durable cursor.
    client.request(reply, b"+ACK")


def persisted_stream(port):
    with connect(port) as client:
        stream = {"name": "BENCH", "subjects": ["bench.persist"], "storage": "file"}
        created = client.api("$JS.API.STREAM.CREATE.BENCH", stream)
        require(created.get("config", {}).get("storage"), "file")
        for index in range(3):
            _, _, response = client.request("bench.persist", f"stored-{index}".encode())
            ack = json.loads(response)
            require((ack.get("stream"), ack.get("seq")), ("BENCH", index + 1))
        config = {"durable_name": "DURABLE", "ack_policy": "explicit"}
        created = client.api("$JS.API.CONSUMER.DURABLE.CREATE.BENCH.DURABLE",
                             {"stream_name": "BENCH", "config": config})
        require(created.get("name"), "DURABLE")
        pull_and_ack(client, b"stored-0")
    with connect(port) as client:
        pull_and_ack(client, b"stored-1")
        pull_and_ack(client, b"stored-2")


def large_payload(port):
    data = b"0123456789abcdef" * (8 << 10)
    with connect(port) as reader, connect(port) as writer:
        sid = reader.subscribe("bench.large")
        writer.publish("bench.large", data)
        subject, reply, received = reader.message(sid)
        require((subject, reply, len(received), hashlib.sha256(received).digest()),
                ("bench.large", None, len(data), hashlib.sha256(data).digest()))


TESTS = [request_reply, persisted_stream, large_payload]
