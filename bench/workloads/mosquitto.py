"""MQTT 3.1.1 workloads for Mosquitto, using actual broker connections."""

import os
import socket
import struct
from contextlib import contextmanager


HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")


def require(actual, expected):
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, got {actual!r}")


def string(value):
    data = value.encode() if isinstance(value, str) else value
    return struct.pack("!H", len(data)) + data


def read_exact(client, length):
    data = bytearray()
    while len(data) < length:
        chunk = client.recv(length - len(data))
        if not chunk:
            raise RuntimeError("MQTT connection closed")
        data.extend(chunk)
    return bytes(data)


def send(client, header, payload=b""):
    remaining = len(payload)
    encoded = bytearray([header])
    while True:
        remaining, digit = divmod(remaining, 128)
        encoded.append(digit | (128 if remaining else 0))
        if not remaining:
            break
    client.sendall(encoded + payload)


def receive(client):
    header = read_exact(client, 1)[0]
    remaining = 0
    for index in range(4):
        digit = read_exact(client, 1)[0]
        remaining += (digit & 127) << (7 * index)
        if not digit & 128:
            if remaining > 2 << 20:
                raise RuntimeError("MQTT response too large")
            return header, read_exact(client, remaining)
    raise RuntimeError("Invalid MQTT remaining length")


@contextmanager
def connect(port, identifier, *, clean=True, session_present=False):
    with socket.create_connection((HOST, port), timeout=3) as client:
        send(client, 0x10, string("MQTT") + bytes([4, 2 if clean else 0, 0, 30]) +
             string(identifier))
        require(receive(client), (0x20, bytes([int(session_present), 0])))
        try:
            yield client
        finally:
            try:
                send(client, 0xE0)
            except OSError:
                pass


def subscribe(client, topic, qos):
    send(client, 0x82, b"\x00\x01" + string(topic) + bytes([qos]))
    require(receive(client), (0x90, b"\x00\x01" + bytes([qos])))


def publish(client, topic, data, qos=0, retain=False, packet_id=1):
    identifier = struct.pack("!H", packet_id) if qos else b""
    send(client, 0x30 | (qos << 1) | int(retain), string(topic) + identifier + data)
    if qos:
        require(receive(client), (0x40, identifier))


def get_message(client, topic, data, qos=0, retain=False):
    header, payload = receive(client)
    require(header & 0xF7, 0x30 | (qos << 1) | int(retain))
    length = len(string(topic))
    require(payload[:length], string(topic))
    if qos:
        identifier = payload[length:length + 2]
        require(len(identifier), 2)
        require(payload[length + 2:], data)
        send(client, 0x40, identifier)
    else:
        require(payload[length:], data)


def ready(port):
    with connect(port, "ready") as client:
        send(client, 0xC0)
        require(receive(client), (0xD0, b""))


def train(port, iterations):
    with connect(port, "train-reader") as reader, connect(port, "train-writer") as writer:
        subscribe(reader, "train", 0)
        for index in range(iterations):
            data = f"train-{index}".encode()
            publish(writer, "train", data)
            get_message(reader, "train", data)


def qos1(port):
    with connect(port, "qos-reader") as reader, connect(port, "qos-writer") as writer:
        subscribe(reader, "held-out/qos1", 1)
        for index in range(50):
            data = f"qos1-{index}".encode()
            publish(writer, "held-out/qos1", data, qos=1, packet_id=index + 1)
            get_message(reader, "held-out/qos1", data, qos=1)


def retained(port):
    with connect(port, "retained-writer") as writer:
        publish(writer, "held-out/retained", b"stored", qos=1, retain=True)
    with connect(port, "retained-reader") as reader:
        subscribe(reader, "held-out/retained", 1)
        get_message(reader, "held-out/retained", b"stored", qos=1, retain=True)
    with connect(port, "retained-cleaner") as writer:
        publish(writer, "held-out/retained", b"", qos=1, retain=True)
    with connect(port, "retained-check") as reader:
        subscribe(reader, "held-out/retained", 1)
        reader.settimeout(0.3)
        try:
            receive(reader)
        except socket.timeout:
            return
        raise RuntimeError("Cleared retained message was still present")


def persistent_session(port):
    with connect(port, "persistent", clean=False) as reader:
        subscribe(reader, "held-out/session", 1)
    with connect(port, "offline-writer") as writer:
        publish(writer, "held-out/session", b"queued-offline", qos=1)
    with connect(port, "persistent", clean=False, session_present=True) as reader:
        get_message(reader, "held-out/session", b"queued-offline", qos=1)
    # Remove the durable session from the disposable test broker.
    with connect(port, "persistent"):
        pass


TESTS = [qos1, retained, persistent_session]
