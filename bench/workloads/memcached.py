"""Memcached text-protocol workloads."""
import os
import socket

HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")  # kubescape_record.py targets a kind node


def exchange(port, message, expected):
    with socket.create_connection((HOST, port), timeout=3) as client:
        client.sendall(message)
        with client.makefile("rb") as stream:
            actual = stream.read(len(expected))
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, got {actual!r}")


def ready(port):
    exchange(port, b"version\r\n", b"VERSION ")


def train(port, iterations):
    for i in range(iterations):
        key = f"train:{i}".encode()
        exchange(port, b"set " + key + b" 0 0 5\r\nvalue\r\n", b"STORED\r\n")
        exchange(port, b"get " + key + b"\r\n", b"VALUE " + key + b" 0 5\r\nvalue\r\nEND\r\n")


def addition(port):
    exchange(port, b"add test:add 0 0 1\r\nx\r\n", b"STORED\r\n")
    exchange(port, b"add test:add 0 0 1\r\ny\r\n", b"NOT_STORED\r\n")


def counter(port):
    exchange(port, b"add test:counter 0 0 1\r\n1\r\n", b"STORED\r\n")
    exchange(port, b"incr test:counter 4\r\n", b"5\r\n")
    exchange(port, b"decr test:counter 2\r\n", b"3\r\n")


def append(port):
    exchange(port, b"add test:append 0 0 1\r\na\r\n", b"STORED\r\n")
    exchange(port, b"append test:append 0 0 1\r\nb\r\n", b"STORED\r\n")
    exchange(port, b"get test:append\r\n", b"VALUE test:append 0 2\r\nab\r\nEND\r\n")


def deletion(port):
    exchange(port, b"add test:delete 0 0 1\r\nx\r\n", b"STORED\r\n")
    exchange(port, b"delete test:delete\r\n", b"DELETED\r\n")
    exchange(port, b"get test:delete\r\n", b"END\r\n")


def large_value(port):
    # 512 KiB: under the default 1 MiB item limit, far above the training values,
    # so memcached must allocate fresh slab memory.
    value = b"x" * (512 << 10)
    header = b"VALUE test:large 0 %d\r\n" % len(value)
    exchange(port, b"set test:large 0 0 %d\r\n" % len(value) + value + b"\r\n", b"STORED\r\n")
    exchange(port, b"get test:large\r\n", header + value + b"\r\nEND\r\n")


TESTS = [addition, counter, append, deletion, large_value]
