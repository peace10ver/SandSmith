"""RESP workloads using the standard library, with no external Redis client."""
import os
import socket
import time

HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")  # kubescape_record.py targets a kind node


def parse(stream):
    line = stream.readline()
    if not line:
        raise RuntimeError("Redis closed connection")
    kind, payload = line[:1], line[1:-2]
    if kind == b"+":
        return payload
    if kind == b"-":
        raise RuntimeError(payload.decode(errors="replace"))
    if kind == b":":
        return int(payload)
    if kind == b"$":
        length = int(payload)
        if length < 0:
            return None
        result = stream.read(length)
        if stream.read(2) != b"\r\n":
            raise RuntimeError("Invalid Redis bulk response")
        return result
    if kind == b"*":
        return [parse(stream) for _ in range(int(payload))]
    raise RuntimeError(f"Invalid RESP response: {line!r}")


def command(port, *args):
    encoded = [str(arg).encode() for arg in args]
    message = b"*%d\r\n" % len(encoded)
    message += b"".join(b"$%d\r\n%s\r\n" % (len(arg), arg) for arg in encoded)
    with socket.create_connection((HOST, port), timeout=3) as client:
        client.sendall(message)
        with client.makefile("rb") as stream:
            return parse(stream)


def require(actual, expected):
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, got {actual!r}")


def ready(port):
    require(command(port, "PING"), b"PONG")


def train(port, iterations):
    for i in range(iterations):
        require(command(port, "SET", f"train:{i}", "value"), b"OK")
        require(command(port, "GET", f"train:{i}"), b"value")


def list_operations(port):
    require(command(port, "LPUSH", "test:list", "first", "second"), 2)
    require(command(port, "LRANGE", "test:list", 0, -1), [b"second", b"first"])


def hash_operations(port):
    require(command(port, "HSET", "test:hash", "field", "value"), 1)
    require(command(port, "HGET", "test:hash", "field"), b"value")


def counter(port):
    require(command(port, "INCR", "test:counter"), 1)
    require(command(port, "INCRBY", "test:counter", 9), 10)


def expiration(port):
    require(command(port, "SETEX", "test:expiry", 60, "value"), b"OK")
    ttl = command(port, "TTL", "test:expiry")
    if not 0 < ttl <= 60:
        raise RuntimeError(f"unexpected TTL {ttl}")


def transaction(port):
    with socket.create_connection((HOST, port), timeout=3) as client:
        client.sendall(b"MULTI\r\nINCR test:transaction\r\nEXEC\r\n")
        with client.makefile("rb") as stream:
            require(parse(stream), b"OK")
            require(parse(stream), b"QUEUED")
            require(parse(stream), [1])


def large_value(port):
    # 1 MiB exceeds glibc's mmap threshold (redis is built with MALLOC=libc), so
    # this exercises mmap/mremap paths that small training values never reach.
    value = b"x" * (1 << 20)
    require(command(port, "SET", "test:large", value.decode()), b"OK")
    require(command(port, "GET", "test:large"), value)


def background_save(port):
    # A rare but legitimate path: BGSAVE forks a child that writes, fsyncs and
    # renames the RDB file. Recording never triggers it, so it shows whether a
    # profile breaks features the training workload did not exercise.
    require(command(port, "SET", "test:persist", "value"), b"OK")
    require(command(port, "BGSAVE"), b"Background saving started")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        info = command(port, "INFO", "persistence").decode()
        if "rdb_bgsave_in_progress:0" in info:
            if "rdb_last_bgsave_status:ok" not in info:
                raise RuntimeError("background save failed")
            return
        time.sleep(0.1)
    raise RuntimeError("background save did not finish")


TESTS = [list_operations, hash_operations, counter, expiration, transaction, large_value, background_save]
