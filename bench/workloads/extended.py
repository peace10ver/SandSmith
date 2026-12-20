"""Independent held-out operations for the original five benchmark targets.

No operation here is used during training or to construct the existing profiles.
"""
import concurrent.futures
import contextlib
import hashlib
from http.client import HTTPConnection, HTTPException
import socket
import struct
import time
from pathlib import Path
from types import SimpleNamespace

from workloads import http, memcached, redis

SUPPORTED_TARGETS = {"nginx", "lighttpd", "caddy", "redis", "memcached"}
HTTP_TARGETS = {"nginx", "lighttpd", "caddy"}
BENCH = Path(__file__).resolve().parents[1]
FILE_BYTES = bytes(range(256)) * (4 * 1024 * 1024 // 256)
HELD_OUT = b"SandSmith held-out content\n"


def concurrent_calls(call, count=100):
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        return list(pool.map(call, range(count)))


def wait_until(check, description, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.1)
    raise RuntimeError(description)


def http_keepalive(port):
    client = HTTPConnection(http.HOST, port, timeout=10)
    try:
        for _ in range(25):
            client.request("GET", "/held-out.txt")
            response = client.getresponse()
            http.require((response.status, response.read()), (200, HELD_OUT))
            if response.will_close:
                raise RuntimeError("server closed a persistent HTTP connection")
    except HTTPException as exc:
        raise RuntimeError(f"persistent HTTP request failed: {exc}") from exc
    finally:
        client.close()


def http_pipeline(port):
    with socket.create_connection((http.HOST, port), timeout=15) as client:
        request = b"GET /held-out.txt HTTP/1.1\r\nHost: localhost\r\n"
        client.sendall((request + b"\r\n") * 24 + request + b"Connection: close\r\n\r\n")
        with client.makefile("rb") as stream:
            for _ in range(25):
                status = stream.readline()
                if not status.startswith((b"HTTP/1.1 200 ", b"HTTP/1.0 200 ")):
                    raise RuntimeError(f"invalid pipelined response: {status!r}")
                headers = {}
                while True:
                    line = stream.readline()
                    if line == b"\r\n":
                        break
                    if not line or b":" not in line:
                        raise RuntimeError(f"invalid response header: {line!r}")
                    name, value = line.split(b":", 1)
                    headers[name.lower()] = value.strip()
                http.require(int(headers.get(b"content-length", b"-1")), len(HELD_OUT))
                http.require(stream.read(len(HELD_OUT)), HELD_OUT)


def http_concurrent(port):
    def fetch(_):
        http.require(http.request(port, "GET", "/held-out.txt"), (200, HELD_OUT))
    concurrent_calls(fetch)


def http_large_range(port):
    status, body = http.request(port, "GET", "/extended.bin", {"Range": "bytes=1048576-3145727"})
    http.require(status, 206)
    http.require(len(body), 2 * 1024 * 1024)
    http.require(hashlib.sha256(body).digest(), hashlib.sha256(FILE_BYTES[1048576:3145728]).digest())


def resp_message(*args):
    values = [arg if isinstance(arg, bytes) else str(arg).encode() for arg in args]
    return b"*%d\r\n" % len(values) + b"".join(b"$%d\r\n%s\r\n" % (len(arg), arg) for arg in values)


def redis_pipeline(port):
    commands = []
    expected = []
    for i in range(500):
        key, value = f"extended:pipeline:{i}", f"value:{i}".encode()
        commands.extend([resp_message("SET", key, value), resp_message("GET", key)])
        expected.extend([b"OK", value])
    with socket.create_connection((redis.HOST, port), timeout=15) as client:
        client.sendall(b"".join(commands))
        with client.makefile("rb") as stream:
            for value in expected:
                redis.require(redis.parse(stream), value)


def redis_concurrent_counter(port):
    key = "extended:concurrent"
    redis.require(redis.command(port, "SET", key, "0"), b"OK")
    values = concurrent_calls(lambda _: redis.command(port, "INCR", key))
    redis.require(sorted(values), list(range(1, 101)))


def redis_large_binary(port):
    value = FILE_BYTES[:3 * 1024 * 1024]
    with socket.create_connection((redis.HOST, port), timeout=15) as client:
        client.sendall(resp_message("SET", "extended:binary", value) + resp_message("GET", "extended:binary"))
        with client.makefile("rb") as stream:
            redis.require(redis.parse(stream), b"OK")
            response = redis.parse(stream)
    redis.require(len(response), len(value))
    redis.require(hashlib.sha256(response).digest(), hashlib.sha256(value).digest())


def info_fields(port, section):
    response = redis.command(port, "INFO", section).decode()
    return dict(line.split(":", 1) for line in response.splitlines() if ":" in line)


def redis_cpu_accounting(port):
    def cpu_total():
        info = info_fields(port, "cpu")
        return float(info["used_cpu_sys"]) + float(info["used_cpu_user"])

    start = cpu_total()
    # A successful INFO response is insufficient if getrusage was denied.
    message = resp_message("INCR", "extended:cpu") * 5000
    for batch in range(4):
        with socket.create_connection((redis.HOST, port), timeout=20) as client:
            client.sendall(message)
            with client.makefile("rb") as stream:
                for i in range(5000):
                    redis.require(redis.parse(stream), batch * 5000 + i + 1)
    end = cpu_total()
    if end <= start:
        raise RuntimeError(f"Redis CPU counters did not advance after 20000 operations ({start} -> {end})")


def redis_aof_rewrite(port):
    redis.require(redis.command(port, "SET", "extended:aof", "persisted"), b"OK")
    redis.require(redis.command(port, "CONFIG", "SET", "appendonly", "yes"), b"OK")

    def completed():
        info = info_fields(port, "persistence")
        if info.get("aof_rewrite_in_progress") != "0" or info.get("aof_rewrite_scheduled") != "0":
            return False
        if info.get("aof_last_bgrewrite_status") != "ok":
            raise RuntimeError("Redis background AOF rewrite failed")
        return info.get("aof_enabled") == "1" and int(info.get("aof_current_size", "0")) > 0

    wait_until(completed, "Redis did not produce an AOF within 15 seconds")
    redis.require(redis.command(port, "GET", "extended:aof"), b"persisted")


def redis_replica_sync(port):
    """Act as a replica: a full resync makes the master fork and stream an RDB snapshot."""
    redis.require(redis.command(port, "SET", "extended:replica", "synced"), b"OK")
    with socket.create_connection((redis.HOST, port), timeout=20) as client:
        with client.makefile("rb") as stream:
            for args in (("PING",), ("REPLCONF", "listening-port", "6380"), ("REPLCONF", "capa", "psync2")):
                client.sendall(resp_message(*args))
                reply = stream.readline()
                if not reply.startswith((b"+PONG", b"+OK")):
                    raise RuntimeError(f"replica handshake {args[0]} failed: {reply!r}")
            client.sendall(resp_message("PSYNC", "?", "-1"))
            reply = stream.readline()
            if not reply.startswith(b"+FULLRESYNC"):
                raise RuntimeError(f"master refused a full resync: {reply!r}")
            header = stream.readline()
            while header == b"\n":  # keep-alive newlines while the snapshot is produced
                header = stream.readline()
            if not header.startswith(b"$"):
                raise RuntimeError(f"unexpected RDB transfer header: {header!r}")
            # Disk-based sync sends "$<length>"; diskless sync sends "$EOF:<40-byte mark>".
            snapshot = stream.read(int(header[1:])) if header[1:4] != b"EOF" else stream.read(9)
            if not snapshot.startswith(b"REDIS") or (header[1:4] != b"EOF" and b"extended:replica" not in snapshot):
                raise RuntimeError("replica did not receive an RDB snapshot with the stored key")


def memcached_binary(port):
    key, value = b"extended:binary", b"binary\x00value"
    header = struct.Struct("!BBHBBHIIQ")
    with socket.create_connection((memcached.HOST, port), timeout=10) as client:
        with client.makefile("rb") as stream:
            for opcode, extras, payload in ((1, struct.pack("!II", 0, 0), value), (0, b"", b"")):
                body = extras + key + payload
                client.sendall(header.pack(0x80, opcode, len(key), len(extras), 0, 0, len(body), opcode, 0) + body)
                raw_header = stream.read(header.size)
                if len(raw_header) != header.size:
                    raise RuntimeError("truncated Memcached binary response header")
                magic, response, key_length, extras_length, _, status, length, opaque, _ = header.unpack(raw_header)
                memcached_response = stream.read(length)
                if (magic, response, status, opaque) != (0x81, opcode, 0, opcode):
                    raise RuntimeError(f"unexpected binary response: opcode={response}, status={status}")
                if len(memcached_response) != length:
                    raise RuntimeError("truncated Memcached binary response")
                if opcode == 0:
                    if extras_length != 4 or key_length != 0 or memcached_response[extras_length:] != value:
                        raise RuntimeError("Memcached binary GET payload differs")


def memcached_concurrent_counter(port):
    key = b"extended:counter"
    memcached.exchange(port, b"set " + key + b" 0 0 1\r\n0\r\n", b"STORED\r\n")

    def increment(_):
        with socket.create_connection((memcached.HOST, port), timeout=10) as client:
            client.sendall(b"incr " + key + b" 1\r\n")
            with client.makefile("rb") as stream:
                return int(stream.readline().strip())
    if sorted(concurrent_calls(increment)) != list(range(1, 101)):
        raise RuntimeError("Memcached concurrent counter operations lost an increment")


def memcached_large_value(port):
    value = FILE_BYTES[:768 * 1024]
    size = str(len(value)).encode()
    key = b"extended:large"
    memcached.exchange(port, b"set " + key + b" 0 0 " + size + b"\r\n" + value + b"\r\n", b"STORED\r\n")
    with socket.create_connection((memcached.HOST, port), timeout=15) as client:
        client.sendall(b"get " + key + b"\r\n")
        with client.makefile("rb") as stream:
            header = stream.readline()
            if header != b"VALUE " + key + b" 0 " + size + b"\r\n":
                raise RuntimeError(f"unexpected Memcached value header: {header!r}")
            actual = stream.read(len(value))
            if stream.read(7) != b"\r\nEND\r\n" or hashlib.sha256(actual).digest() != hashlib.sha256(value).digest():
                raise RuntimeError("Memcached large value did not round-trip")


def for_target(target, standard, directory):
    """Create an evaluation-only adapter; training retains the original workload."""
    if target == "redis":
        return SimpleNamespace(ready=standard.ready, TESTS=[
            redis_pipeline, redis_concurrent_counter, redis_large_binary, redis_cpu_accounting, redis_aof_rewrite,
            redis_replica_sync])
    if target == "memcached":
        return SimpleNamespace(ready=standard.ready, TESTS=[
            memcached_binary, memcached_concurrent_counter, memcached_large_value])
    if target not in HTTP_TARGETS:
        raise ValueError(f"extended suite is not configured for {target}")

    state = {}
    fixture_root = directory / "extended-fixtures"
    fixture_root.mkdir(exist_ok=True)
    content = fixture_root / "extended.bin"
    content.write_bytes(FILE_BYTES)
    content.chmod(0o644)

    @contextlib.contextmanager
    def fixture(name):
        state["container"] = name
        options = ["--mount", f"type=bind,source={content.resolve()},target=/bench/www/extended.bin,readonly"]
        if target == "nginx":
            logs = fixture_root / name
            logs.mkdir()
            logs.chmod(0o777)
            config = logs / "nginx.conf"
            config.write_text((BENCH / "nginx/nginx.conf").read_text().replace(
                "access_log off;", "access_log /bench/extended-logs/access.log;"))
            config.chmod(0o644)
            state["logs"] = logs
            options.extend(["--mount", f"type=bind,source={config.resolve()},target=/bench/nginx.conf,readonly",
                            "--mount", f"type=bind,source={logs.resolve()},target=/bench/extended-logs"])
        try:
            yield options
        finally:
            state.clear()

    def nginx_workers():
        from benchmark import docker
        # Docker resolves these process IDs on the host, outside the target's filter.
        output = docker("top", state["container"], "-eo", "pid,args").stdout
        return {line.split(maxsplit=1)[0] for line in output.splitlines()
                if "nginx: worker process" in line}

    def signal_master(signal_name):
        from benchmark import docker
        name = state["container"]
        path = docker("inspect", "--format", "{{.Path}}", name).stdout.strip()
        if path == "/bench/sandsmith":
            # The launcher is PID 1. Read the nginx master PID and signal it using
            # only shell builtins, so the helper doesn't need to fork or exec cat.
            docker("exec", name, "/bin/sh", "-c",
                   f'read -r master < /tmp/nginx.pid; kill -{signal_name} "$master"')
        else:
            # nginx itself is PID 1. Docker sends the signal from the host,
            # independent of whether the target profile permits kill().
            docker("kill", "--signal", signal_name, name)

    def nginx_reload(port):
        before = nginx_workers()
        if not before:
            raise RuntimeError("nginx has no worker before reload")
        signal_master("HUP")

        def replaced():
            after = nginx_workers()
            return bool(after - before) and not bool(after & before)

        wait_until(replaced, "nginx did not replace its worker after HUP")
        http.require(http.request(port, "GET", "/held-out.txt"), (200, HELD_OUT))

    def nginx_log_rotation(port):
        active = state["logs"] / "access.log"
        previous = state["logs"] / "access.old.log"
        http.require(http.request(port, "GET", "/held-out.txt"), (200, HELD_OUT))
        if not active.is_file() or active.stat().st_size == 0:
            raise RuntimeError("nginx access log not written before rotation")
        active.rename(previous)
        signal_master("USR1")
        wait_until(active.is_file, "nginx did not reopen access log after USR1")
        http.require(http.request(port, "GET", "/held-out.txt"), (200, HELD_OUT))
        wait_until(lambda: active.stat().st_size > 0, "nginx did not write to the rotated access log")

    tests = [http_keepalive, http_pipeline, http_concurrent, http_large_range]
    if target == "nginx":
        tests.extend([nginx_reload, nginx_log_rotation])
    return SimpleNamespace(ready=standard.ready, TESTS=tests, fixture=fixture)
