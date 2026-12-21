"""PostgreSQL trust-auth fixtures with a minimal simple-query protocol client."""
import contextlib
import os
import socket
import struct
import subprocess

HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")
CONTAINER = None


def read_exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise RuntimeError("PostgreSQL closed the connection during a response")
    return data


def message(stream):
    kind = read_exact(stream, 1)
    size = struct.unpack("!I", read_exact(stream, 4))[0]
    if not 4 <= size <= 16 * 1024 * 1024:
        raise RuntimeError(f"invalid PostgreSQL message size {size}")
    return kind, read_exact(stream, size - 4)


def error_message(payload):
    return next((field[1:].decode(errors="replace") for field in payload.split(b"\x00")
                 if field.startswith(b"M")), "PostgreSQL query failed")


def decode_row(payload):
    if len(payload) < 2:
        raise RuntimeError("truncated PostgreSQL data row")
    count = struct.unpack_from("!H", payload)[0]
    offset, values = 2, []
    for _ in range(count):
        if offset + 4 > len(payload):
            raise RuntimeError("missing PostgreSQL data row length")
        length = struct.unpack_from("!i", payload, offset)[0]
        offset += 4
        if length == -1:
            values.append(None)
        else:
            if length < 0 or offset + length > len(payload):
                raise RuntimeError("invalid PostgreSQL data row")
            values.append(payload[offset:offset + length].decode())
            offset += length
    if offset != len(payload):
        raise RuntimeError("invalid PostgreSQL data row length")
    return tuple(values)


def query(port, sql):
    with socket.create_connection((HOST, port), timeout=15) as client:
        with client.makefile("rb") as stream:
            startup = struct.pack("!I", 196608) + b"user\x00nobody\x00database\x00postgres\x00\x00"
            client.sendall(struct.pack("!I", len(startup) + 4) + startup)
            while True:
                kind, body = message(stream)
                if kind == b"R" and body != b"\x00\x00\x00\x00":
                    raise RuntimeError("expected trust authentication from benchmark server")
                if kind == b"E":
                    raise RuntimeError(error_message(body))
                if kind == b"Z":
                    break
            payload = sql.encode() + b"\x00"
            client.sendall(b"Q" + struct.pack("!I", len(payload) + 4) + payload)
            rows = []
            while True:
                kind, body = message(stream)
                if kind == b"E":
                    raise RuntimeError(error_message(body))
                if kind == b"D":
                    rows.append(decode_row(body))
                if kind == b"Z":
                    client.sendall(b"X\x00\x00\x00\x04")
                    return rows


def require(actual, expected):
    if actual != expected:
        raise RuntimeError(f"expected PostgreSQL result {expected!r}, got {actual!r}")


def ready(port):
    require(query(port, "SELECT 1"), [("1",)])


def train(port, iterations):
    # TPC-B-inspired short update/select transactions against a preseeded table.
    for i in range(iterations):
        key = i % 1000 + 1
        rows = query(port, f"BEGIN; UPDATE bench_accounts SET balance=balance+1 WHERE id={key}; "
                     f"SELECT balance FROM bench_accounts WHERE id={key}; COMMIT;")
        # At least: repeated train calls (kubescape_record.py) keep incrementing the same rows.
        if len(rows) != 1 or int(rows[0][0]) < i // 1000 + 1:
            raise RuntimeError(f"unexpected PostgreSQL balance {rows!r}")


def rollback(port):
    rows = query(port, "BEGIN; UPDATE bench_accounts SET balance=42 WHERE id=1; "
                 "SELECT balance FROM bench_accounts WHERE id=1; ROLLBACK; "
                 "SELECT balance FROM bench_accounts WHERE id=1;")
    require(rows, [("42",), ("0",)])


def vacuum_checkpoint(port):
    query(port, "UPDATE bench_accounts SET balance=balance+1 WHERE id<=100")
    query(port, "VACUUM (ANALYZE) bench_accounts")
    query(port, "CHECKPOINT")
    require(query(port, "SELECT sum(balance) FROM bench_accounts"), [("100",)])


@contextlib.contextmanager
def fixture(name):
    global CONTAINER
    CONTAINER = name
    try:
        yield []
    finally:
        CONTAINER = None


def client_command(port, program, arguments, input_data=None):
    if CONTAINER is None:
        raise RuntimeError("PostgreSQL client fixture is not active")
    # The client runs outside the service's sandbox, so its own syscalls never
    # influence the recorded or evaluated PostgreSQL server profile.
    image = subprocess.check_output(
        ["docker", "inspect", "--format", "{{.Config.Image}}", CONTAINER], text=True, timeout=15).strip()
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network=host", "--user=65534:65534",
         "--cap-drop=ALL", "--security-opt=no-new-privileges", "--entrypoint", program, image,
         "-h", "127.0.0.1", "-p", str(port), "-U", "nobody", "-d", "postgres", *arguments],
        input=input_data, text=True, capture_output=True, timeout=45)
    if result.returncode:
        raise RuntimeError(f"{program} failed: {result.stderr.strip()}")
    return result.stdout


def dump_restore(port):
    expected = query(port, "SELECT id,payload FROM bench_dump ORDER BY id")
    require(len(expected), 50)
    dump = client_command(port, "/usr/lib/postgresql/16/bin/pg_dump",
                          ["--data-only", "--inserts", "--table=bench_dump"])
    if "INSERT INTO" not in dump:
        raise RuntimeError("pg_dump did not return the seeded table rows")
    query(port, "TRUNCATE bench_dump")
    client_command(port, "/usr/lib/postgresql/16/bin/psql",
                   ["-v", "ON_ERROR_STOP=1"], input_data=dump)
    require(query(port, "SELECT id,payload FROM bench_dump ORDER BY id"), expected)


TESTS = [rollback, vacuum_checkpoint, dump_restore]


def copy_from_program(port):
    """CVE-2019-9193 (disputed, superuser feature): COPY ... FROM PROGRAM runs a shell command."""
    try:
        rows = query(port, "CREATE TEMP TABLE sandsmith_rce(line text); "
                           "COPY sandsmith_rce FROM PROGRAM 'id'; SELECT line FROM sandsmith_rce;")
    except RuntimeError as exc:
        return False, f"error: {exc}"
    text = " ".join(row[0] for row in rows if row and row[0])
    return "uid=" in text, f"rows: {text[:60]}"


EXPLOITS = [copy_from_program]
