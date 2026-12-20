"""MariaDB over a minimal MySQL text protocol client (standard library only).

Training: INSERT/SELECT/UPDATE. Held out: RANGE partitions, rollback, FLUSH LOGS."""
import socket
import struct

from workloads.http import HOST, require

CAPABILITIES = 0x1 | 0x200 | 0x2000 | 0x8000 | 0x20000  # long password, 4.1, transactions, secure auth, multi results
READY_TIMEOUT = 40


class Connection:
    def __init__(self, port):
        self.sock = socket.create_connection((HOST, port), timeout=10)
        self.read_packet()  # server handshake; --skip-grant-tables accepts any credentials
        self.write_packet(struct.pack("<IIB23x", CAPABILITIES, 1 << 24, 33) + b"root\0" + b"\0", 1)
        reply = self.read_packet()
        if reply[:1] == b"\xfe":  # authentication switch: answer with an empty password
            self.write_packet(b"", 3)
            reply = self.read_packet()
        if reply[:1] != b"\x00":
            raise RuntimeError(f"MariaDB login failed: {reply!r}")

    def read_exact(self, size):
        data = b""
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                raise RuntimeError("MariaDB closed the connection")
            data += chunk
        return data

    def read_packet(self):
        header = self.read_exact(4)
        return self.read_exact(int.from_bytes(header[:3], "little"))

    def write_packet(self, payload, sequence):
        self.sock.sendall(len(payload).to_bytes(3, "little") + bytes([sequence]) + payload)

    def query(self, sql):
        self.write_packet(b"\x03" + sql.encode(), 0)
        first = self.read_packet()
        if first[:1] == b"\x00":
            return []
        if first[:1] == b"\xff":
            raise RuntimeError(f"MariaDB error for {sql!r}: {first[9:].decode(errors='replace')}")
        columns, _ = lenenc(first, 0)
        for _ in range(columns):
            self.read_packet()
        self.read_packet()  # EOF after column definitions
        rows = []
        while True:
            packet = self.read_packet()
            if packet[:1] == b"\xfe" and len(packet) < 9:
                return rows
            row, offset = [], 0
            for _ in range(columns):
                if packet[offset] == 0xfb:
                    row.append(None)
                    offset += 1
                    continue
                size, offset = lenenc(packet, offset)
                row.append(packet[offset:offset + size].decode())
                offset += size
            rows.append(tuple(row))

    def close(self):
        self.sock.close()


def lenenc(data, offset):
    first = data[offset]
    if first < 0xfb:
        return first, offset + 1
    size = {0xfc: 2, 0xfd: 3, 0xfe: 8}[first]
    return int.from_bytes(data[offset + 1:offset + 1 + size], "little"), offset + 1 + size


def session(port, *statements):
    conn = Connection(port)
    try:
        return [conn.query(sql) for sql in statements]
    finally:
        conn.close()


def ready(port):
    require(session(port, "SELECT 1")[0], [("1",)])


def train(port, iterations):
    conn = Connection(port)
    try:
        conn.query("CREATE DATABASE IF NOT EXISTS bench")
        conn.query("CREATE TABLE IF NOT EXISTS bench.accounts (id INT PRIMARY KEY, balance INT) ENGINE=InnoDB")
        for i in range(iterations):
            key = i % 100 + 1
            conn.query(f"INSERT INTO bench.accounts VALUES ({key}, 0) ON DUPLICATE KEY UPDATE balance=balance")
            conn.query(f"UPDATE bench.accounts SET balance=balance+1 WHERE id={key}")
            conn.query(f"SELECT balance FROM bench.accounts WHERE id={key}")
    finally:
        conn.close()


def range_partition(port):
    results = session(
        port, "CREATE DATABASE IF NOT EXISTS bench",
        "CREATE TABLE bench.parts (id INT, v INT) PARTITION BY RANGE (id) "
        "(PARTITION p0 VALUES LESS THAN (100), PARTITION p1 VALUES LESS THAN MAXVALUE)",
        "INSERT INTO bench.parts VALUES (5, 1), (500, 2)",
        "SELECT v FROM bench.parts PARTITION (p1)",
        "ALTER TABLE bench.parts DROP PARTITION p0",
        "SELECT COUNT(*) FROM bench.parts")
    require((results[3], results[5]), ([("2",)], [("1",)]))


def rollback(port):
    results = session(
        port, "CREATE DATABASE IF NOT EXISTS bench",
        "CREATE TABLE IF NOT EXISTS bench.rb (id INT PRIMARY KEY, v INT) ENGINE=InnoDB",
        "INSERT IGNORE INTO bench.rb VALUES (1, 0)",
        "START TRANSACTION", "UPDATE bench.rb SET v=42 WHERE id=1", "SELECT v FROM bench.rb WHERE id=1",
        "ROLLBACK", "SELECT v FROM bench.rb WHERE id=1")
    require((results[5], results[7]), ([("42",)], [("0",)]))


def flush_logs(port):
    before = len(session(port, "SHOW BINARY LOGS")[0])
    after = len(session(port, "FLUSH LOGS", "SHOW BINARY LOGS")[1])
    if after != before + 1:
        raise RuntimeError(f"FLUSH LOGS did not rotate the binary log ({before} -> {after})")


TESTS = [range_partition, rollback, flush_logs]
