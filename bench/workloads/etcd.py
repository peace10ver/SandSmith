"""etcd v3 workloads over the server's real HTTP/JSON gRPC gateway."""

import base64
import hashlib
import http.client
import json
import os
import time
from contextlib import contextmanager


HOST = os.environ.get("SANDSMITH_BENCH_HOST", "127.0.0.1")


def encoded(value):
    return base64.b64encode(value.encode()).decode()


def require(actual, expected):
    if actual != expected:
        raise RuntimeError(f"expected {expected!r}, got {actual!r}")


@contextmanager
def response(port, path, payload, method="POST"):
    client = http.client.HTTPConnection(HOST, port, timeout=10)
    try:
        body = json.dumps(payload).encode() if payload is not None else None
        client.request(method, path, body=body, headers={"Content-Type": "application/json"})
        result = client.getresponse()
        if result.status != 200:
            raise RuntimeError(f"{path}: HTTP {result.status}: {result.read(1024)!r}")
        yield result
    except http.client.HTTPException as exc:
        raise RuntimeError(f"Invalid etcd response for {path}: {exc}") from exc
    finally:
        client.close()


def call(port, path, payload):
    with response(port, path, payload) as result:
        data = json.load(result)
    if "error" in data:
        raise RuntimeError(f"{path}: {data['error']}")
    return data


def put(port, key, value, lease=None):
    data = {"key": encoded(key), "value": encoded(value)}
    if lease:
        data["lease"] = lease
    return call(port, "/v3/kv/put", data)


def get(port, key):
    data = call(port, "/v3/kv/range", {"key": encoded(key)})
    return [base64.b64decode(kv["value"]).decode() for kv in data.get("kvs", [])]


def ready(port):
    with response(port, "/health", None, method="GET") as result:
        require(json.load(result).get("health"), "true")


def train(port, iterations):
    for index in range(iterations):
        key = f"/train/{index}"
        value = f"value-{index}"
        put(port, key, value)
        require(get(port, key), [value])


def event(result, path):
    line = result.readline()
    if not line:
        raise RuntimeError(f"{path}: stream ended unexpectedly")
    data = json.loads(line)
    if "error" in data:
        raise RuntimeError(f"{path}: {data['error']}")
    return data["result"]


def watch_transaction(port):
    key = "/held-out/transaction"
    put(port, key, "original")
    watch = {"create_request": {"key": encoded(key)}}
    with response(port, "/v3/watch", watch) as stream:
        require(event(stream, "watch").get("created"), True)
        txn = {
            "compare": [{"key": encoded(key), "target": "VALUE", "result": "EQUAL",
                         "value": encoded("original")}],
            "success": [{"request_put": {"key": encoded(key), "value": encoded("updated")}}],
            "failure": [],
        }
        result = call(port, "/v3/kv/txn", txn)
        require(result.get("succeeded"), True)
        update = event(stream, "watch")
        changes = update.get("events", [])
        require(len(changes), 1)
        require(changes[0]["kv"]["key"], encoded(key))
        require(changes[0]["kv"]["value"], encoded("updated"))
        require(changes[0]["kv"]["mod_revision"], result["header"]["revision"])
    require(get(port, key), ["updated"])


def lease_expiry(port):
    key = "/held-out/lease"
    lease = call(port, "/v3/lease/grant", {"TTL": "2"})
    put(port, key, "expires", lease=lease["ID"])
    require(get(port, key), ["expires"])
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if not get(port, key):
            return
        time.sleep(0.2)
    raise RuntimeError("Leased key did not expire")


def snapshot_compact(port):
    key = "/held-out/snapshot"
    for index in range(50):
        revision = put(port, key, f"value-{index}")["header"]["revision"]
    checksum = hashlib.sha256()
    previous_blob = None
    size = 0
    with response(port, "/v3/maintenance/snapshot", {}) as stream:
        for line in stream:
            data = json.loads(line)
            if "error" in data:
                raise RuntimeError(f"snapshot: {data['error']}")
            blob = base64.b64decode(data["result"].get("blob", ""))
            if previous_blob is not None:
                checksum.update(previous_blob)
                size += len(previous_blob)
            previous_blob = blob
    if size <= 0:
        raise RuntimeError("No snapshot data received")
    require(previous_blob, checksum.digest())
    call(port, "/v3/kv/compaction", {"revision": revision, "physical": True})
    call(port, "/v3/maintenance/defragment", {})
    require(get(port, key), ["value-49"])


TESTS = [watch_transaction, lease_expiry, snapshot_compact]
