"""Prometheus: instant queries for training; range query, reload and TSDB snapshot held out."""
import json
import time

from workloads.http import request, require


def api(port, method, path):
    status, body = request(port, method, path)
    require(status, 200)
    data = json.loads(body) if body.startswith(b"{") else {}
    if data and data.get("status") != "success":
        raise RuntimeError(f"Prometheus API error: {body[:200]!r}")
    return data


def ready(port):
    require(request(port, "GET", "/-/ready")[0], 200)


def train(port, iterations):
    for _ in range(iterations):
        api(port, "GET", "/api/v1/query?query=up")


def range_query(port):
    end = time.time()
    data = api(port, "GET", f"/api/v1/query_range?query=up&start={end - 60:.0f}&end={end:.0f}&step=1")
    if data["data"]["resultType"] != "matrix":
        raise RuntimeError("range query did not return a matrix")


def reload(port):
    api(port, "POST", "/-/reload")
    ready(port)


def tsdb_snapshot(port):
    name = api(port, "POST", "/api/v1/admin/tsdb/snapshot")["data"]["name"]
    if not name:
        raise RuntimeError("snapshot has no name")


TESTS = [range_query, reload, tsdb_snapshot]
