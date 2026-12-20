"""RabbitMQ through the management HTTP API (no AMQP client needed).

Training: publish/get on a classic queue. Held out: durable persistent messages,
TTL with dead-lettering, priority queues. The HTTP API cannot request publisher
confirms, so durable persistent delivery stands in for that case."""
import base64
import http.client
import json
import time

from workloads.http import HOST, require

READY_TIMEOUT = 150
AUTH = {"Authorization": "Basic " + base64.b64encode(b"guest:guest").decode(), "Content-Type": "application/json"}


def api(port, method, path, body=None):
    client = http.client.HTTPConnection(HOST, port, timeout=10)
    try:
        client.request(method, path, json.dumps(body) if body is not None else None, AUTH)
        response = client.getresponse()
        data = response.read()
        if response.status >= 300:
            raise RuntimeError(f"{method} {path}: HTTP {response.status} {data[:200]!r}")
        return json.loads(data) if data else None
    except http.client.HTTPException as exc:
        raise RuntimeError(f"invalid HTTP response: {exc}") from exc
    finally:
        client.close()


def declare(port, queue, durable=False, arguments=None):
    api(port, "PUT", f"/api/queues/%2F/{queue}", {"durable": durable, "auto_delete": False, "arguments": arguments or {}})


def publish(port, queue, payload, **properties):
    result = api(port, "POST", "/api/exchanges/%2F/amq.default/publish",
                 {"routing_key": queue, "payload": payload, "payload_encoding": "string", "properties": properties})
    require(result, {"routed": True})


def get(port, queue, count=1):
    return [m["payload"] for m in api(port, "POST", f"/api/queues/%2F/{queue}/get",
                                      {"count": count, "ackmode": "ack_requeue_false", "encoding": "auto"})]


def ready(port):
    api(port, "GET", "/api/overview")


def train(port, iterations):
    declare(port, "train")
    for i in range(iterations):
        publish(port, "train", f"message {i}")
        require(get(port, "train"), [f"message {i}"])


def durable_persistent(port):
    declare(port, "durable", durable=True)
    publish(port, "durable", "kept", delivery_mode=2)
    require(get(port, "durable"), ["kept"])


def ttl_dead_letter(port):
    declare(port, "dead")
    declare(port, "expiring", arguments={"x-message-ttl": 200, "x-dead-letter-exchange": "",
                                         "x-dead-letter-routing-key": "dead"})
    publish(port, "expiring", "expired")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        messages = get(port, "dead")
        if messages:
            require(messages, ["expired"])
            return
        time.sleep(0.2)
    raise RuntimeError("expired message was not dead-lettered")


def priority_queue(port):
    declare(port, "priority", arguments={"x-max-priority": 10})
    publish(port, "priority", "low", priority=1)
    publish(port, "priority", "high", priority=9)
    require(get(port, "priority", 2), ["high", "low"])


TESTS = [durable_persistent, ttl_dead_letter, priority_queue]
