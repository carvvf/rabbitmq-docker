"""Confirmed diagnostic histories over verified AMQPS, without deleting messages."""

import ssl
import json
import sys
import time

import pika

host, mode, start, count = sys.argv[1:]
start, count = int(start), int(count)
context = ssl.create_default_context(cafile="/tls/ca.crt")
parameters = pika.ConnectionParameters(
    host=host, port=5671,
    credentials=pika.PlainCredentials("image-test", "image-test-password"),
    ssl_options=pika.SSLOptions(context, host),
    socket_timeout=15, stack_timeout=30, blocked_connection_timeout=30, heartbeat=30,
)


def payload(queue, sequence):
    return f"{queue}:{sequence}:".encode() + b"native-stream-recovery" * 128


with pika.BlockingConnection(parameters) as connection:
    if mode == "redelivery-contract":
        channel = connection.channel()
        queue = "native-recovery.default-delivery-contract"
        channel.queue_declare(queue, durable=True, arguments={"x-queue-type": "quorum"})
        channel.confirm_delivery()
        channel.basic_publish("", queue, b"native-default-poison-contract", mandatory=True,
                              properties=pika.BasicProperties(delivery_mode=2))
        # Voluntary release is not a consumer failure in RabbitMQ 4.3+.
        releases = []
        for _ in range(24):
            method, properties, body = channel.basic_get(queue, auto_ack=False)
            if method is None:
                raise RuntimeError("The voluntarily released message disappeared")
            if body != b"native-default-poison-contract":
                raise RuntimeError("The poison contract message changed")
            releases.append((properties.headers or {}).get("x-delivery-count", 0))
            channel.basic_nack(method.delivery_tag, requeue=True)
        if releases != [0] * 24:
            raise RuntimeError("Voluntary release unexpectedly counted as a failure")
        # Closing with a pending delivery is the fixture bug this contract guards.
        method, _, _ = channel.basic_get(queue, auto_ack=False)
        if method is None:
            raise RuntimeError("The pending-close contract message disappeared")
        channel.close()
        channel = connection.channel()
        deadline = time.monotonic() + 10
        while channel.queue_declare(queue, passive=True).method.message_count == 0:
            if time.monotonic() >= deadline:
                raise RuntimeError("The failed consumer delivery did not return")
            connection.process_data_events(time_limit=0.1)
        deliveries = []
        for _ in range(24):
            method, properties, body = channel.basic_get(queue, auto_ack=False)
            if method is None:
                break
            deliveries.append((properties.headers or {}).get("x-delivery-count", 0))
            channel.basic_reject(method.delivery_tag, requeue=True)
        if deliveries != list(range(1, 21)):
            raise RuntimeError("Unexpected default quorum delivery limit: " + repr(deliveries))
        if channel.queue_declare(queue, passive=True).method.message_count != 0:
            raise RuntimeError("The default poison protection did not discard the over-limit input")
        channel.queue_delete(queue)
        print("Native default delivery-limit contract passed: " + json.dumps(deliveries))
        sys.exit(0)
    for kind in ("quorum", "stream"):
        queue = "native-recovery." + kind
        channel = connection.channel()
        if mode == "declare":
            channel.queue_declare(queue, durable=True, arguments={"x-queue-type": kind})
        elif mode == "publish":
            channel.confirm_delivery()
            for sequence in range(start, start + count):
                channel.basic_publish("", queue, payload(queue, sequence), mandatory=True,
                                      properties=pika.BasicProperties(delivery_mode=2))
        elif mode == "read":
            channel.basic_qos(prefetch_count=count + 1)
            expected = {payload(queue, n) for n in range(count)}
            observed = set()
            last_delivery = None
            deadline = time.monotonic() + 45
            for method, _, body in channel.consume(
                    queue, inactivity_timeout=2,
                    arguments={"x-stream-offset": "first"} if kind == "stream" else None):
                if method is None:
                    if observed == expected:
                        break
                    if time.monotonic() > deadline:
                        raise RuntimeError("Confirmed messages did not return before the deadline")
                    continue
                if body not in expected or body in observed:
                    raise RuntimeError("Unexpected, changed or duplicated diagnostic message")
                observed.add(body)
                last_delivery = method.delivery_tag
                if kind == "stream":
                    channel.basic_ack(method.delivery_tag)
            channel.cancel()
            if kind == "quorum" and last_delivery is not None:
                # Preserve the history as an explicit voluntary release. Closing
                # with pending deliveries would spend the native poison budget.
                channel.basic_nack(last_delivery, multiple=True, requeue=True)
            if observed != expected:
                raise RuntimeError("Confirmed message history is incomplete")
        else:
            raise RuntimeError("Unknown cluster probe mode")
        channel.close()
print(f"AMQPS cluster probe passed: {host}, {mode}, start={start}, count={count}")
