# Operations

## Local Run

```bash
go run ./cmd/holepunch serve \
  --listen 127.0.0.1:5353 \
  --upstream 1.1.1.1:53 \
  --rules examples/rules.json \
  --blocklist examples/blocklist.txt
```

## Binding Outside Loopback

Holepunch refuses non-loopback listeners by default. In a controlled lab, opt in explicitly:

```bash
holepunch serve --listen 0.0.0.0:5353 --allow-non-loopback
```

Before exposing the listener, verify firewall rules and make sure only your intended devices can reach it.

## Block Modes

Sinkhole mode returns `0.0.0.0` for A records and `::` for AAAA records:

```bash
holepunch serve --block-mode sinkhole
```

NXDOMAIN mode answers blocked queries as nonexistent:

```bash
holepunch serve --block-mode nxdomain
```

## Metrics

Prometheus-compatible metrics are exposed at:

```text
http://127.0.0.1:8088/metrics
```

## Benchmark

Rule matcher throughput:

```bash
holepunch bench --iterations 1000000
```

