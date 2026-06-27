# Holepunch DNS

Holepunch DNS is a local DNS resolver and sinkhole for home or lab networks you own. It applies allow/block rules, forwards clean queries to an upstream resolver, caches responses, writes query logs, exposes Prometheus-style metrics, and ships a small web dashboard.

It is built for defensive local control: ad/telemetry blocking, lab visibility, and repeatable DNS rule testing. It does not change your system DNS settings, does not scan networks, and binds to `127.0.0.1:5353` by default.

## Features

- UDP and TCP DNS listener.
- Exact, suffix, regex and allowlist rules.
- Upstream DNS forwarding.
- TTL-aware response cache.
- Sinkhole or NXDOMAIN block mode.
- Append-only NDJSON query log.
- Web dashboard with JSON stats and `/metrics`.
- Rule matching benchmark.
- Docker Compose demo.
- Unit and integration tests.

## Quick Start

```bash
go test ./...
go run ./cmd/holepunch test-rule --rules examples/rules.json ads.example.test
go run ./cmd/holepunch bench --rules examples/rules.json --queries examples/queries.txt --iterations 100000
```

Run locally:

```bash
go run ./cmd/holepunch serve \
  --listen 127.0.0.1:5353 \
  --upstream 1.1.1.1:53 \
  --rules examples/rules.json \
  --blocklist examples/blocklist.txt \
  --log queries.ndjson \
  --dashboard 127.0.0.1:8088
```

Test a DNS query:

```bash
dig @127.0.0.1 -p 5353 ads.example.test A
dig @127.0.0.1 -p 5353 openai.com A
```

Dashboard:

```text
http://127.0.0.1:8088
http://127.0.0.1:8088/api/stats
http://127.0.0.1:8088/metrics
```

## CLI

```text
holepunch serve     [--listen 127.0.0.1:5353] [--upstream 1.1.1.1:53] [--rules examples/rules.json]
holepunch test-rule [--rules examples/rules.json] <domain>
holepunch bench     [--rules examples/rules.json] [--queries examples/queries.txt] [--iterations 100000]
holepunch version
```

## Rules

JSON rules:

```json
{
  "allow_exact": ["updates.example.test"],
  "block_exact": ["ads.example.test"],
  "block_suffix": ["tracking.local"],
  "block_regex": ["(?i)^beacon-[0-9]+\\.example\\.test$"]
}
```

Plain blocklist format:

```text
ads.example.test
suffix noisy.example.test
regex (?i)^pixel-[a-z0-9]+\.example\.test$
allow allowed-from-list.example.test
```

Allow rules are evaluated before block rules.

## Docker Compose Demo

```bash
docker compose up --build
```

The demo exposes:

- DNS UDP/TCP on `127.0.0.1:5353`
- Dashboard on `127.0.0.1:8088`

## Query Log

Each DNS query is written as one NDJSON entry:

```json
{
  "time": "2026-06-27T10:00:00Z",
  "client": "127.0.0.1:53000",
  "name": "ads.example.test",
  "type": "A",
  "action": "block",
  "rule": "block_exact:ads.example.test",
  "rcode": "NOERROR",
  "duration_ms": 0,
  "cache_hit": false
}
```

## Architecture

```mermaid
flowchart LR
  A["DNS client"] --> B["UDP/TCP listener"]
  B --> C["Rule matcher"]
  C -->|blocked| D["Sinkhole / NXDOMAIN"]
  C -->|passed| E["TTL cache"]
  E -->|miss| F["Upstream resolver"]
  C --> G["NDJSON query log"]
  C --> H["Metrics + dashboard"]
```

## Safety Scope

Use Holepunch DNS only on devices and networks you own or administer. The tool is for local DNS filtering and visibility, not for intercepting third-party traffic or forcing DNS settings on other users.

## License

MIT
