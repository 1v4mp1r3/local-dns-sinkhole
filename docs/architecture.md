# Architecture

Holepunch DNS is intentionally small and auditable:

1. DNS listener accepts UDP and TCP queries.
2. Rule matcher checks allow, exact block, suffix block and regex block rules.
3. Blocked queries return a sinkhole address or NXDOMAIN.
4. Passed queries check the TTL cache.
5. Cache misses are forwarded to the configured upstream resolver.
6. Every decision updates metrics and can be written to the NDJSON query log.

```mermaid
sequenceDiagram
  participant Client
  participant DNS as Holepunch
  participant Rules
  participant Cache
  participant Upstream
  participant Metrics

  Client->>DNS: query
  DNS->>Rules: decide(name)
  alt blocked
    DNS-->>Client: sinkhole / NXDOMAIN
  else passed
    DNS->>Cache: lookup
    alt cache hit
      Cache-->>DNS: response
    else cache miss
      DNS->>Upstream: forward query
      Upstream-->>DNS: response
      DNS->>Cache: store by TTL
    end
    DNS-->>Client: response
  end
  DNS->>Metrics: observe
```

## Packages

- `internal/rules`: rule loading and decision logic
- `internal/cache`: TTL-aware DNS response cache
- `internal/resolver`: DNS server, blocking and forwarding
- `internal/logstore`: append-only query log
- `internal/metrics`: counters and Prometheus exposition
- `internal/dashboard`: small web UI and JSON stats

