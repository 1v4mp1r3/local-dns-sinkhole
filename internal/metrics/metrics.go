package metrics

import (
	"fmt"
	"io"
	"sort"
	"sync"
)

type Metrics struct {
	mu       sync.RWMutex
	total    int64
	blocked  int64
	allowed  int64
	passed   int64
	cacheHit int64
	byType   map[string]int64
	byRCode  map[string]int64
}

func New() *Metrics {
	return &Metrics{byType: make(map[string]int64), byRCode: make(map[string]int64)}
}

func (m *Metrics) Observe(qtype, action, rcode string, cacheHit bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.total++
	switch action {
	case "block":
		m.blocked++
	case "allow":
		m.allowed++
	default:
		m.passed++
	}
	if cacheHit {
		m.cacheHit++
	}
	m.byType[qtype]++
	m.byRCode[rcode]++
}

func (m *Metrics) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return Snapshot{
		Total:    m.total,
		Blocked:  m.blocked,
		Allowed:  m.allowed,
		Passed:   m.passed,
		CacheHit: m.cacheHit,
		ByType:   clone(m.byType),
		ByRCode:  clone(m.byRCode),
	}
}

func WritePrometheus(w io.Writer, snapshot Snapshot) error {
	lines := []string{
		"# HELP holepunch_dns_queries_total Total DNS queries.",
		"# TYPE holepunch_dns_queries_total counter",
		fmt.Sprintf("holepunch_dns_queries_total %d", snapshot.Total),
		fmt.Sprintf("holepunch_dns_blocked_total %d", snapshot.Blocked),
		fmt.Sprintf("holepunch_dns_allowed_total %d", snapshot.Allowed),
		fmt.Sprintf("holepunch_dns_passed_total %d", snapshot.Passed),
		fmt.Sprintf("holepunch_dns_cache_hits_total %d", snapshot.CacheHit),
	}
	for _, key := range sortedKeys(snapshot.ByType) {
		lines = append(lines, fmt.Sprintf("holepunch_dns_queries_by_type_total{type=%q} %d", key, snapshot.ByType[key]))
	}
	for _, key := range sortedKeys(snapshot.ByRCode) {
		lines = append(lines, fmt.Sprintf("holepunch_dns_queries_by_rcode_total{rcode=%q} %d", key, snapshot.ByRCode[key]))
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}

type Snapshot struct {
	Total    int64            `json:"total"`
	Blocked  int64            `json:"blocked"`
	Allowed  int64            `json:"allowed"`
	Passed   int64            `json:"passed"`
	CacheHit int64            `json:"cache_hit"`
	ByType   map[string]int64 `json:"by_type"`
	ByRCode  map[string]int64 `json:"by_rcode"`
}

func clone(in map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func sortedKeys(in map[string]int64) []string {
	keys := make([]string, 0, len(in))
	for key := range in {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
