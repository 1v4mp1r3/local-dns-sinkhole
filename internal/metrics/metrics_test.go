package metrics

import (
	"strings"
	"testing"
)

func TestMetricsPrometheus(t *testing.T) {
	m := New()
	m.Observe("A", "block", "NOERROR", false)
	m.Observe("AAAA", "pass", "NOERROR", true)
	var b strings.Builder
	if err := WritePrometheus(&b, m.Snapshot()); err != nil {
		t.Fatalf("WritePrometheus returned error: %v", err)
	}
	out := b.String()
	for _, want := range []string{
		"holepunch_dns_queries_total 2",
		"holepunch_dns_blocked_total 1",
		"holepunch_dns_cache_hits_total 1",
		"holepunch_dns_queries_by_type_total{type=\"A\"} 1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}
