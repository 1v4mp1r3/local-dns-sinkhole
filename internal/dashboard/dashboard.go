package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/1v4mp1r3/local-dns-sinkhole/internal/metrics"
)

type Server struct {
	addr    string
	metrics *metrics.Metrics
}

func New(addr string, m *metrics.Metrics) *Server {
	if addr == "" {
		addr = "127.0.0.1:8088"
	}
	return &Server{addr: addr, metrics: m}
}

func (s *Server) Run() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.index)
	mux.HandleFunc("/api/stats", s.stats)
	mux.HandleFunc("/metrics", s.prometheus)
	server := &http.Server{Addr: s.addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return server.ListenAndServe()
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	snapshot := s.metrics.Snapshot()
	fmt.Fprintf(w, dashboardHTML, snapshot.Total, snapshot.Blocked, snapshot.CacheHit)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(s.metrics.Snapshot())
}

func (s *Server) prometheus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_ = metrics.WritePrometheus(w, s.metrics.Snapshot())
}

const dashboardHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Holepunch DNS</title>
  <style>
    :root { color-scheme: dark; --bg:#0a0f12; --panel:#111a20; --line:#253540; --text:#edf6fa; --muted:#9db2bf; --accent:#80d0a5; --warn:#f4c96c; }
    body { margin:0; background:var(--bg); color:var(--text); font:14px/1.55 Inter, ui-sans-serif, system-ui, Segoe UI, sans-serif; }
    header { padding:38px clamp(18px,6vw,72px) 24px; border-bottom:1px solid var(--line); background:#10171c; }
    h1 { margin:0 0 8px; font-size:clamp(30px,4vw,52px); letter-spacing:0; }
    p { margin:0; color:var(--muted); max-width:820px; }
    main { padding:28px clamp(18px,6vw,72px); }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; }
    .card { border:1px solid var(--line); border-radius:8px; background:var(--panel); padding:16px; }
    .card strong { display:block; font-size:32px; line-height:1.1; }
    .card span { color:var(--muted); }
    a { color:var(--accent); }
  </style>
</head>
<body>
  <header>
    <h1>Holepunch DNS</h1>
    <p>Local DNS sinkhole dashboard. Use only on networks and devices you own or administer.</p>
  </header>
  <main>
    <section class="grid">
      <div class="card"><strong>%d</strong><span>queries</span></div>
      <div class="card"><strong>%d</strong><span>blocked</span></div>
      <div class="card"><strong>%d</strong><span>cache hits</span></div>
    </section>
    <p style="margin-top:22px"><a href="/api/stats">JSON stats</a> · <a href="/metrics">Prometheus metrics</a></p>
  </main>
</body>
</html>`
