package resolver

import (
	"net"
	"testing"
	"time"

	"github.com/1v4mp1r3/local-dns-sinkhole/internal/logstore"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/metrics"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/rules"
	"github.com/miekg/dns"
)

func TestResolverBlocksAndForwards(t *testing.T) {
	upstreamAddr, shutdown := startFakeUpstream(t)
	defer shutdown()

	matcher, err := rules.New(rules.Config{BlockExact: []string{"ads.example.test"}})
	if err != nil {
		t.Fatalf("rules.New returned error: %v", err)
	}
	resolver, err := New(Config{Upstream: upstreamAddr, CacheTTL: time.Minute}, matcher, nil, metrics.New())
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	blockReq := new(dns.Msg)
	blockReq.SetQuestion("ads.example.test.", dns.TypeA)
	blockResp := resolver.handle("127.0.0.1:12345", blockReq)
	if len(blockResp.Answer) != 1 {
		t.Fatalf("blocked response answers = %d, want 1", len(blockResp.Answer))
	}
	if got := blockResp.Answer[0].(*dns.A).A.String(); got != "0.0.0.0" {
		t.Fatalf("sinkhole A = %s, want 0.0.0.0", got)
	}

	passReq := new(dns.Msg)
	passReq.SetQuestion("ok.example.test.", dns.TypeA)
	passResp := resolver.handle("127.0.0.1:12345", passReq)
	if len(passResp.Answer) != 1 {
		t.Fatalf("forwarded answers = %d, want 1", len(passResp.Answer))
	}
	if got := passResp.Answer[0].(*dns.A).A.String(); got != "192.0.2.10" {
		t.Fatalf("upstream A = %s, want 192.0.2.10", got)
	}

	cachedResp := resolver.handle("127.0.0.1:12345", passReq)
	if cachedResp.Rcode != dns.RcodeSuccess {
		t.Fatalf("cached rcode = %d", cachedResp.Rcode)
	}
	if resolver.Metrics().Snapshot().CacheHit != 1 {
		t.Fatalf("expected one cache hit")
	}
}

func TestValidateListenRejectsNonLoopback(t *testing.T) {
	if err := validateListen("0.0.0.0:5353", false); err == nil {
		t.Fatal("expected non-loopback bind to be rejected")
	}
	if err := validateListen("127.0.0.1:5353", false); err != nil {
		t.Fatalf("loopback bind should pass: %v", err)
	}
}

func startFakeUpstream(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket returned error: %v", err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		if len(r.Question) > 0 {
			q := r.Question[0]
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   net.ParseIP("192.0.2.10").To4(),
			})
		}
		_ = w.WriteMsg(msg)
	})
	server := &dns.Server{PacketConn: pc, Handler: mux}
	go func() {
		_ = server.ActivateAndServe()
	}()
	return pc.LocalAddr().String(), func() {
		_ = server.Shutdown()
		_ = pc.Close()
	}
}

var _ = logstore.Entry{}
