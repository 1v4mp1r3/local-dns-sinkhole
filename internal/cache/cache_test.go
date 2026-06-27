package cache

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCacheSetGetAndExpire(t *testing.T) {
	c := New()
	msg := new(dns.Msg)
	msg.SetReply(&dns.Msg{Question: []dns.Question{{Name: "example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}})
	key := "example"
	c.Set(key, msg, 20*time.Millisecond)
	if _, ok := c.Get(key); !ok {
		t.Fatal("expected cache hit")
	}
	time.Sleep(30 * time.Millisecond)
	if _, ok := c.Get(key); ok {
		t.Fatal("expected cache entry to expire")
	}
}

func TestMinTTL(t *testing.T) {
	msg := new(dns.Msg)
	msg.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 15}},
	}
	if got := MinTTL(msg, time.Minute); got != 15*time.Second {
		t.Fatalf("MinTTL = %s, want 15s", got)
	}
}
