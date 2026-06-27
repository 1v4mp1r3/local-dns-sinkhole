package cache

import (
	"sync"
	"time"

	"github.com/miekg/dns"
)

type Entry struct {
	msg       *dns.Msg
	expiresAt time.Time
}

type Cache struct {
	mu      sync.RWMutex
	entries map[string]Entry
}

func New() *Cache {
	return &Cache{entries: make(map[string]Entry)}
}

func Key(question dns.Question) string {
	return dns.Fqdn(question.Name) + "|" + dns.TypeToString[question.Qtype] + "|" + dns.ClassToString[question.Qclass]
}

func (c *Cache) Get(key string) (*dns.Msg, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if time.Now().After(entry.expiresAt) {
		c.mu.Lock()
		delete(c.entries, key)
		c.mu.Unlock()
		return nil, false
	}
	return entry.msg.Copy(), true
}

func (c *Cache) Set(key string, msg *dns.Msg, ttl time.Duration) {
	if ttl <= 0 || msg == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = Entry{msg: msg.Copy(), expiresAt: time.Now().Add(ttl)}
}

func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

func MinTTL(msg *dns.Msg, fallback time.Duration) time.Duration {
	min := uint32(0)
	for _, rr := range append(append([]dns.RR{}, msg.Answer...), msg.Ns...) {
		ttl := rr.Header().Ttl
		if ttl == 0 {
			continue
		}
		if min == 0 || ttl < min {
			min = ttl
		}
	}
	if min == 0 {
		return fallback
	}
	return time.Duration(min) * time.Second
}
