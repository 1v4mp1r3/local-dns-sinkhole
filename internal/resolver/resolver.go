package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/1v4mp1r3/local-dns-sinkhole/internal/cache"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/logstore"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/metrics"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/rules"
	"github.com/miekg/dns"
)

type Config struct {
	Listen           string
	Upstream         string
	BlockMode        string
	SinkholeIPv4     string
	SinkholeIPv6     string
	CacheTTL         time.Duration
	Timeout          time.Duration
	AllowNonLoopback bool
}

type Resolver struct {
	cfg     Config
	matcher *rules.Matcher
	cache   *cache.Cache
	metrics *metrics.Metrics
	log     *logstore.Store
	client  *dns.Client
}

func New(cfg Config, matcher *rules.Matcher, log *logstore.Store, metrics *metrics.Metrics) (*Resolver, error) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:5353"
	}
	if cfg.Upstream == "" {
		cfg.Upstream = "1.1.1.1:53"
	}
	if cfg.BlockMode == "" {
		cfg.BlockMode = "sinkhole"
	}
	if cfg.SinkholeIPv4 == "" {
		cfg.SinkholeIPv4 = "0.0.0.0"
	}
	if cfg.SinkholeIPv6 == "" {
		cfg.SinkholeIPv6 = "::"
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 60 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if err := validateListen(cfg.Listen, cfg.AllowNonLoopback); err != nil {
		return nil, err
	}
	if matcher == nil {
		matcher, _ = rules.New(rules.Config{})
	}
	if metrics == nil {
		metrics = metricsNew()
	}
	return &Resolver{
		cfg:     cfg,
		matcher: matcher,
		cache:   cache.New(),
		metrics: metrics,
		log:     log,
		client:  &dns.Client{Net: "udp", Timeout: cfg.Timeout},
	}, nil
}

func (r *Resolver) Metrics() *metrics.Metrics {
	return r.metrics
}

func (r *Resolver) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	started := time.Now()
	resp := r.handle(w.RemoteAddr().String(), req)
	_ = w.WriteMsg(resp)
	_ = started
}

func (r *Resolver) handle(client string, req *dns.Msg) *dns.Msg {
	started := time.Now()
	if len(req.Question) == 0 {
		msg := new(dns.Msg)
		msg.SetRcode(req, dns.RcodeFormatError)
		r.observe(logstore.Entry{Time: started.UTC(), Client: client, Action: "pass", RCode: dns.RcodeToString[msg.Rcode], DurationMS: time.Since(started).Milliseconds()})
		return msg
	}

	q := req.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	qtype := dns.TypeToString[q.Qtype]
	decision := r.matcher.Decide(name)

	if decision.Action == rules.ActionBlock {
		msg := r.blockResponse(req, q)
		r.observe(logstore.Entry{
			Time:       started.UTC(),
			Client:     client,
			Name:       name,
			Type:       qtype,
			Action:     string(decision.Action),
			Rule:       decision.Rule,
			RCode:      dns.RcodeToString[msg.Rcode],
			DurationMS: time.Since(started).Milliseconds(),
		})
		return msg
	}

	key := cache.Key(q)
	if cached, ok := r.cache.Get(key); ok {
		cached.Id = req.Id
		r.observe(logstore.Entry{
			Time:       started.UTC(),
			Client:     client,
			Name:       name,
			Type:       qtype,
			Action:     string(decision.Action),
			Rule:       decision.Rule,
			RCode:      dns.RcodeToString[cached.Rcode],
			DurationMS: time.Since(started).Milliseconds(),
			CacheHit:   true,
		})
		return cached
	}

	upstreamResp, err := r.forward(req)
	if err != nil {
		msg := new(dns.Msg)
		msg.SetRcode(req, dns.RcodeServerFailure)
		r.observe(logstore.Entry{
			Time:       started.UTC(),
			Client:     client,
			Name:       name,
			Type:       qtype,
			Action:     string(decision.Action),
			Rule:       decision.Rule,
			RCode:      dns.RcodeToString[msg.Rcode],
			DurationMS: time.Since(started).Milliseconds(),
		})
		return msg
	}

	r.cache.Set(key, upstreamResp, cache.MinTTL(upstreamResp, r.cfg.CacheTTL))
	r.observe(logstore.Entry{
		Time:       started.UTC(),
		Client:     client,
		Name:       name,
		Type:       qtype,
		Action:     string(decision.Action),
		Rule:       decision.Rule,
		RCode:      dns.RcodeToString[upstreamResp.Rcode],
		DurationMS: time.Since(started).Milliseconds(),
	})
	return upstreamResp
}

func (r *Resolver) blockResponse(req *dns.Msg, q dns.Question) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetReply(req)
	if r.cfg.BlockMode == "nxdomain" {
		msg.Rcode = dns.RcodeNameError
		return msg
	}

	switch q.Qtype {
	case dns.TypeA:
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: q.Qclass, Ttl: 60},
			A:   net.ParseIP(r.cfg.SinkholeIPv4).To4(),
		})
	case dns.TypeAAAA:
		msg.Answer = append(msg.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: q.Qclass, Ttl: 60},
			AAAA: net.ParseIP(r.cfg.SinkholeIPv6),
		})
	default:
		msg.Rcode = dns.RcodeNameError
	}
	return msg
}

func (r *Resolver) forward(req *dns.Msg) (*dns.Msg, error) {
	query := req.Copy()
	resp, _, err := r.client.Exchange(query, r.cfg.Upstream)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (r *Resolver) observe(entry logstore.Entry) {
	if entry.Type == "" {
		entry.Type = "UNKNOWN"
	}
	if entry.RCode == "" {
		entry.RCode = "NOERROR"
	}
	if entry.Action == "" {
		entry.Action = "pass"
	}
	r.metrics.Observe(entry.Type, entry.Action, entry.RCode, entry.CacheHit)
	_ = r.log.Write(entry)
}

func Run(ctx context.Context, cfg Config, matcher *rules.Matcher, log *logstore.Store, metrics *metrics.Metrics) error {
	resolver, err := New(cfg, matcher, log, metrics)
	if err != nil {
		return err
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", resolver.ServeDNS)
	udp := &dns.Server{Addr: resolver.cfg.Listen, Net: "udp", Handler: mux}
	tcp := &dns.Server{Addr: resolver.cfg.Listen, Net: "tcp", Handler: mux}
	errCh := make(chan error, 2)
	go func() { errCh <- udp.ListenAndServe() }()
	go func() { errCh <- tcp.ListenAndServe() }()

	select {
	case <-ctx.Done():
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = udp.Shutdown()
		}()
		go func() {
			defer wg.Done()
			_ = tcp.Shutdown()
		}()
		wg.Wait()
		return nil
	case err := <-errCh:
		if errors.Is(err, dns.ErrFqdn) {
			return nil
		}
		return err
	}
}

func validateListen(addr string, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("listen host %q is not an IP", host)
	}
	if !allowNonLoopback && !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on non-loopback address %s without --allow-non-loopback", addr)
	}
	return nil
}

func metricsNew() *metrics.Metrics {
	return metrics.New()
}
