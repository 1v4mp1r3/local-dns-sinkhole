package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/1v4mp1r3/local-dns-sinkhole/internal/dashboard"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/logstore"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/metrics"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/resolver"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/rules"
	"github.com/1v4mp1r3/local-dns-sinkhole/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printHelp()
		return nil
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "test-rule":
		return runTestRule(args[1:])
	case "bench":
		return runBench(args[1:])
	case "version":
		fmt.Printf("holepunch %s commit=%s date=%s\n", version.Version, version.Commit, version.Date)
		return nil
	case "help", "-h", "--help":
		printHelp()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", "127.0.0.1:5353", "DNS listener")
	upstream := fs.String("upstream", "1.1.1.1:53", "upstream DNS server")
	rulesPath := fs.String("rules", "examples/rules.json", "rules JSON path")
	blocklistPath := fs.String("blocklist", "", "plain blocklist path")
	logPath := fs.String("log", "queries.ndjson", "query log path")
	dashboardAddr := fs.String("dashboard", "127.0.0.1:8088", "dashboard listener")
	disableDashboard := fs.Bool("no-dashboard", false, "disable dashboard")
	blockMode := fs.String("block-mode", "sinkhole", "block mode: sinkhole or nxdomain")
	sinkholeIPv4 := fs.String("sinkhole-ipv4", "0.0.0.0", "sinkhole IPv4 answer")
	sinkholeIPv6 := fs.String("sinkhole-ipv6", "::", "sinkhole IPv6 answer")
	cacheTTL := fs.Duration("cache-ttl", 60*time.Second, "fallback cache TTL")
	timeout := fs.Duration("timeout", 3*time.Second, "upstream timeout")
	allowNonLoopback := fs.Bool("allow-non-loopback", false, "allow binding outside loopback")
	if err := fs.Parse(args); err != nil {
		return err
	}

	matcher, err := rules.Load(*rulesPath, *blocklistPath)
	if err != nil {
		return err
	}
	queryLog, err := logstore.New(*logPath)
	if err != nil {
		return err
	}
	defer queryLog.Close()

	m := metrics.New()
	if !*disableDashboard {
		go func() {
			fmt.Printf("dashboard listening on http://%s\n", *dashboardAddr)
			if err := dashboard.New(*dashboardAddr, m).Run(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintln(os.Stderr, "dashboard error:", err)
			}
		}()
	}

	fmt.Println("holepunch local DNS sinkhole")
	fmt.Printf("  dns:      %s\n", *listen)
	fmt.Printf("  upstream: %s\n", *upstream)
	fmt.Printf("  rules:    %s\n", *rulesPath)
	if *blocklistPath != "" {
		fmt.Printf("  blocklist:%s\n", *blocklistPath)
	}
	fmt.Printf("  log:      %s\n", *logPath)
	fmt.Println("  scope:    use only on networks and devices you own or administer")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return resolver.Run(ctx, resolver.Config{
		Listen:           *listen,
		Upstream:         *upstream,
		BlockMode:        *blockMode,
		SinkholeIPv4:     *sinkholeIPv4,
		SinkholeIPv6:     *sinkholeIPv6,
		CacheTTL:         *cacheTTL,
		Timeout:          *timeout,
		AllowNonLoopback: *allowNonLoopback,
	}, matcher, queryLog, m)
}

func runTestRule(args []string) error {
	fs := flag.NewFlagSet("test-rule", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	rulesPath := fs.String("rules", "examples/rules.json", "rules JSON path")
	blocklistPath := fs.String("blocklist", "", "plain blocklist path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("test-rule requires a domain")
	}
	matcher, err := rules.Load(*rulesPath, *blocklistPath)
	if err != nil {
		return err
	}
	decision := matcher.Decide(fs.Arg(0))
	fmt.Printf("%s %s\n", decision.Action, decision.Rule)
	return nil
}

func runBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	rulesPath := fs.String("rules", "examples/rules.json", "rules JSON path")
	queriesPath := fs.String("queries", "examples/queries.txt", "queries file")
	iterations := fs.Int("iterations", 100000, "rule matching iterations")
	if err := fs.Parse(args); err != nil {
		return err
	}
	matcher, err := rules.Load(*rulesPath)
	if err != nil {
		return err
	}
	queries, err := loadQueries(*queriesPath)
	if err != nil {
		return err
	}
	if len(queries) == 0 {
		return fmt.Errorf("queries file is empty")
	}
	started := time.Now()
	blocked := 0
	for i := 0; i < *iterations; i++ {
		if matcher.Decide(queries[i%len(queries)]).Action == rules.ActionBlock {
			blocked++
		}
	}
	elapsed := time.Since(started)
	qps := float64(*iterations) / elapsed.Seconds()
	fmt.Printf("iterations=%d\n", *iterations)
	fmt.Printf("blocked=%d\n", blocked)
	fmt.Printf("elapsed_ms=%.3f\n", float64(elapsed.Microseconds())/1000)
	fmt.Printf("queries_per_second=%.0f\n", qps)
	return nil
}

func loadQueries(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var queries []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		queries = append(queries, line)
	}
	return queries, scanner.Err()
}

func printHelp() {
	fmt.Println(`holepunch - local DNS resolver and sinkhole

Usage:
  holepunch serve     [--listen 127.0.0.1:5353] [--upstream 1.1.1.1:53] [--rules examples/rules.json]
  holepunch test-rule <domain> [--rules examples/rules.json]
  holepunch bench     [--rules examples/rules.json] [--queries examples/queries.txt] [--iterations 100000]
  holepunch version`)
}
