GO ?= go
BINARY ?= holepunch

.PHONY: test build bench rule serve clean

test:
	$(GO) test ./...

build:
	$(GO) build -o bin/$(BINARY) ./cmd/holepunch

bench:
	$(GO) run ./cmd/holepunch bench --rules examples/rules.json --queries examples/queries.txt --iterations 100000

rule:
	$(GO) run ./cmd/holepunch test-rule --rules examples/rules.json ads.example.test

serve:
	$(GO) run ./cmd/holepunch serve --listen 127.0.0.1:5353 --rules examples/rules.json --blocklist examples/blocklist.txt

clean:
	rm -rf bin queries.ndjson
