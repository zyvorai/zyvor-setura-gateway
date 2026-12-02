VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/zyvorai/zyvor-setura-gateway/internal/setura.Version=$(VERSION)
PLATFORMS := darwin/arm64 darwin/amd64 linux/amd64 linux/arm64

.PHONY: build test test-ipv6 e2e vet cover dist package social man compat sbom clean
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/setura ./cmd/setura

test:
	go test -race -count=1 ./...
	sh scripts/test-install.sh

# The IPv6 and dual-stack L4 tests, failing instead of skipping when the host cannot run them.
test-ipv6:
	SETURA_REQUIRE_IPV6=1 go test -race -count=1 -v -run 'IPv6|DualStack' ./internal/gateway > ipv6.out; rc=$$?; cat ipv6.out; \
	  if grep -q -e '--- SKIP' ipv6.out; then rc=1; fi; rm -f ipv6.out; exit $$rc

# End-to-end feature test with real binaries and real traffic on 127.0.0.1 (not part of `make test`).
# Pass checks with E2E_ARGS, for example: make e2e E2E_ARGS="--only doctor".
e2e: build
	SETURA=bin/setura bash scripts/e2e-features.sh $(E2E_ARGS)

vet:
	go vet ./... && test -z "$$(gofmt -l .)"

cover:
	go test -coverprofile=coverage.txt ./... && go tool cover -func=coverage.txt | tail -1

# Cross-compiled release archives with checksums.
dist: man
	rm -rf dist && mkdir -p dist
	@for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; name=setura_$(VERSION)_$${os}_$${arch}; \
	  mkdir -p dist/$$name && \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$$name/setura ./cmd/setura && \
	  cp LICENSE NOTICE README.md dist/$$name/ && \
	  mkdir -p dist/$$name/man && cp man/setura.1 dist/$$name/man/ && \
	  tar -C dist -czf dist/$$name.tar.gz $$name && rm -rf dist/$$name; \
	done
	cd dist && shasum -a 256 *.tar.gz > checksums.txt

# .deb and .rpm plus per-archive SBOMs from dist/ (run `make dist` first).
package:
	sh scripts/package.sh $(VERSION)
	sh scripts/sbom-dist.sh dist

# Regenerate the roff manual page from the command list.
man:
	mkdir -p man && go run ./cmd/setura man > man/setura.1

# Regenerate the Envoy Gateway compatibility table from the translator's table.
compat:
	go run ./cmd/setura migrate convert --from envoy-gateway --compat-report --format markdown > docs/envoy-gateway-compat.md

# Simple JSON module/build inventory of the built binary (no external tools).
sbom: build
	sh scripts/sbom.sh bin/setura > bin/sbom.json

# Re-render the PNG social images from their SVG sources (needs rsvg-convert).
social:
	sh scripts/render-social.sh

clean:
	rm -rf bin dist coverage.txt
