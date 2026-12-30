BIN := blink
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet fmt bench check lint vuln verifiers clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/blink

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

bench:
	go test -run '^$$' -bench . -benchmem -benchtime=2s ./internal/...

# refresh the official crawler ranges compiled into the binary
verifiers:
	go run ./internal/verify/fetch -o internal/verify/data/verifiers.json

# what CI runs
check: lint
	go test -race ./...

lint:
	@unformatted="$$(gofmt -l .)"; if [ -n "$$unformatted" ]; then echo "$$unformatted"; exit 1; fi
	go vet ./...
	@command -v staticcheck >/dev/null 2>&1 || { \
		echo "staticcheck not found; install it with:"; \
		echo "  go install honnef.co/go/tools/cmd/staticcheck@v0.8.2"; \
		exit 1; \
	}
	staticcheck ./...

# needs network access to the Go vulnerability database; run weekly and on main
vuln:
	govulncheck ./...

clean:
	rm -f $(BIN)
