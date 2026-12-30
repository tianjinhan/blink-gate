BIN := blink
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet fmt bench check verifiers clean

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
check:
	@unformatted="$$(gofmt -l .)"; if [ -n "$$unformatted" ]; then echo "$$unformatted"; exit 1; fi
	go vet ./...
	go test -race ./...

clean:
	rm -f $(BIN)
