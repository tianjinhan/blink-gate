BIN := blink

.PHONY: build test vet fmt check verifiers clean

build:
	go build -o $(BIN) ./cmd/blink

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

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
