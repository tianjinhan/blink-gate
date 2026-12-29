BIN := blink

.PHONY: build test vet fmt check clean

build:
	go build -o $(BIN) ./cmd/blink

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

# what CI runs
check:
	@unformatted="$$(gofmt -l .)"; if [ -n "$$unformatted" ]; then echo "$$unformatted"; exit 1; fi
	go vet ./...
	go test -race ./...

clean:
	rm -f $(BIN)
