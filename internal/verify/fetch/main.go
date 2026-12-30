// Command fetch rebuilds the official crawler range table bundled into the binary.
//
//	go run ./internal/verify/fetch -o internal/verify/data/verifiers.json
//
// Only machine-readable files published by the provider itself are used. A
// provider that stops answering stops the run rather than silently dropping out
// of the table, because a provider missing from the table turns every `verified`
// rule for it into a rule that can never match. For refreshing an external table
// file on a running server, prefer `blink verifiers -update -o <file>` paired
// with `serve -verifiers <file>` so `blink` binary upgrades are not needed.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/tianjinhan/blink-gate/internal/verify/fetcher"
)

func main() {
	out := flag.String("o", "internal/verify/data/verifiers.json", "where to write the table")
	allowMissing := flag.Bool("allow-missing", false, "keep going when a provider cannot be fetched")
	timeout := flag.Duration("timeout", 30*time.Second, "per-request timeout")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), max(5*(*timeout), 2*time.Minute))
	defer cancel()

	client := &http.Client{Timeout: *timeout}
	data, doc, err := fetcher.Update(ctx, client, fetcher.DefaultSources(), *allowMissing, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := fetcher.WriteFile(*out, data); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "\nwrote %s: %d providers, %d ranges\n", *out, len(doc.Providers), fetcher.CountRanges(doc))
}
