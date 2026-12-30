// Package fetcher downloads official crawler range JSON files and turns them
// into a range-table document that internal/verify can load.
//
// It is shared by the build-time command (`internal/verify/fetch`, used by
// `make verifiers`) and the operator CLI (`blink verifiers -update`) so both use
// the same provider list, parsing rules and failure policy.
package fetcher

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tianjinhan/blink-gate/internal/verify"
)

// Source is one official range file to download.
type Source struct {
	Name string
	URL  string
}

// DefaultSources lists the providers whose official JSON files are fetched by
// default. Order does not affect the output (providers are stored by name).
func DefaultSources() []Source {
	return []Source{
		{"googlebot", "https://developers.google.com/static/search/apis/ipranges/googlebot.json"},
		{"google-special", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json"},
		{"google-user", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json"},
		{"bingbot", "https://www.bing.com/toolbox/bingbot.json"},
		{"gptbot", "https://openai.com/gptbot.json"},
		{"oai-searchbot", "https://openai.com/searchbot.json"},
		{"chatgpt-user", "https://openai.com/chatgpt-user.json"},
		{"applebot", "https://search.developer.apple.com/applebot.json"},
		{"duckduckbot", "https://duckduckgo.com/duckduckbot.json"},
	}
}

// Provider is one crawler's range entry in the output document.
type Provider struct {
	Source   string   `json:"source"`
	Fetched  string   `json:"fetched"`
	Prefixes []string `json:"prefixes"`
}

// Document is the JSON document written to disk (or stdout).
type Document struct {
	Generated string              `json:"generated"`
	Providers map[string]Provider `json:"providers"`
}

// CountRanges returns the total number of prefixes across all providers.
func CountRanges(doc Document) int {
	n := 0
	for _, p := range doc.Providers {
		n += len(p.Prefixes)
	}
	return n
}

// Update fetches every source and returns the JSON document to write. A
// provider is fetched concurrently (at most 4 in flight) and retried up to 3
// times with backoff.
//
// Failure policy: if any provider fails and allowMissing is false, Update
// returns a non-nil error and nil data so callers cannot write a partial table
// by accident. It never returns an empty table, and it round-trips the output
// through verify.Parse before returning so a file produced here is guaranteed
// to load in `blink serve -verifiers`.
func Update(ctx context.Context, client *http.Client, sources []Source, allowMissing bool, logw io.Writer) ([]byte, Document, error) {
	now := time.Now().UTC()
	day := now.Format("2006-01-02")
	doc := Document{Generated: day, Providers: map[string]Provider{}}

	type outcome struct {
		prefixes []string
		err      error
	}
	outcomes := make([]outcome, len(sources))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(i int, src Source) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			prefixes, err := fetch(ctx, client, src.URL)
			outcomes[i] = outcome{prefixes: prefixes, err: err}
		}(i, src)
	}
	wg.Wait()

	failed := 0
	for i, src := range sources {
		o := outcomes[i]
		if o.err != nil {
			failed++
			if logw != nil {
				fmt.Fprintf(logw, "%-14s FAILED  %v\n", src.Name, o.err)
			}
			continue
		}
		doc.Providers[src.Name] = Provider{Source: src.URL, Fetched: day, Prefixes: o.prefixes}
		if logw != nil {
			fmt.Fprintf(logw, "%-14s %4d ranges\n", src.Name, len(o.prefixes))
		}
	}

	if failed > 0 && !allowMissing {
		return nil, Document{}, fmt.Errorf("%d provider(s) could not be fetched; nothing written (pass -allow-missing to write only the providers that answered, and make sure `blink serve` refuses a table missing a provider your policy references)", failed)
	}
	if len(doc.Providers) == 0 {
		return nil, Document{}, fmt.Errorf("no providers fetched; nothing written")
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, Document{}, fmt.Errorf("encoding range table: %w", err)
	}
	data = append(data, '\n')
	if _, err := verify.Parse(data); err != nil {
		return nil, Document{}, fmt.Errorf("self-check failed, refusing to write range table: %w", err)
	}
	return data, doc, nil
}

// WriteFile atomically replaces path with data. A temporary file in the target
// directory is fully written and closed before os.Rename, so a concurrent
// reader polling the path (for example `blink serve -verifiers ...`) never sees
// a half-written file.
func WriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("preparing %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".verifiers-*.json")
	if err != nil {
		return fmt.Errorf("creating temporary file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeded

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replacing %s: %w", path, err)
	}
	return nil
}

type published struct {
	Prefixes []struct {
		IPv4 string `json:"ipv4Prefix"`
		IPv6 string `json:"ipv6Prefix"`
	} `json:"prefixes"`
}

func fetch(ctx context.Context, client *http.Client, url string) ([]string, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(attempt) * 2 * time.Second)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			}
		}
		prefixes, retryable, err := fetchOnce(ctx, client, url)
		if err == nil {
			return prefixes, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
	}
	return nil, lastErr
}

func fetchOnce(ctx context.Context, client *http.Client, url string) (prefixes []string, retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	// A plain client, named so a provider can tell who is asking.
	req.Header.Set("User-Agent", "blink-gate verifiers (+https://github.com/tianjinhan/blink-gate)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, ctx.Err() == nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, ctx.Err() == nil, err
	}
	if resp.StatusCode != http.StatusOK {
		// 4xx (other than 429) will not change on retry within a second or two.
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, retry, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	prefixes, err = parse(body)
	if err != nil {
		return nil, false, err
	}
	return prefixes, true, nil
}

func parse(body []byte) ([]string, error) {
	var pub published
	if err := json.Unmarshal(body, &pub); err != nil {
		return nil, fmt.Errorf("parsing: %w", err)
	}
	seen := make(map[string]bool, len(pub.Prefixes))
	out := make([]string, 0, len(pub.Prefixes))
	for _, p := range pub.Prefixes {
		raw := p.IPv4
		if raw == "" {
			raw = p.IPv6
		}
		if raw == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("%q: %w", raw, err)
		}
		text := prefix.Masked().String()
		if seen[text] {
			continue
		}
		seen[text] = true
		out = append(out, text)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no prefixes in the response")
	}
	sort.Strings(out)
	return out, nil
}
