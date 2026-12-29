// Command fetch rebuilds the official crawler range table.
//
//	go run ./internal/verify/fetch -o internal/verify/data/verifiers.json
//
// Only machine-readable files published by the provider itself are used. A
// provider that stops answering stops the run rather than silently dropping out
// of the table, because a provider missing from the table turns every `verified`
// rule for it into a rule that can never match.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type source struct {
	name string
	url  string
}

var sources = []source{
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

// The published files share one shape: a creation time and a list of prefixes.
type published struct {
	CreationTime string `json:"creationTime"`
	Prefixes     []struct {
		IPv4 string `json:"ipv4Prefix"`
		IPv6 string `json:"ipv6Prefix"`
	} `json:"prefixes"`
}

type provider struct {
	Source   string   `json:"source"`
	Fetched  string   `json:"fetched"`
	Prefixes []string `json:"prefixes"`
}

type document struct {
	Generated string              `json:"generated"`
	Providers map[string]provider `json:"providers"`
}

func main() {
	out := flag.String("o", "internal/verify/data/verifiers.json", "where to write the table")
	allowMissing := flag.Bool("allow-missing", false, "keep going when a provider cannot be fetched")
	timeout := flag.Duration("timeout", 30*time.Second, "per-request timeout")
	flag.Parse()

	client := &http.Client{Timeout: *timeout}
	doc := document{
		Generated: time.Now().UTC().Format("2006-01-02"),
		Providers: map[string]provider{},
	}

	failed := 0
	for _, src := range sources {
		prefixes, err := fetch(client, src.url)
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "%-14s FAILED  %v\n", src.name, err)
			continue
		}
		doc.Providers[src.name] = provider{
			Source:   src.url,
			Fetched:  time.Now().UTC().Format("2006-01-02"),
			Prefixes: prefixes,
		}
		fmt.Fprintf(os.Stderr, "%-14s %4d ranges\n", src.name, len(prefixes))
	}

	if failed > 0 && !*allowMissing {
		fmt.Fprintf(os.Stderr, "\n%d provider(s) could not be fetched; nothing written.\n", failed)
		os.Exit(1)
	}
	if len(doc.Providers) == 0 {
		fmt.Fprintln(os.Stderr, "no providers fetched; nothing written.")
		os.Exit(1)
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "encoding: %v\n", err)
		os.Exit(1)
	}
	data = append(data, '\n')

	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "preparing %s: %v\n", *out, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "writing %s: %v\n", *out, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "\nwrote %s: %d providers, %d ranges\n", *out, len(doc.Providers), countRanges(doc))
}

func fetch(client *http.Client, url string) ([]string, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
		}
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		// A plain client, named so a provider can tell who is asking.
		req.Header.Set("User-Agent", "blink-gate verifiers (+https://github.com/tianjinhan/blink-gate)")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		prefixes, err := parse(body)
		if err != nil {
			lastErr = err
			continue
		}
		return prefixes, nil
	}
	return nil, lastErr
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

func countRanges(doc document) int {
	n := 0
	for _, p := range doc.Providers {
		n += len(p.Prefixes)
	}
	return n
}
