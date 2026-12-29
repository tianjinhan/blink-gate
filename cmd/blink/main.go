// blink is the gate in front of nginx.
//
// It answers one question per request: let it in, send it to a challenge, or
// refuse it. The answer comes from policy.yaml, matched rule by rule in order.
//
// Usage:
//
//	blink serve -policy policy.yaml -listen 127.0.0.1:9100 -log /var/log/blink/decisions.jsonl
//	blink check -policy policy.yaml -ip 20.1.2.3 -ua GPTBot/1.1 -path /novel/1
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/server"
)

// version is injected at build time: -ldflags "-X main.version=v0.1.0"
var version = "0.1.0-dev"

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "check":
		err = cmdCheck(os.Args[2:])
	case "version":
		fmt.Printf("blink-gate %s\n", version)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`blink-gate — a policy-based gate in front of nginx

Subcommands:
  serve     start the service: /check and /healthz
  check     decide one request and print the result, without starting the service
  version   print the version

Examples:
  blink serve -policy policy.yaml -listen 127.0.0.1:9100 -log decisions.jsonl
  blink check -policy policy.yaml -ip 20.1.2.3 -ua "GPTBot/1.1" -path /novel/1
`)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var (
		policyPath     = fs.String("policy", "policy.yaml", "path to the policy file")
		listen         = fs.String("listen", "127.0.0.1:9100", "listen address (defaults to loopback only)")
		logPath        = fs.String("log", "decisions.jsonl", "decision log path; - writes to stdout")
		trustedProxies = fs.String("trusted-proxies", "127.0.0.0/8,::1/128",
			"comma-separated addresses/CIDRs whose X-Real-IP and X-Forwarded-For are believed; none trusts no peer")
		verbose = fs.Bool("verbose", false, "echo each decision to stderr")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	trusted, err := parseTrusted(*trustedProxies)
	if err != nil {
		return err
	}

	p, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	for _, w := range p.Warnings() {
		log.Printf("policy warning: %s", w)
	}
	log.Printf("policy loaded: %d rules, default=%s, mode=%s, sha256=%s",
		len(p.Rules), p.Default, p.Mode, p.ShortHash())
	if len(trusted) == 0 {
		log.Printf("trusted proxies: none; no forwarded header is believed, every request is judged by the address that connected")
	} else {
		log.Printf("trusted proxies: %s; forwarded headers from anyone else are ignored", describePrefixes(trusted))
	}

	if exposed(*listen) {
		log.Printf("WARNING: listening on %s is not loopback; anyone who can reach this port can claim any address in X-Real-IP. Bind 127.0.0.1 and let nginx call it.", *listen)
	}

	lg, err := checklog.Open(*logPath)
	if err != nil {
		return err
	}
	defer lg.Close()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           server.Handler(server.Config{Policy: p, Log: lg, TrustedProxies: trusted, Verbose: *verbose}),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		// nginx forwards the visitor's UA and URI as headers, so the limit has
		// to leave room for two of them; it still bounds what one connection can
		// make this process allocate.
		MaxHeaderBytes: 32 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Say out loud when the log is losing entries, otherwise a full queue is
	// invisible until the numbers stop making sense.
	go reportLogHealth(ctx, lg)

	go func() {
		log.Printf("listening on %s", *listen)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server stopped with error: %v", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Printf("shutdown signal received, closing")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	return nil
}

// reportLogHealth prints a line only when a counter moved, so a healthy log
// stays quiet.
func reportLogHealth(ctx context.Context, lg *checklog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var lastDropped, lastErrors uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if d := lg.Dropped(); d != lastDropped {
				log.Printf("decision log: %d entries dropped so far (queue full, disk too slow)", d)
				lastDropped = d
			}
			if e := lg.WriteErrors(); e != lastErrors {
				log.Printf("decision log: %d write errors so far", e)
				lastErrors = e
			}
		}
	}
}

// parseTrusted turns the flag value into prefixes. "none" or an empty value
// trusts no peer, so every request is judged by the address that connected.
func parseTrusted(s string) ([]netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "none") {
		return nil, nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := parsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy %q: %w", part, err)
		}
		out = append(out, p)
	}
	return out, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()), nil
}

func describePrefixes(ps []netip.Prefix) string {
	if len(ps) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(ps))
	for _, p := range ps {
		parts = append(parts, p.String())
	}
	return strings.Join(parts, ",")
}

// exposed reports whether the listen address can be reached from outside this
// host, which turns X-Real-IP into something a stranger can write.
func exposed(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return true
	}
	if host == "" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return true // a hostname or an interface name: assume it is reachable
	}
	return !addr.IsLoopback()
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	var (
		policyPath = fs.String("policy", "policy.yaml", "path to the policy file")
		ipStr      = fs.String("ip", "", "client address")
		ua         = fs.String("ua", "", "User-Agent")
		path       = fs.String("path", "/", "request path")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	p, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	for _, w := range p.Warnings() {
		fmt.Fprintf(os.Stderr, "policy warning: %s\n", w)
	}

	req := policy.Request{UA: *ua, Path: *path}
	if *ipStr != "" {
		addr, err := netip.ParseAddr(*ipStr)
		if err != nil {
			return fmt.Errorf("invalid address: %w", err)
		}
		req.IP = addr.Unmap()
	}

	v := p.Decide(req)
	fmt.Printf("verdict=%s rule=%s mode=%s\n", v.Action, v.Rule, p.Mode)
	if v.Note != "" {
		fmt.Printf("note=%s\n", v.Note)
	}
	return nil
}
