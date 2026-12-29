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
	"net/http"
	"net/netip"
	"os"
	"os/signal"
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
		policyPath = fs.String("policy", "policy.yaml", "path to the policy file")
		listen     = fs.String("listen", "127.0.0.1:9100", "listen address (defaults to loopback only)")
		logPath    = fs.String("log", "decisions.jsonl", "decision log path; - writes to stdout")
		verbose    = fs.Bool("verbose", false, "echo each decision to stderr")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	p, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	for _, w := range p.Warnings() {
		log.Printf("policy warning: %s", w)
	}
	log.Printf("policy loaded: %d rules, default=%s, mode=%s",
		len(p.Rules), p.Default, p.Mode)

	lg, err := checklog.Open(*logPath)
	if err != nil {
		return err
	}
	defer lg.Close()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           server.Handler(server.Config{Policy: p, Log: lg, Verbose: *verbose}),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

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
