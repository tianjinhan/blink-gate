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
	"text/tabwriter"
	"time"

	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/rdns"
	"github.com/tianjinhan/blink-gate/internal/report"
	"github.com/tianjinhan/blink-gate/internal/server"
	"github.com/tianjinhan/blink-gate/internal/verify"
)

// version is injected at build time: -ldflags "-X main.version=v0.1.0"
var version = "0.3.0-dev"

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
	case "report":
		err = cmdReport(os.Args[2:])
	case "verifiers":
		err = cmdVerifiers(os.Args[2:])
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
  report    summarise a decision log: what would have happened, and to whom
  verifiers list providers usable in verified rules (range table and reverse DNS)
  version   print the version

Examples:
  blink serve -policy policy.yaml -listen 127.0.0.1:9100 -log decisions.jsonl
  blink check -policy policy.yaml -ip 20.1.2.3 -ua "GPTBot/1.1" -path /novel/1
  blink report decisions.jsonl
  blink verifiers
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
		verifiersPath = fs.String("verifiers", "",
			"range table for `verified` conditions; empty uses the snapshot compiled into the binary")
		rdnsTTL    = fs.Duration("rdns-ttl", 12*time.Hour, "how long a confirmed reverse-DNS check is cached")
		rdnsNegTTL = fs.Duration("rdns-negative-ttl", time.Hour, "how long a non-matching reverse-DNS answer is cached")
		verbose    = fs.Bool("verbose", false, "echo each decision to stderr")
		anyPath    = fs.Bool("any-path", false,
			"treat every path except /healthz and /metrics as a check, for proxies that append the original path (Traefik, Envoy)")
		chalEnabled  = fs.Bool("challenge", false, "serve the built-in challenge page on /challenge and accept its pass cookies")
		chalKey      = fs.String("challenge-key", "", "HMAC signing key (32+ bytes, base64 or hex); prefer -challenge-key-file or BLINK_CHALLENGE_KEY so it stays out of process listings")
		chalKeyFile  = fs.String("challenge-key-file", "", "file containing the HMAC signing key, or several lines (first line signs, the rest still verify old tickets/cookies for smooth rotation)")
		chalBits     = fs.Int("challenge-bits", 19, "proof-of-work difficulty in leading zero bits (default 19)")
		chalMobileB  = fs.Int("challenge-bits-mobile", 16, "difficulty for mobile browsers (0 = use -challenge-bits for everyone)")
		cookieBind   = fs.String("cookie-bind", "ip", "what a pass cookie binds to: ip (/24 for IPv4, /48 for IPv6), ip+ua, or none")
		cookieName   = fs.String("cookie-name", "blink_pass", "name of the pass cookie")
		cookieSecure = fs.String("cookie-secure", "auto", "Secure flag on the pass cookie: auto (HTTPS requests only), always, or never")
		chalTTL      = fs.Duration("challenge-ttl", 24*time.Hour, "lifetime of a proof-of-work pass cookie")
		chalQuizTTL  = fs.Duration("challenge-quiz-ttl", 2*time.Hour, "lifetime of a quiz pass cookie (shorter because answers can be guessed)")
		chalTktTTL   = fs.Duration("challenge-ticket-ttl", 90*time.Second, "lifetime of a challenge ticket")
		chalTheme    = fs.String("challenge-theme", "capybara", "built-in page theme: capybara or clean")
		chalSite     = fs.String("challenge-site-name", "", "site name printed on the challenge page (default: the request's Host)")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	trusted, err := parseTrusted(*trustedProxies)
	if err != nil {
		return err
	}

	set := verify.Default()
	if *verifiersPath != "" {
		if set, err = verify.Load(*verifiersPath); err != nil {
			return fmt.Errorf("%s: %w", *verifiersPath, err)
		}
	}

	p, err := policy.LoadWith(*policyPath, set)
	if err != nil {
		return err
	}
	rdCache := rdns.New(rdns.Config{PositiveTTL: *rdnsTTL, NegativeTTL: *rdnsNegTTL})
	defer rdCache.Close()
	p.UseRDNS(rdCache)
	logPolicy(p, *policyPath)
	log.Printf("reverse DNS providers: %s; positive TTL %s, negative TTL %s (a new address is answered from cache before its first lookup finishes)",
		strings.Join(rdns.ProviderNames(), ", "), *rdnsTTL, *rdnsNegTTL)
	if len(trusted) == 0 {
		log.Printf("trusted proxies: none; no forwarded header is believed, every request is judged by the address that connected")
	} else {
		log.Printf("trusted proxies: %s; forwarded headers from anyone else are ignored", describePrefixes(trusted))
	}

	if *anyPath {
		log.Printf("any-path mode: every path except /healthz and /metrics is checked; a leading /check is stripped before path rules see it")
	} else {
		log.Printf("path mode: only /check is answered; point the proxy at /check, or use -any-path when it appends the original path")
	}

	if exposed(*listen) {
		log.Printf("WARNING: listening on %s is not loopback; anyone who can reach this port can claim any address in X-Real-IP. Bind 127.0.0.1 and let nginx call it.", *listen)
	}

	lg, err := checklog.Open(*logPath)
	if err != nil {
		return err
	}
	defer lg.Close()

	store := policy.NewStore(p)
	reg := metrics.New()
	reg.SetPolicy(len(p.Rules), string(p.Mode))
	reg.LogStats = func() (dropped, writeErrors uint64) {
		return lg.Dropped(), lg.WriteErrors()
	}
	reg.RdnsStats = rdCache.Stats

	var chalHandler *challenge.Handler
	if *chalEnabled {
		kr, err := loadChallengeKeys(*chalKey, *chalKeyFile)
		if err != nil {
			return err
		}
		chalHandler, err = challenge.New(challenge.Config{
			Keys:          kr,
			Bits:          *chalBits,
			MobileBits:    *chalMobileB,
			TicketTTL:     *chalTktTTL,
			CookieTTL:     *chalTTL,
			QuizCookieTTL: *chalQuizTTL,
			CookieBind:    *cookieBind,
			CookieName:    *cookieName,
			CookieSecure:  *cookieSecure,
			Theme:         *chalTheme,
			SiteName:      *chalSite,
			ClientIP:      func(r *http.Request) netip.Addr { return server.ClientIP(r, trusted) },
			IsHTTPS: func(r *http.Request) bool {
				proto := r.Header.Get("X-Forwarded-Proto")
				return isTrustedAddr(r, trusted) && proto == "https"
			},
			Log:     lg,
			OnEvent: reg.ObserveChallenge,
		})
		if err != nil {
			return err
		}
		usesChallenge := policyUsesChallenge(p)
		mobileLabel := fmt.Sprintf("%d", *chalMobileB)
		if *chalMobileB == 0 {
			mobileLabel = fmt.Sprintf("%d (no mobile override)", *chalBits)
		}
		log.Printf("built-in challenge enabled on /challenge: bits=%d mobile=%s cookie-bind=%s cookie=%q ttl=%s theme=%s (policy rules mentioning verified: [challenge]: %t)",
			*chalBits, mobileLabel, *cookieBind, *cookieName, chalTTL.String(), *chalTheme, usesChallenge)
		if !usesChallenge {
			log.Printf("note: no rule in %s mentions verified: [challenge]; challenge cookies will only pass once a rule matches them", *policyPath)
		}
	}

	srv := &http.Server{
		Addr: *listen,
		Handler: server.Handler(server.Config{
			Policy:         store,
			Log:            lg,
			TrustedProxies: trusted,
			Metrics:        reg,
			Verbose:        *verbose,
			AnyPath:        *anyPath,
			Challenge:      chalHandler,
		}),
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

	// SIGHUP reloads the policy; a bad file keeps the old one running.
	go reloadOnSignal(ctx, *policyPath, set, rdCache, store, reg)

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

func logPolicy(p *policy.Policy, path string) {
	for _, w := range p.Warnings() {
		log.Printf("policy warning: %s", w)
	}
	log.Printf("policy loaded: %s — %d rules, default=%s, mode=%s, enforce_ratio=%v, sha256=%s",
		path, len(p.Rules), p.Default, p.Mode, p.EnforceRatio, p.ShortHash())
	log.Printf("range table: %d providers (%s), snapshot %s",
		len(p.Verifiers().Providers()), strings.Join(p.Verifiers().Providers(), ", "),
		p.Verifiers().Generated().Format("2006-01-02"))
}

// reloadOnSignal replaces the policy on SIGHUP. Nothing is swapped unless the
// new file parses: a typo reloads into the old policy, not into an outage.
func reloadOnSignal(ctx context.Context, path string, set *verify.Set, rdCache *rdns.Cache, store *policy.Store, reg *metrics.Registry) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			// Re-read the current set rather than the startup snapshot: `blink verifiers`
			// hot-reloads may have replaced it while the process was running.
			cur := set
			if inForce := store.Get(); inForce != nil && inForce.Verifiers() != nil {
				cur = inForce.Verifiers()
			}
			next, err := policy.LoadWith(path, cur)
			if err != nil {
				reg.ReloadFailed()
				log.Printf("reload refused, the policy in force is unchanged: %v", err)
				continue
			}
			next.UseRDNS(rdCache)
			store.Set(next)
			reg.ReloadOK()
			reg.SetPolicy(len(next.Rules), string(next.Mode))
			logPolicy(next, path)
			log.Printf("reloaded")
		}
	}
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
		host       = fs.String("host", "", "Host header the visitor asked for (for match.host rules)")
		pass       = fs.String("pass", "", "simulate a valid challenge cookie earned by this method: pow or quiz (for verified: [challenge] rules)")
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

	req := policy.Request{UA: *ua, Path: *path, Host: *host}
	if *pass != "" {
		if *pass != "pow" && *pass != "quiz" {
			return fmt.Errorf("-pass must be pow or quiz, got %q", *pass)
		}
		req.Passed = append(req.Passed, "challenge")
	}
	if *ipStr != "" {
		addr, err := netip.ParseAddr(*ipStr)
		if err != nil {
			return fmt.Errorf("invalid address: %w", err)
		}
		req.IP = addr.Unmap()
	}

	// A one-shot check cannot wait for background lookups: verify the rDNS
	// providers this policy uses synchronously, once, before deciding.
	if names := p.RDNSProviders(); len(names) > 0 {
		if !req.IP.IsValid() {
			fmt.Fprintln(os.Stderr, "note: DNS-verified providers need -ip to be checked")
		} else {
			rdCache := rdns.New(rdns.Config{})
			defer rdCache.Close()
			p.UseRDNS(rdCache)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			for _, name := range names {
				rdCache.Verify(ctx, name, req.IP)
			}
			cancel()
		}
	}

	v := p.Decide(req)
	fmt.Printf("verdict=%s rule=%s mode=%s\n", v.Action, v.Rule, p.Mode)
	if v.Note != "" {
		fmt.Printf("note=%s\n", v.Note)
	}
	return nil
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	logPath := fs.String("log", "decisions.jsonl", "decision log to read; - reads stdin")
	top := fs.Int("top", 8, "rows kept in each ranking")
	explain := fs.String("explain", "", "print the timeline for one IP address instead of the site-wide report")
	exLimit := fs.Int("explain-limit", 300, "maximum timeline rows printed by -explain (the newest are kept)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		*logPath = fs.Arg(0)
	}
	return report.Run(os.Stdout, *logPath, report.Options{Top: *top, ExplainIP: *explain, ExplainLimit: *exLimit})
}

func cmdVerifiers(args []string) error {
	fs := flag.NewFlagSet("verifiers", flag.ContinueOnError)
	path := fs.String("verifiers", "", "range table to read instead of the compiled-in snapshot")
	if err := fs.Parse(args); err != nil {
		return err
	}

	set := verify.Default()
	if *path != "" {
		var err error
		if set, err = verify.Load(*path); err != nil {
			return fmt.Errorf("%s: %w", *path, err)
		}
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "snapshot\t%s\n", set.Generated().Format("2006-01-02"))
	fmt.Fprintf(tw, "providers\t%d\n\n", len(set.Providers()))
	fmt.Fprintf(tw, "provider\tranges\n")
	for _, name := range set.Providers() {
		fmt.Fprintf(tw, "%s\t%d\n", name, len(set.Prefixes(name)))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "\nReverse DNS (forward-confirmed, cached with a TTL in serve):")
	tw2 := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw2, "provider\tsuffixes\tsource")
	for _, p := range rdns.Providers() {
		fmt.Fprintf(tw2, "%s\t%s\t%s\n", p.Name, strings.Join(p.Suffixes, ", "), p.Source)
	}
	if err := tw2.Flush(); err != nil {
		return err
	}

	fmt.Fprintln(os.Stdout, "\nUse these names in a rule: match: { verified: [\"googlebot\"] } or verified: [\"baiduspider\"].")
	fmt.Fprintln(os.Stdout, "Refresh the snapshot with `make verifiers`.")
	return nil
}

func loadChallengeKeys(keyFlag, keyFile string) (*challenge.Keyring, error) {
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("reading -challenge-key-file: %w", err)
		}
		return challenge.ParseKeys(b)
	}
	if strings.TrimSpace(keyFlag) != "" {
		return challenge.ParseKeys([]byte(keyFlag))
	}
	if env := os.Getenv("BLINK_CHALLENGE_KEY"); strings.TrimSpace(env) != "" {
		return challenge.ParseKeys([]byte(env))
	}
	return nil, errors.New("the built-in challenge needs a signing key: pass -challenge-key-file (recommended), -challenge-key, or set BLINK_CHALLENGE_KEY")
}

func policyUsesChallenge(p *policy.Policy) bool {
	return p.UsesVerifiedProvider("challenge")
}

func isTrustedAddr(r *http.Request, trusted []netip.Prefix) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, p := range trusted {
		if p.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}
