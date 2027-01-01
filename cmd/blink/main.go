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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/tianjinhan/blink-gate/builtins"
	"github.com/tianjinhan/blink-gate/internal/admin"
	"github.com/tianjinhan/blink-gate/internal/asn"
	"github.com/tianjinhan/blink-gate/internal/challenge"
	"github.com/tianjinhan/blink-gate/internal/checklog"
	"github.com/tianjinhan/blink-gate/internal/country"
	"github.com/tianjinhan/blink-gate/internal/doctor"
	"github.com/tianjinhan/blink-gate/internal/honeypot"
	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/policy"
	"github.com/tianjinhan/blink-gate/internal/proxy"
	"github.com/tianjinhan/blink-gate/internal/rdns"
	"github.com/tianjinhan/blink-gate/internal/refresh"
	"github.com/tianjinhan/blink-gate/internal/replay"
	"github.com/tianjinhan/blink-gate/internal/report"
	"github.com/tianjinhan/blink-gate/internal/server"
	"github.com/tianjinhan/blink-gate/internal/verify"
	"github.com/tianjinhan/blink-gate/internal/verify/fetcher"
	"github.com/tianjinhan/blink-gate/internal/wasm"
)

// version is injected at build time: -ldflags "-X main.version=v0.1.0"
var version = "0.10.4"

// defaultVerifiersMaxAge is how old a range-table snapshot may get before
// `serve` and `verifiers` suggest running `make verifiers`.
const defaultVerifiersMaxAge = 90 * 24 * time.Hour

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
	case "builtins":
		err = cmdBuiltins(os.Args[2:])
	case "brand":
		err = cmdBrand(os.Args[2:])
	case "robots2policy":
		err = cmdRobots2Policy(os.Args[2:])
	case "schema":
		err = cmdSchema(os.Args[2:])
	case "replay":
		err = cmdReplay(os.Args[2:])
	case "test":
		err = cmdTest(os.Args[2:])
	case "logfmt":
		err = cmdLogfmt(os.Args[2:])
	case "admin":
		err = cmdAdmin(os.Args[2:])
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
		var ee *exitError
		if errors.As(err, &ee) {
			fmt.Fprintf(os.Stderr, "error: %v\n", ee.err)
			os.Exit(ee.code)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// exitError carries an explicit process exit code for subcommands that
// distinguish usage mistakes (2) from validation failures (1).
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func usage() {
	fmt.Print(`blink-gate — a policy-based gate in front of nginx

Subcommands:
  serve     start the service: /check and /healthz
  check     decide one request and print the result, without starting the service
  report    summarise a decision log: what would have happened, and to whom
  replay    run a candidate policy against a past decision log or nginx access log and diff the verdicts
  test      run declarative YAML policy test suites and report rule coverage
  logfmt    print a recommended nginx JSON log_format ready for blink replay -log-format nginx-json
  admin     query or operate a running server over its local -admin-socket (status, rules, bans, ban, unban, reset)
  verifiers list providers usable in verified rules (range table and reverse DNS)
  builtins  list built-in rule fragments, or print one by name (blink builtins ai-training-deny)
  brand     create, lint or preview an appearance pack for the challenge page
  robots2policy  convert a robots.txt User-agent group's Disallow/Allow rules into a policy YAML
  schema    print the JSON Schema (Draft 2020-12) for policy.yaml (-out <file> to write atomically)
  check -doctor  offline audit of policy + server flags (pass-cookie loop, key perms, trusted-proxies); -doctor-json
  version   print the version

Examples:
  blink serve -policy policy.yaml -listen 127.0.0.1:9100 -log decisions.jsonl
  blink check -policy policy.yaml -ip 20.1.2.3 -ua "GPTBot/1.1" -path /novel/1
  blink report decisions.jsonl
  blink replay -policy candidate.yaml -log decisions.jsonl
  blink replay -policy candidate.yaml -log-format nginx-combined -log /var/log/nginx/access.log
  blink test tests/
  blink logfmt
  blink admin -socket /run/blink-gate/admin.sock status
  blink check -policy policy.yaml -validate
  blink verifiers
  blink brand init /etc/blink/brand
  blink brand preview ./examples/brand/wink-sakura
  blink robots2policy -input https://example.com/robots.txt -user-agent '*' -action challenge -out policy.yaml
  blink check -doctor -policy policy.yaml -proxy-upstream http://127.0.0.1:8080
  blink schema -out schema/policy-v1.schema.json
`)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var (
		policyPath     = fs.String("policy", "policy.yaml", "path to the policy file")
		listen         = fs.String("listen", "127.0.0.1:9100", "listen address (defaults to loopback only)")
		adminSocket    = fs.String("admin-socket", "", "serve local-only management HTTP API on this absolute Unix socket path (mode 0660; optional)")
		logPath        = fs.String("log", "decisions.jsonl", "decision log path; - writes to stdout")
		trustedProxies = fs.String("trusted-proxies", "127.0.0.0/8,::1/128",
			"comma-separated addresses/CIDRs whose X-Real-IP and X-Forwarded-For are believed; none trusts no peer")
		verifiersPath = fs.String("verifiers", "",
			"range table for `verified` conditions; empty uses the snapshot compiled into the binary")
		verifiersPoll = fs.Duration("verifiers-poll", time.Minute,
			"when -verifiers is set, how often to check the file for changes and hot-swap it (0 disables polling; SIGHUP still reloads)")
		verifiersMaxAge = fs.Duration("verifiers-max-age", defaultVerifiersMaxAge,
			"warn when the range table snapshot is older than this (0 disables the staleness warning)")
		packsDir = fs.String("packs-dir", "",
			"directory of YAML rule packs appended after -policy rules in sorted file-name order (identical duplicate rules deduped, conflicting names refused); SIGHUP reloads both")
		geoipASNPath     = fs.String("geoip-asn", "", "MaxMind ASN .mmdb file for match.asn rules (read into memory; SIGHUP reloads it too)")
		geoipCountryPath = fs.String("geoip-country", "", "MaxMind Country .mmdb file for match.country rules (GeoLite2-Country; read into memory, SIGHUP reloads it)")
		hpEnabled        = fs.Bool("honeypot", false, "enable the honeypot trap: record visits to -honeypot-prefix from clients without a pass cookie into a bounded TTL reputation table and expose match.honeypot")
		hpPrefix         = fs.String("honeypot-prefix", "/trap/", "URL path prefix of the honeypot trap (normalised to end in /)")
		hpTTL            = fs.Duration("honeypot-ttl", 30*time.Minute, "how long a trap visit flags the client's prefix (IPv4 /24, IPv6 /64) for match.honeypot (>= 10s)")
		hpMaxEntries     = fs.Int("honeypot-max-entries", 65536, "maximum flagged IP prefixes held in memory (sharded; full shards never evict live entries, >= 256)")
		hpRobots         = fs.Bool("honeypot-robots", false, "serve a minimal built-in /robots.txt with Disallow for -honeypot-prefix (default off so an existing upstream robots.txt is never silently replaced)")
		rdnsTTL          = fs.Duration("rdns-ttl", 12*time.Hour, "how long a confirmed reverse-DNS check is cached")
		rdnsNegTTL       = fs.Duration("rdns-negative-ttl", time.Hour, "how long a non-matching reverse-DNS answer is cached")
		verbose          = fs.Bool("verbose", false, "echo each decision to stderr")
		anyPath          = fs.Bool("any-path", false,
			"treat every path except /healthz and /metrics as a check, for proxies that append the original path (Traefik, Envoy)")
		chalEnabled       = fs.Bool("challenge", false, "serve the built-in challenge page on /challenge and accept its pass cookies")
		chalKey           = fs.String("challenge-key", "", "HMAC signing key (32+ bytes, base64 or hex); prefer -challenge-key-file or BLINK_CHALLENGE_KEY so it stays out of process listings")
		chalKeyFile       = fs.String("challenge-key-file", "", "file containing the HMAC signing key, or several lines (first line signs, the rest still verify old tickets/cookies for smooth rotation)")
		chalBits          = fs.Int("challenge-bits", 19, "proof-of-work difficulty in leading zero bits (default 19)")
		chalMobileB       = fs.Int("challenge-bits-mobile", 16, "difficulty for mobile browsers (0 = use -challenge-bits for everyone)")
		cookieBind        = fs.String("cookie-bind", "ip", "what a pass cookie binds to: ip (/24 for IPv4, /48 for IPv6), ip+ua, or none")
		cookieName        = fs.String("cookie-name", "blink_pass", "name of the pass cookie")
		cookieSecure      = fs.String("cookie-secure", "auto", "Secure flag on the pass cookie: auto (HTTPS requests only), always, or never")
		chalTTL           = fs.Duration("challenge-ttl", 24*time.Hour, "lifetime of a proof-of-work pass cookie")
		chalQuizTTL       = fs.Duration("challenge-quiz-ttl", 2*time.Hour, "lifetime of a quiz pass cookie (shorter because answers can be guessed)")
		chalTktTTL        = fs.Duration("challenge-ticket-ttl", 90*time.Second, "lifetime of a challenge ticket")
		chalTheme         = fs.String("challenge-theme", "capybara", "built-in page theme: capybara or clean")
		chalBrandDir      = fs.String("challenge-brand-dir", "", "directory with an appearance pack (brand.yaml, override.css, working.webp/done.webp/fail.webp); SIGHUP reloads it")
		chalLang          = fs.String("challenge-lang", "auto", "challenge page language: auto (Accept-Language), zh-CN or en")
		chalSite          = fs.String("challenge-site-name", "", "site name printed on the challenge page (default: the request's Host)")
		chalDefaultMethod = fs.String("challenge-default-method", "pow", "default challenge flow on GET /challenge: pow (PoW + quiz fallback) or metarefresh (no-JS meta refresh, also reachable via ?method=metarefresh)")
		chalMetaTTL       = fs.Duration("challenge-meta-ttl", time.Hour, "lifetime of a metarefresh pass cookie (shorter than PoW/quiz because no active puzzle is solved)")
		chalMetaDwell     = fs.Duration("challenge-meta-min-dwell", 4*time.Second, "minimum wall-clock seconds a metarefresh ticket must exist before it is exchanged for a cookie")
		cssProbe          = fs.Bool("css-probe", false, "embed a stylesheet probe link on the challenge page and set a signal cookie (default name blink_css) for match.css_load; never counts as passing a challenge")
		cssCookieName     = fs.String("css-cookie-name", "blink_css", "name of the CSS-probe signal cookie (only used with -css-probe)")
		proxyUpstream     = fs.String("proxy-upstream", "", "built-in reverse-proxy mode: forward allowed requests to this fixed http(s) upstream and serve challenges on 401 directly (no nginx auth_request needed; implies -challenge)")
		denyStatus        = fs.Int("deny-status", 403, "status for policy deny verdicts in -proxy-upstream mode: 403 or 200 (some scrapers retry 4xx less after 200). Never changes /check's 200/401/403 codes")
		preserveReferrer  = fs.Bool("preserve-referrer", false, "in -proxy-upstream mode, keep an external http(s) Referer across the challenge via a signed 10-minute cookie (origin+path, query stripped)")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *proxyUpstream != "" {
		if _, err := proxy.ParseUpstream(*proxyUpstream); err != nil {
			return err
		}
		*chalEnabled = true
	}
	if *denyStatus != http.StatusOK && *denyStatus != http.StatusForbidden {
		return fmt.Errorf("-deny-status must be 200 or 403, got %d", *denyStatus)
	}

	trusted, err := parseTrusted(*trustedProxies)
	if err != nil {
		return err
	}

	set := verify.Default()
	var rawVerifiers []byte
	if *verifiersPath != "" {
		if rawVerifiers, err = os.ReadFile(*verifiersPath); err != nil {
			return fmt.Errorf("%s: %w", *verifiersPath, err)
		}
		if set, err = verify.Parse(rawVerifiers); err != nil {
			return fmt.Errorf("%s: %w", *verifiersPath, err)
		}
	}

	rdCache := rdns.New(rdns.Config{PositiveTTL: *rdnsTTL, NegativeTTL: *rdnsNegTTL})
	defer rdCache.Close()
	var asnLookup policy.ASNLookup
	if *geoipASNPath != "" {
		db, err := asn.Open(*geoipASNPath)
		if err != nil {
			return err
		}
		asnLookup = db
		log.Printf("ASN database: %s (loaded into memory, reloaded on SIGHUP)", *geoipASNPath)
	}
	p, err := loadPolicy(*policyPath, *packsDir, set, rdCache, asnLookup)
	if err != nil {
		return err
	}
	var countryLookup policy.CountryLookup
	if *geoipCountryPath != "" {
		cdb, err := country.Open(*geoipCountryPath)
		if err != nil {
			return err
		}
		countryLookup = cdb
		p.UseCountry(countryLookup)
		log.Printf("country database: %s (loaded into memory, reloaded on SIGHUP)", *geoipCountryPath)
	}
	defer p.ClosePlugins(context.Background())
	if *packsDir != "" {
		log.Printf("policy packs: merging rule files from %s after the rules in %s (SIGHUP reloads both)", *packsDir, *policyPath)
	}
	logPolicy(p, *policyPath)
	log.Printf("reverse DNS providers: %s; positive TTL %s, negative TTL %s (a new address is answered from cache before its first lookup finishes)",
		strings.Join(rdns.ProviderNames(), ", "), *rdnsTTL, *rdnsNegTTL)
	if len(trusted) == 0 {
		log.Printf("trusted proxies: none; no forwarded header is believed, every request is judged by the address that connected")
	} else {
		log.Printf("trusted proxies: %s; forwarded headers from anyone else are ignored", describePrefixes(trusted))
	}

	if *proxyUpstream != "" {
		log.Printf("path mode: reverse-proxy mode checks every non-challenge path directly on -listen")
	} else if *anyPath {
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

	var hpTracker *honeypot.Tracker
	hpTrapPath := ""
	if *hpEnabled {
		ht, herr := honeypot.New(honeypot.Config{
			Prefix: *hpPrefix, TTL: *hpTTL, MaxEntries: *hpMaxEntries, Robots: *hpRobots,
		})
		if herr != nil {
			return herr
		}
		hpTracker = ht
		hpTrapPath = ht.Prefix()
		log.Printf("honeypot enabled: trap prefix %s, TTL %s, max %d prefixes (IPv4 /24, IPv6 /64)", ht.Prefix(), *hpTTL, *hpMaxEntries)
		if !*hpRobots {
			log.Printf("honeypot note: upstream /robots.txt is left untouched — add 'Disallow: %s' to your site's robots.txt or pass -honeypot-robots to serve a minimal robots.txt from blink-gate", ht.Prefix())
		}
		if !*chalEnabled && *proxyUpstream == "" {
			log.Printf("honeypot note: -challenge is off, so no decoy link is rendered on challenge pages (trap URLs still serve decoy pages and record hits)")
		}
	}
	store := policy.NewStore(p)
	reg := metrics.New()
	p.SetRuntimeObserver(reg)
	reg.BehaviorStats = func() int {
		cur := store.Get()
		if cur == nil {
			return 0
		}
		return cur.BehaviorTracked()
	}
	reg.BanStats = func() (int, int) {
		cur := store.Get()
		if cur == nil {
			return 0, 0
		}
		var deny, chal int
		for _, mb := range cur.ManualBans() {
			switch mb.Action {
			case policy.ActionDeny:
				deny++
			case policy.ActionChallenge:
				chal++
			}
		}
		return deny, chal
	}
	reg.SetPolicy(len(p.Rules), string(p.Mode))
	reg.LogStats = func() (dropped, writeErrors uint64) {
		return lg.Dropped(), lg.WriteErrors()
	}
	reg.RdnsStats = rdCache.Stats
	reg.VerifiersStats = func() (time.Time, int) {
		cur := store.Get()
		if cur == nil || cur.Verifiers() == nil {
			return time.Time{}, 0
		}
		v := cur.Verifiers()
		return v.Generated(), len(v.Providers())
	}

	vrel := &refresh.Verifiers{
		Store:    store,
		OnResult: reg.VerifiersReload,
	}
	if len(rawVerifiers) > 0 {
		vrel.Path = *verifiersPath
		vrel.Seed(rawVerifiers)
		switch {
		case *verifiersPoll > 0:
			log.Printf("range table file: %s, checking for changes every %s (SIGHUP also reloads it)", *verifiersPath, *verifiersPoll)
		default:
			log.Printf("range table file: %s, periodic polling disabled, SIGHUP reloads it", *verifiersPath)
		}
	}

	var chalHandler *challenge.Handler
	if *chalEnabled {
		kr, err := loadChallengeKeys(*chalKey, *chalKeyFile)
		if err != nil && *proxyUpstream != "" {
			// Proxy mode promises a one-flag experience. Generate an ephemeral
			// signing key in memory when none was supplied; restarts then simply
			// ask visitors to solve the tiny puzzle once more.
			rawKey := make([]byte, 32)
			if _, rerr := rand.Read(rawKey); rerr != nil {
				return fmt.Errorf("generating ephemeral challenge key: %w", rerr)
			}
			kr, err = challenge.ParseKeys([]byte(hex.EncodeToString(rawKey)))
			if err == nil {
				log.Printf("challenge signing key: generated a random in-memory key (pass cookies reset on restart; set -challenge-key-file or BLINK_CHALLENGE_KEY to keep them)")
			}
		}
		if err != nil {
			return err
		}
		chalHandler, err = challenge.New(challenge.Config{
			Keys:             kr,
			Bits:             *chalBits,
			MobileBits:       *chalMobileB,
			TicketTTL:        *chalTktTTL,
			CookieTTL:        *chalTTL,
			QuizCookieTTL:    *chalQuizTTL,
			CookieBind:       *cookieBind,
			CookieName:       *cookieName,
			CookieSecure:     *cookieSecure,
			DefaultMethod:    *chalDefaultMethod,
			MetaCookieTTL:    *chalMetaTTL,
			MetaMinDwell:     *chalMetaDwell,
			CSSProbe:         *cssProbe,
			CSSCookieName:    *cssCookieName,
			PreserveReferrer: *preserveReferrer,
			HoneypotPath:     hpTrapPath,
			Theme:            *chalTheme,
			BrandDir:         *chalBrandDir,
			Lang:             *chalLang,
			SiteName:         *chalSite,
			ClientIP:         func(r *http.Request) netip.Addr { return server.ClientIP(r, trusted) },
			IsHTTPS: func(r *http.Request) bool {
				proto := r.Header.Get("X-Forwarded-Proto")
				return isTrustedAddr(r, trusted) && proto == "https"
			},
			Log:     lg,
			OnEvent: reg.ObserveChallenge,
			OnIPEvent: func(stage, method string, ip netip.Addr) {
				if stage == "failed" {
					if cur := store.Get(); cur != nil {
						cur.RecordExternalEvent(ip, "challenge_fail", time.Now())
					}
				}
			},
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
		if !usesChallenge && !p.UsesCSSLoad() {
			log.Printf("note: no rule in %s mentions verified: [challenge] or css_load; challenge cookies and CSS probe signals will only affect requests once a rule matches them", *policyPath)
		}
		if *chalBrandDir != "" {
			dir, images, cssBytes := chalHandler.BrandInfo()
			log.Printf("challenge brand pack: %s (images: %s; override.css: %d bytes); SIGHUP reloads it",
				dir, brandImagesLabel(images), cssBytes)
		}
	}

	srvCfg := server.Config{
		Policy:         store,
		Log:            lg,
		TrustedProxies: trusted,
		Metrics:        reg,
		Verbose:        *verbose,
		AnyPath:        *anyPath,
		Challenge:      chalHandler,
		Honeypot:       hpTracker,
	}
	adminStats := admin.NewStats()
	srvCfg.OnResult = adminStats.Record
	var rootHandler http.Handler = server.Handler(srvCfg)
	if *proxyUpstream != "" {
		pcfg := srvCfg
		pcfg.AnyPath = false // proxy mode matches real request paths directly
		ph, perr := proxy.New(proxy.Config{
			Gate:             pcfg,
			Upstream:         *proxyUpstream,
			DenyStatus:       *denyStatus,
			PreserveReferrer: *preserveReferrer,
		})
		if perr != nil {
			return perr
		}
		defer ph.CloseIdleConnections()
		rootHandler = ph
		log.Printf("reverse-proxy mode: forwarding allowed traffic to %s (deny_status=%d, preserve_referrer=%t); no nginx auth_request needed",
			ph.UpstreamAddr(), ph.DenyStatus(), *preserveReferrer)
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           rootHandler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		// nginx forwards the visitor's UA and URI as headers, so the limit has
		// to leave room for two of them; it still bounds what one connection can
		// make this process allocate.
		MaxHeaderBytes: 32 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Local-only management API on a Unix domain socket: never mounted on -listen.
	if strings.TrimSpace(*adminSocket) != "" {
		ln, cleanup, err := admin.ListenUnix(*adminSocket, 0o660)
		if err != nil {
			return err
		}
		defer cleanup()
		adminAPI := admin.New(admin.Config{Store: store, Version: version, Stats: adminStats})
		go func() {
			if err := admin.Serve(ctx, ln, adminAPI.Handler()); err != nil {
				log.Printf("admin socket server stopped with error: %v", err)
			}
		}()
		log.Printf("admin socket listening on unix://%s (mode 0660, manage with: blink admin -socket %s status)", *adminSocket, *adminSocket)
	}

	// Say out loud when the log is losing entries, otherwise a full queue is
	// invisible until the numbers stop making sense.
	go reportLogHealth(ctx, lg)

	// SIGHUP reloads the policy (and the range table file, if one is set); a bad
	// file keeps the old one running.
	go reloadOnSignal(ctx, *policyPath, *packsDir, *geoipASNPath, *geoipCountryPath, vrel, rdCache, store, reg, chalHandler, *chalBrandDir)

	// Range table polling and staleness warnings run on their own schedule.
	if w := refresh.StaleWarning(p.Verifiers(), *verifiersMaxAge, time.Now()); w != "" {
		log.Printf("WARNING: %s", w)
	}
	go runVerifiersMaintenance(ctx, vrel, *verifiersPoll, store, *verifiersMaxAge)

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
	if p.UsesASN() && p.ASN() == nil {
		log.Printf("policy warning: policy uses match.asn but no -geoip-asn database is loaded; rules with asn conditions will not match")
	}
	if p.UsesCountry() && p.Country() == nil {
		log.Printf("policy warning: policy uses match.country but no -geoip-country database is loaded; rules with country conditions will not match")
	}
	if p.UsesPlugins() {
		parts := make([]string, 0, len(p.PluginSpecs()))
		for _, ps := range p.PluginSpecs() {
			parts = append(parts, fmt.Sprintf("%s(on_error=%s,timeout=%dms)", ps.Name, ps.OnError, ps.TimeoutMS))
		}
		log.Printf("WASM plugins loaded: %d (%s)", len(parts), strings.Join(parts, ", "))
	}
	if p.ImportsResolved() > 0 || p.HasLimits() || p.ScoringEnabled() || p.UsesCSSLoad() {
		log.Printf("policy features: imports=%d limits=%t thresholds=%t css_load=%t", p.ImportsResolved(), p.HasLimits(), p.ScoringEnabled(), p.UsesCSSLoad())
	}
	log.Printf("policy loaded: %s — %d rules, default=%s, mode=%s, enforce_ratio=%v, sha256=%s",
		path, len(p.Rules), p.Default, p.Mode, p.EnforceRatio, p.ShortHash())
	log.Printf("range table: %d providers (%s), snapshot %s",
		len(p.Verifiers().Providers()), strings.Join(p.Verifiers().Providers(), ", "),
		p.Verifiers().Generated().Format("2006-01-02"))
}

// brandImagesLabel names the illustrations a pack replaces, for log lines.
func brandImagesLabel(images []string) string {
	if len(images) == 0 {
		return "built-in illustrations"
	}
	return strings.Join(images, ", ")
}

// reloadOnSignal reloads the range table (when -verifiers is set) and the policy
// on SIGHUP. Nothing is swapped unless the new file parses, and a policy rule
// referencing a missing provider refuses the policy, so a typo reloads into the
// old configuration rather than an outage.
func reloadOnSignal(ctx context.Context, path, packsDir, geoipASNPath, geoipCountryPath string, vrel *refresh.Verifiers, rdCache *rdns.Cache, store *policy.Store, reg *metrics.Registry, chal *challenge.Handler, chalBrandDir string) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			// Appearance first: it never affects a verdict, so a broken pack must
			// not stand in the way of the policy reload below it.
			if chal != nil && chalBrandDir != "" {
				if err := chal.ReloadBrand(); err != nil {
					log.Printf("challenge brand reload refused, the pack in force is unchanged: %v", err)
				} else {
					dir, images, cssBytes := chal.BrandInfo()
					log.Printf("challenge brand reloaded from %s (images: %s; override.css: %d bytes)", dir, brandImagesLabel(images), cssBytes)
				}
			}
			reloadOnce(path, packsDir, geoipASNPath, geoipCountryPath, vrel, rdCache, store, reg)
		}
	}
}

// reloadOnce performs one atomic policy + database reload (invoked on SIGHUP and
// in tests). CIDR lists (`lists:`), imported fragments, rule packs, plugin specs
// and the MaxMind ASN/country databases are all re-read. Any failure refuses the
// entire new policy and keeps the previous policy and databases in force.
func reloadOnce(path, packsDir, geoipASNPath, geoipCountryPath string, vrel *refresh.Verifiers, rdCache *rdns.Cache, store *policy.Store, reg *metrics.Registry) bool {
	// Refresh the range table first so the policy compiles against the table in
	// force. A broken range table is refused by vrel without blocking a policy
	// edit in the same reload.
	if vrel != nil {
		vrel.Reload(true)
	}
	cur := verify.Default()
	if inForce := store.Get(); inForce != nil && inForce.Verifiers() != nil {
		cur = inForce.Verifiers()
	}
	var nextASN policy.ASNLookup
	if geoipASNPath != "" {
		db, err := asn.Open(geoipASNPath)
		if err != nil {
			reg.ReloadFailed()
			log.Printf("reload refused, the policy in force is unchanged: ASN database: %v", err)
			return false
		}
		nextASN = db
	}
	var nextCountry policy.CountryLookup
	if geoipCountryPath != "" {
		cdb, err := country.Open(geoipCountryPath)
		if err != nil {
			reg.ReloadFailed()
			log.Printf("reload refused, the policy in force is unchanged: country database: %v", err)
			return false
		}
		nextCountry = cdb
	}
	next, err := loadPolicy(path, packsDir, cur, rdCache, nextASN)
	if err != nil {
		reg.ReloadFailed()
		log.Printf("reload refused, the policy in force is unchanged: %v", err)
		return false
	}
	if nextCountry != nil {
		next.UseCountry(nextCountry)
	}
	prev := store.Get()
	next.InheritRuntimeFrom(store.Get())
	store.Set(next)
	if prev != nil {
		time.AfterFunc(30*time.Second, func() { _ = prev.ClosePlugins(context.Background()) })
	}
	reg.ReloadOK()
	reg.SetPolicy(len(next.Rules), string(next.Mode))
	logPolicy(next, path)
	log.Printf("reloaded")
	return true
}

// runVerifiersMaintenance polls the -verifiers file (when polling is enabled)
// and re-checks snapshot staleness once a day.
func runVerifiersMaintenance(ctx context.Context, vrel *refresh.Verifiers, poll time.Duration, store *policy.Store, maxAge time.Duration) {
	var pollC <-chan time.Time
	if vrel != nil && vrel.Path != "" && poll > 0 {
		t := time.NewTicker(poll)
		defer t.Stop()
		pollC = t.C
	}
	ageTicker := time.NewTicker(24 * time.Hour)
	defer ageTicker.Stop()

	warnStale := func() {
		if store == nil || store.Get() == nil {
			return
		}
		if w := refresh.StaleWarning(store.Get().Verifiers(), maxAge, time.Now()); w != "" {
			log.Printf("WARNING: %s", w)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-pollC:
			if vrel.Reload(false) {
				warnStale()
			}
		case <-ageTicker.C:
			warnStale()
		}
	}
}

// loadPolicy compiles the base policy plus optional rule packs and attaches the
// reverse-DNS cache and ASN lookup when supplied. Pass a nil rdCache for offline
// tools (check, replay) that must not touch DNS.
func loadPolicy(path, packsDir string, set *verify.Set, rdCache *rdns.Cache, asnLookup policy.ASNLookup) (*policy.Policy, error) {
	p, err := policy.LoadWithPacks(path, packsDir, set)
	if err != nil {
		return nil, err
	}
	if rdCache != nil {
		p.UseRDNS(rdCache)
	}
	if asnLookup != nil {
		p.UseASN(asnLookup)
	}
	if p.UsesPlugins() {
		specs := make([]wasm.Spec, 0, len(p.PluginSpecs()))
		for _, ps := range p.PluginSpecs() {
			specs = append(specs, wasm.Spec{
				Name: ps.Name, Path: ps.Path, OnError: ps.OnError,
				Timeout: time.Duration(ps.TimeoutMS) * time.Millisecond,
			})
		}
		eng, err := wasm.New(context.Background(), specs)
		if err != nil {
			return nil, fmt.Errorf("loading WASM plugins: %w", err)
		}
		p.UsePluginEvaluator(eng)
	}
	return p, nil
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
		policyPath       = fs.String("policy", "policy.yaml", "path to the policy file")
		ipStr            = fs.String("ip", "", "client address")
		ua               = fs.String("ua", "", "User-Agent")
		method           = fs.String("method", "GET", "HTTP method for match.method rules (GET, POST, ...)")
		cssLoad          = fs.Bool("css-load", false, "simulate a valid CSS-probe cookie (css_load: true) for match.css_load rules")
		path             = fs.String("path", "/", "request path (without query string; or include ?query)")
		host             = fs.String("host", "", "Host header the visitor asked for (for match.host rules)")
		pass             = fs.String("pass", "", "simulate a valid challenge cookie earned by this method: pow, quiz or metarefresh (for verified: [challenge] rules)")
		verifiersPath    = fs.String("verifiers", "", "range table JSON file to check against instead of the compiled-in snapshot")
		packsDir         = fs.String("packs-dir", "", "directory of YAML rule packs to merge with -policy")
		geoipASNPath     = fs.String("geoip-asn", "", "MaxMind ASN .mmdb file to evaluate match.asn rules against")
		geoipCountryPath = fs.String("geoip-country", "", "MaxMind Country .mmdb file to evaluate match.country rules against")
		countryCode      = fs.String("country", "", "simulate a client country ISO code (e.g. CN, US) for match.country rules; overrides -geoip-country")
		honeypotFlag     = fs.Bool("honeypot", false, "simulate a request flagged by the honeypot reputation table for match.honeypot rules (with -doctor: inspect a server deployment with -honeypot enabled)")
		doctorMode       = fs.Bool("doctor", false, "audit policy and server deployment flags for misconfigurations offline (no DNS or upstream calls); exits non-zero on FAIL findings, never needs -ip")
		doctorJSON       = fs.Bool("doctor-json", false, "with -doctor: emit the doctor report as machine-readable JSON")
		dChallenge       = fs.Bool("challenge", false, "with -doctor: server runs with -challenge enabled")
		dProxyUpstream   = fs.String("proxy-upstream", "", "with -doctor: server runs with -proxy-upstream <url>")
		dChalKeyFile     = fs.String("challenge-key-file", "", "with -doctor: server runs with -challenge-key-file <path> (permission check)")
		dChalKey         = fs.String("challenge-key", "", "with -doctor: server passes -challenge-key on the command line (triggers ps exposure warning; value never printed)")
		dTrustedProxies  = fs.String("trusted-proxies", "127.0.0.0/8,::1/128", "with -doctor: server -trusted-proxies comma-separated CIDRs (warns on 0.0.0.0/0 or ::/0)")
		dCSSProbe        = fs.Bool("css-probe", false, "with -doctor: server runs with -css-probe enabled")
		dHoneypotRobots  = fs.Bool("honeypot-robots", false, "with -doctor: server runs with -honeypot-robots enabled")
		dHoneypotPrefix  = fs.String("honeypot-prefix", "/trap/", "with -doctor: server -honeypot-prefix value")
		asnNum           = fs.Int("asn", 0, "simulate a client from this ASN (1..4294967295) for match.asn rules; overrides -geoip-asn")
		validate         = fs.Bool("validate", false, "only validate the policy (plus -packs-dir, -verifiers, -geoip-asn, -geoip-country and lists: files) and exit: no request decision and no DNS lookups")
		doctorProfile    = fs.String("doctor-profile", "", "with -doctor: YAML profile with preset deploy: flags and WARN-only ignore: rules (reason and until required); explicit CLI flags win")
		doctorFailOnWarn = fs.Bool("doctor-fail-on-warn", false, "with -doctor: exit non-zero when WARN findings remain (even if FAIL count is zero)")
		doctorSARIF      = fs.String("doctor-sarif", "", "with -doctor: also write findings as SARIF 2.1.0 JSON to this file atomically (mode 0644)")
		dListen          = fs.String("listen", "", "with -doctor: server -listen address to check whether /metrics binds non-loopback interfaces (metrics.exposed-listen)")
	)
	var headerFlags, queryFlags stringListFlag
	fs.Var(&headerFlags, "header", "header value to simulate for match.headers, repeatable: -header \"X-Client: mobile\"")
	eventFlags := &stringListFlag{}
	fs.Var(eventFlags, "event", "behavior event to include on this check request, repeatable (honeypot, challenge_fail)")
	fs.Var(&queryFlags, "query", "query parameter for match.query, repeatable: -query preview=1")
	if err := fs.Parse(args); err != nil {
		return err
	}
	asnSet := false
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
		if f.Name == "asn" {
			asnSet = true
		}
	})

	set := verify.Default()
	if *verifiersPath != "" {
		var err error
		set, err = verify.Load(*verifiersPath)
		if err != nil {
			return err
		}
	}
	if *doctorMode {
		dflags := doctor.DeployFlags{
			Challenge:        *dChallenge,
			ChallengeKeySet:  *dChalKey != "",
			ChallengeKeyFile: *dChalKeyFile,
			EnvKeySet:        os.Getenv("BLINK_CHALLENGE_KEY") != "",
			ProxyUpstream:    *dProxyUpstream,
			TrustedProxies:   *dTrustedProxies,
			CSSProbe:         *dCSSProbe,
			Honeypot:         *honeypotFlag,
			HoneypotRobots:   *dHoneypotRobots,
			HoneypotPrefix:   *dHoneypotPrefix,
			GeoIPASNPath:     *geoipASNPath,
			GeoIPCountryPath: *geoipCountryPath,
			ListenAddr:       *dListen,
		}
		var prof doctor.Profile
		if *doctorProfile != "" {
			var err error
			prof, err = doctor.LoadProfile(*doctorProfile)
			if err != nil {
				return err
			}
			dflags = doctor.MergeDeployFlags(dflags, prof.Deploy, visited)
		}
		rep := doctor.Run(doctor.Input{
			PolicyPath: *policyPath,
			PacksDir:   *packsDir,
			Verifiers:  set,
			Flags:      dflags,
		})
		if *doctorProfile != "" {
			rep = doctor.ApplyProfile(rep, prof, time.Now())
		}
		if *doctorSARIF != "" {
			sb, err := doctor.RenderSARIF(rep, *policyPath)
			if err != nil {
				return err
			}
			if err := writeAtomicFile(*doctorSARIF, sb, 0o644); err != nil {
				return fmt.Errorf("writing SARIF file: %w", err)
			}
		}
		if *doctorJSON {
			b, err := json.MarshalIndent(rep, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(b))
		} else {
			for _, f := range rep.Findings {
				fmt.Printf("[%s] %s: %s\n", f.Level, f.Code, f.Title)
				if f.Detail != "" {
					fmt.Printf("       %s\n", f.Detail)
				}
				if f.Fix != "" {
					fmt.Printf("       fix: %s\n", f.Fix)
				}
			}
			fmt.Printf("doctor: %d pass, %d warn, %d fail, %d info\n", rep.Pass, rep.Warnings, rep.Failures, rep.Infos)
		}
		if !rep.OK {
			return fmt.Errorf("doctor found %d failing check(s); see findings above", rep.Failures)
		}
		if *doctorFailOnWarn && rep.Warnings > 0 {
			return fmt.Errorf("doctor found %d WARN finding(s) and -doctor-fail-on-warn is set", rep.Warnings)
		}
		return nil
	}

	var asnLookup policy.ASNLookup
	if *geoipASNPath != "" {
		db, err := asn.Open(*geoipASNPath)
		if err != nil {
			return err
		}
		asnLookup = db
	}
	if asnSet {
		if *asnNum <= 0 || uint64(*asnNum) > 4294967295 {
			return fmt.Errorf("-asn must be between 1 and 4294967295, got %d", *asnNum)
		}
		asnLookup = asn.Static(*asnNum)
	}
	p, err := loadPolicy(*policyPath, *packsDir, set, nil, asnLookup)
	if err != nil {
		return err
	}
	defer p.ClosePlugins(context.Background())
	for _, w := range p.Warnings() {
		fmt.Fprintf(os.Stderr, "policy warning: %s\n", w)
	}
	if p.UsesASN() && p.ASN() == nil {
		fmt.Fprintln(os.Stderr, "warning: policy uses match.asn but no -geoip-asn or -asn was given; rules with asn conditions will not match")
	}
	var countryLookup policy.CountryLookup
	if *geoipCountryPath != "" {
		cdb, err := country.Open(*geoipCountryPath)
		if err != nil {
			return err
		}
		countryLookup = cdb
	}
	if *countryCode != "" {
		cs := strings.ToUpper(strings.TrimSpace(*countryCode))
		if len(cs) != 2 || cs[0] < 'A' || cs[0] > 'Z' || cs[1] < 'A' || cs[1] > 'Z' {
			return fmt.Errorf("-country must be a 2-letter ISO code like CN or US, got %q", *countryCode)
		}
		countryLookup = country.Static(cs)
	}
	if countryLookup != nil {
		p.UseCountry(countryLookup)
	}
	if p.UsesCountry() && p.Country() == nil {
		fmt.Fprintln(os.Stderr, "warning: policy uses match.country but no -geoip-country or -country was given; rules with country conditions will not match")
	}
	if *validate {
		fmt.Printf("policy OK: %d rules, default=%s, mode=%s, sha256=%s\n", len(p.Rules), p.Default, p.Mode, p.ShortHash())
		return nil
	}

	ckPath := *path
	ckQuery := url.Values{}
	if i := strings.IndexByte(*path, '?'); i >= 0 {
		ckPath = (*path)[:i]
		parsedQ, _ := url.ParseQuery((*path)[i+1:])
		for k, vs := range parsedQ {
			for _, v := range vs {
				ckQuery.Add(k, v)
			}
		}
	}
	for _, q := range queryFlags {
		k, v, ok := strings.Cut(q, "=")
		if !ok || k == "" {
			return fmt.Errorf("invalid -query %q: want key=value", q)
		}
		ckQuery.Add(k, v)
	}
	ckHeaders := make(map[string][]string)
	for _, h := range headerFlags {
		k, v, ok := strings.Cut(h, ":")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return fmt.Errorf("invalid -header %q: want \"Name: value\"", h)
		}
		ckHeaders[k] = append(ckHeaders[k], strings.TrimSpace(v))
	}
	req := policy.Request{
		UA: *ua, Path: ckPath, Host: *host, Method: strings.ToUpper(strings.TrimSpace(*method)),
		Headers: ckHeaders, Query: ckQuery, CSSLoad: *cssLoad, Honeypot: *honeypotFlag,
		Events: append([]string(nil), (*eventFlags)...),
	}
	if *pass != "" {
		if *pass != "pow" && *pass != "quiz" && *pass != "metarefresh" {
			return fmt.Errorf("-pass must be pow, quiz or metarefresh, got %q", *pass)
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
	if v.Scored {
		fmt.Printf("score=%d\n", v.Score)
	}
	if v.Note != "" {
		fmt.Printf("note=%s\n", v.Note)
	}
	if len(v.Simulated) > 0 {
		parts := make([]string, 0, len(v.Simulated))
		for _, sm := range v.Simulated {
			if sm.IsWeight {
				parts = append(parts, fmt.Sprintf("%s(%+d)", sm.Rule, sm.Weight))
			} else {
				parts = append(parts, fmt.Sprintf("%s->%s", sm.Rule, sm.Action))
			}
		}
		fmt.Printf("simulated=%s\n", strings.Join(parts, ","))
	}
	if v.BehaviorScore != nil {
		fmt.Printf("behavior_score=%.2f\n", *v.BehaviorScore)
	}
	return nil
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	logPath := fs.String("log", "decisions.jsonl", "decision log to read; - reads stdin")
	top := fs.Int("top", 8, "rows kept in each ranking")
	explain := fs.String("explain", "", "print the timeline for one IP address instead of the site-wide report")
	exLimit := fs.Int("explain-limit", 300, "maximum timeline rows printed by -explain (the newest are kept)")
	format := fs.String("format", "text", "output format: text, json or html")
	outPath := fs.String("out", "", "write report to this file atomically (mode 0644) instead of stdout")
	anonIP := fs.Bool("anonymize-ip", false, "aggregate client and peer IPs into /24 (IPv4) or /64 (IPv6) prefixes")
	refreshSec := fs.Int("refresh", 0, "with -format html: auto-reload page every N seconds (0 disables)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		*logPath = fs.Arg(0)
	}
	// Render into memory first so an invalid format or unreadable log never
	// truncates an existing -out report file.
	var buf bytes.Buffer
	if err := report.Run(&buf, *logPath, report.Options{
		Top: *top, ExplainIP: *explain, ExplainLimit: *exLimit,
		Format: *format, AnonymizeIP: *anonIP, RefreshSec: *refreshSec,
	}); err != nil {
		return err
	}
	if *outPath != "" {
		if err := writeAtomicFile(*outPath, buf.Bytes(), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s report to %s\n", *format, *outPath)
		return nil
	}
	_, err := os.Stdout.Write(buf.Bytes())
	return err
}

func cmdReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	policyPath := fs.String("policy", "policy.yaml", "candidate policy file to replay against the log")
	packsDir := fs.String("packs-dir", "", "directory of YAML rule packs for the candidate policy")
	verifiersPath := fs.String("verifiers", "", "range table JSON file for the candidate policy; empty uses the compiled-in snapshot")
	geoipASNPath := fs.String("geoip-asn", "", "MaxMind ASN .mmdb file for evaluating match.asn rules")
	geoipCountryPath := fs.String("geoip-country", "", "MaxMind Country .mmdb file for evaluating match.country rules")
	logPath := fs.String("log", "decisions.jsonl", "log to replay (.jsonl or nginx access log, plain or .gz); - reads stdin")
	top := fs.Int("top", 10, "rows kept in the changed-transitions table")
	logFormat := fs.String("log-format", "blink-json", "input format: blink-json (decisions.jsonl), nginx-combined (also nginx-main/combined), nginx-json (see blink logfmt)")
	logFormatString := fs.String("log-format-string", "", "custom nginx log_format template with $variables (overrides -log-format)")
	useXFF := fs.Bool("xff", false, "for access logs: take client IP from first X-Forwarded-For entry instead of remote_addr (only when your edge overwrites XFF)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		*logPath = fs.Arg(0)
	}

	set := verify.Default()
	if *verifiersPath != "" {
		var err error
		set, err = verify.Load(*verifiersPath)
		if err != nil {
			return err
		}
	}
	var asnLookup policy.ASNLookup
	if *geoipASNPath != "" {
		db, err := asn.Open(*geoipASNPath)
		if err != nil {
			return err
		}
		asnLookup = db
	}
	p, err := loadPolicy(*policyPath, *packsDir, set, nil, asnLookup)
	if err != nil {
		return err
	}
	defer p.ClosePlugins(context.Background())
	if *geoipCountryPath != "" {
		cdb, err := country.Open(*geoipCountryPath)
		if err != nil {
			return err
		}
		p.UseCountry(cdb)
	}
	for _, w := range p.Warnings() {
		fmt.Fprintf(os.Stderr, "policy warning: %s\n", w)
	}
	if p.UsesASN() && p.ASN() == nil {
		fmt.Fprintln(os.Stderr, "warning: policy uses match.asn but no -geoip-asn was given; rules with asn conditions will not match")
	}
	if p.UsesCountry() && p.Country() == nil {
		fmt.Fprintln(os.Stderr, "warning: policy uses match.country but no -geoip-country was given; rules with country conditions will not match")
	}
	return replay.Run(os.Stdout, *logPath, replay.Options{
		Top: *top, LogFormat: *logFormat, LogFormatString: *logFormatString, UseXFF: *useXFF,
	}, p)
}

func cmdVerifiers(args []string) error {
	fs := flag.NewFlagSet("verifiers", flag.ContinueOnError)
	path := fs.String("verifiers", "", "range table to read instead of the compiled-in snapshot")
	update := fs.Bool("update", false, "fetch fresh ranges from the providers' official JSON URLs and write a new range table")
	out := fs.String("o", "-", "with -update: output path for the new table (atomically replaced; - writes JSON to stdout)")
	timeout := fs.Duration("timeout", 30*time.Second, "with -update: timeout per HTTP request")
	allowMissing := fs.Bool("allow-missing", false, "with -update: still write when a provider fails, keeping only the providers that answered")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *update {
		if *path != "" {
			return fmt.Errorf("-update fetches a fresh table from the providers; use -o to choose where to write it (-verifiers only selects a file to read)")
		}
		ctx, cancel := context.WithTimeout(context.Background(), max(5*(*timeout), 2*time.Minute))
		defer cancel()
		client := &http.Client{Timeout: *timeout}
		// Progress goes to stderr so `-o -` (or a shell redirect) is pure JSON.
		data, doc, err := fetcher.Update(ctx, client, fetcher.DefaultSources(), *allowMissing, os.Stderr)
		if err != nil {
			return err
		}
		if *out == "-" {
			if _, err := os.Stdout.Write(data); err != nil {
				return err
			}
		} else if err := fetcher.WriteFile(*out, data); err != nil {
			return err
		}
		target := *out
		if target == "-" {
			target = "stdout"
		}
		fmt.Fprintf(os.Stderr, "\nwrote %s: %d providers, %d ranges\n", target, len(doc.Providers), fetcher.CountRanges(doc))
		return nil
	}
	if *out != "-" {
		return fmt.Errorf("-o only applies together with -update")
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
	if age, ok := refresh.SnapshotAge(set, time.Now()); ok {
		days := int(age.Hours() / 24)
		unit := "days"
		if days == 1 {
			unit = "day"
		}
		fmt.Fprintf(tw, "snapshot age\t%d %s\n", days, unit)
	} else {
		fmt.Fprintf(tw, "snapshot age\tunknown (no generated date)\n")
	}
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
	fmt.Fprintln(os.Stdout, "Refresh a range table file with `blink verifiers -update -o verifiers.json`, or rebuild the bundled snapshot with `make verifiers`.")
	if w := refresh.StaleWarning(set, defaultVerifiersMaxAge, time.Now()); w != "" {
		fmt.Fprintf(os.Stdout, "\nwarning: %s\n", w)
	}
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

type stringListFlag []string

func (l *stringListFlag) String() string { return strings.Join(*l, ",") }
func (l *stringListFlag) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func cmdBuiltins(args []string) error {
	if len(args) == 0 || args[0] == "list" {
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "builtin\tsummary")
		for _, b := range builtins.List() {
			fmt.Fprintf(tw, "%s\t%s\n", b.Name, b.Summary)
		}
		tw.Flush()
		fmt.Fprintln(os.Stdout, "\nUse in policy rules: - import: builtin:<name> (or run `blink builtins <name>` to print the YAML).")
		return nil
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: blink builtins [list | <name>]")
	}
	data, err := builtins.Read(args[0])
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}
