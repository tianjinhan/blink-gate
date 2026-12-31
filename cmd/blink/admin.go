package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

func cmdAdmin(args []string) error {
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	socket := fs.String("socket", "", "absolute path to the running server's -admin-socket (required)")
	asJSON := fs.Bool("json", false, "print raw JSON responses")
	ttl := fs.String("ttl", "30m", "with ban: temporary ban duration (default 30m, max 720h)")
	action := fs.String("action", "deny", "with ban: action to apply (deny or challenge)")
	reason := fs.String("reason", "", "with ban: optional reason recorded in logs")
	all := fs.Bool("all", false, "with unban or reset: apply to all entries")
	limit := fs.Int("limit", 50, "with bans: max top behavior-score entries to show (1..500)")
	timeout := fs.Duration("timeout", 5*time.Second, "HTTP request timeout over the unix socket")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `Usage: blink admin -socket <path> <command> [args]

Local-only management of a running blink serve instance over its Unix socket.

Commands:
  status                        server, policy and tracker summary
  rules                         rules with decided / enforced / simulated counters
  bans                          active manual bans and top behavior scores
  ban <ip-or-cidr>              add a temporary manual ban (-ttl, -action, -reason)
  unban <ip-or-cidr> | -all     remove manual ban(s)
  reset <ip-or-cidr> | -all     clear accumulated behavior score(s)

Options:
  -socket <path>   admin socket path (must match serve -admin-socket)
  -json            print JSON instead of aligned text
  -ttl <dur>       ban duration (default 30m)
  -action <act>    ban action: deny (default) or challenge
  -reason <text>   ban reason recorded in the note/log field
  -all             unban/reset all entries
  -limit <n>       max behavior rows for bans (default 50)
`)
	}
	if err := fs.Parse(normalizeAdminArgs(args, fs)); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) > 2 {
		return fmt.Errorf("unexpected extra argument %q (expected: <command> [ip-or-cidr])", rest[2])
	}
	if strings.TrimSpace(*socket) == "" {
		return fmt.Errorf("-socket is required (the -admin-socket path passed to blink serve)")
	}
	if len(rest) == 0 {
		fs.Usage()
		return fmt.Errorf("an admin subcommand is required")
	}
	sub := rest[0]
	arg1 := ""
	if len(rest) > 1 {
		arg1 = rest[1]
	}
	switch sub {
	case "ban", "unban", "reset":
		// target IP/CIDR allowed via arg1
	default:
		if arg1 != "" {
			return fmt.Errorf("%s does not take a positional argument (got %q)", sub, arg1)
		}
	}

	type callSpec struct {
		method string
		path   string
		body   any
	}
	var call callSpec
	switch sub {
	case "status":
		call = callSpec{http.MethodGet, "/v1/status", nil}
	case "rules":
		call = callSpec{http.MethodGet, "/v1/rules", nil}
	case "bans", "list":
		if *limit < 1 || *limit > 500 {
			return fmt.Errorf("-limit must be between 1 and 500")
		}
		call = callSpec{http.MethodGet, fmt.Sprintf("/v1/bans?limit=%d", *limit), nil}
	case "ban":
		if arg1 == "" {
			return fmt.Errorf("ban requires an IP address or CIDR argument")
		}
		call = callSpec{http.MethodPost, "/v1/ban", map[string]any{
			"target": arg1, "ttl": *ttl, "action": *action, "reason": *reason,
		}}
	case "unban":
		if arg1 == "" && !*all {
			return fmt.Errorf("unban requires an IP/CIDR or -all")
		}
		call = callSpec{http.MethodPost, "/v1/unban", map[string]any{"target": arg1, "all": *all}}
	case "reset":
		if arg1 == "" && !*all {
			return fmt.Errorf("reset requires an IP/CIDR or -all")
		}
		call = callSpec{http.MethodPost, "/v1/behavior/reset", map[string]any{"target": arg1, "all": *all}}
	default:
		fs.Usage()
		return fmt.Errorf("unknown admin subcommand %q", sub)
	}

	raw, err := callAdminSocket(*socket, *timeout, call.method, call.path, call.body)
	if err != nil {
		return err
	}
	if *asJSON {
		var buf bytes.Buffer
		if err := json.Indent(&buf, raw, "", "  "); err == nil {
			fmt.Println(buf.String())
		} else {
			fmt.Println(strings.TrimSpace(string(raw)))
		}
		return nil
	}
	return printAdminResult(sub, raw)
}

func callAdminSocket(socket string, timeout time.Duration, method, path string, body any) ([]byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://blink-admin"+path, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connecting to admin socket %s: %w (is blink serve running with -admin-socket?)", socket, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var eb struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &eb) == nil && eb.Error != "" {
			return nil, fmt.Errorf("admin API returned %d: %s", resp.StatusCode, eb.Error)
		}
		return nil, fmt.Errorf("admin API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func printAdminResult(sub string, raw []byte) error {
	switch sub {
	case "status":
		var s map[string]any
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		fmt.Printf("version=%v mode=%v default=%v rules=%v policy_sha256=%v\n", s["version"], s["mode"], s["default"], s["rules"], s["policy_short_hash"])
		fmt.Printf("behavior_enabled=%v behavior_tracked=%v manual_bans=%v uptime_sec=%v\n", s["behavior_enabled"], s["behavior_tracked"], s["manual_bans"], s["uptime_sec"])
		return nil
	case "rules":
		var s struct {
			Rules []struct {
				Name       string  `json:"name"`
				Action     string  `json:"action"`
				IsWeight   bool    `json:"is_weight"`
				Weight     int     `json:"weight"`
				Simulation bool    `json:"simulation"`
				SimRatio   float64 `json:"simulation_ratio"`
				Decided    uint64  `json:"decided"`
				Enforced   uint64  `json:"enforced"`
				Simulated  uint64  `json:"simulated"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "RULE\tACTION\tDECIDED\tENFORCED\tSIMULATED\tSIM")
		for _, r := range s.Rules {
			act := r.Action
			if r.IsWeight {
				act = fmt.Sprintf("weight(%+d)", r.Weight)
			}
			sim := "-"
			if r.Simulation {
				sim = fmt.Sprintf("ratio=%g", r.SimRatio)
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%s\n", r.Name, act, r.Decided, r.Enforced, r.Simulated, sim)
		}
		return tw.Flush()
	case "bans", "list":
		var s struct {
			Bans []struct {
				Target    string `json:"target"`
				Action    string `json:"action"`
				Reason    string `json:"reason"`
				Remaining int64  `json:"remaining_sec"`
			} `json:"bans"`
			Behavior []struct {
				Key    string  `json:"key"`
				Score  float64 `json:"score"`
				Reason string  `json:"last_event"`
			} `json:"behavior"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "MANUAL TARGET\tACTION\tREMAINING_SEC\tREASON")
		for _, b := range s.Bans {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", b.Target, b.Action, b.Remaining, b.Reason)
		}
		if len(s.Bans) == 0 {
			fmt.Fprintln(tw, "(none)\t-\t-\t-")
		}
		fmt.Fprintln(tw, "\nBEHAVIOR KEY\tSCORE\tLAST_EVENT")
		for _, b := range s.Behavior {
			fmt.Fprintf(tw, "%s\t%.2f\t%s\n", b.Key, b.Score, b.Reason)
		}
		if len(s.Behavior) == 0 {
			fmt.Fprintln(tw, "(none)\t0\t-")
		}
		return tw.Flush()
	case "ban":
		var b struct {
			Target    string `json:"target"`
			Action    string `json:"action"`
			ExpiresAt string `json:"expires_at"`
		}
		if err := json.Unmarshal(raw, &b); err != nil {
			return err
		}
		fmt.Printf("banned target=%s action=%s expires_at=%s\n", b.Target, b.Action, b.ExpiresAt)
		fmt.Println("note: candidate verdict is admin-ban; on-wire enforcement still follows server mode and enforce_ratio")
		return nil
	case "unban":
		var s struct {
			Removed int `json:"removed"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		fmt.Printf("removed=%d\n", s.Removed)
		return nil
	case "reset":
		var s struct {
			Reset int `json:"reset"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		fmt.Printf("behavior entries reset: %d\n", s.Reset)
		return nil
	}
	fmt.Println(string(raw))
	return nil
}

// normalizeAdminArgs lets callers write flags before or after the subcommand and
// target (stdlib flag stops at the first non-flag token). It moves recognized
// flags (and their values) ahead of positional arguments and rejects extras.
func normalizeAdminArgs(args []string, fs *flag.FlagSet) []string {
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
			}
			f := fs.Lookup(name)
			if f == nil {
				flagArgs = append(flagArgs, a)
				continue
			}
			flagArgs = append(flagArgs, a)
			_, _, hasInlineVal := strings.Cut(a, "=")
			if hasInlineVal {
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				flagArgs = append(flagArgs, args[i+1])
				i++
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	return append(flagArgs, posArgs...)
}
