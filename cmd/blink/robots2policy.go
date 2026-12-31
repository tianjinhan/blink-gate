package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tianjinhan/blink-gate/internal/robots2policy"
)

func cmdRobots2Policy(args []string) error {
	fs := flag.NewFlagSet("robots2policy", flag.ContinueOnError)
	var (
		inputPath = fs.String("input", "-", "robots.txt source: local file path, http(s) URL, or - for stdin (default -)")
		userAgent = fs.String("user-agent", "*", "User-agent group to convert (exact token match, case-insensitive; default *)")
		action    = fs.String("action", "challenge", "action for Disallow rules: allow, challenge or deny (default challenge)")
		mode      = fs.String("mode", "shadow", "policy mode: shadow (default; dry-run first) or enforce")
		defAction = fs.String("default", "allow", "policy default action when nothing matches (default allow)")
		fragment  = fs.Bool("fragment", false, "output only `version: 1` and `rules:` as a fragment for `import:` or -packs-dir (ignores -mode and -default)")
		outPath   string
	)
	fs.StringVar(&outPath, "out", "-", "output YAML path (default - writes stdout; existing files replaced atomically)")
	fs.StringVar(&outPath, "o", "-", "shorthand for -out")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		if *inputPath != "-" {
			return fmt.Errorf("pass robots.txt input either with -input or as a positional argument, not both")
		}
		*inputPath = fs.Arg(0)
	}

	data, err := readRobotsInput(*inputPath)
	if err != nil {
		return err
	}
	out, st, err := robots2policy.Convert(data, robots2policy.Options{
		UserAgent: *userAgent,
		Action:    *action,
		Mode:      *mode,
		Default:   *defAction,
		Fragment:  *fragment,
	})
	if err != nil {
		return err
	}
	for _, w := range st.Warnings {
		fmt.Fprintf(os.Stderr, "robots2policy warning: %s\n", w)
	}
	fmt.Fprintf(os.Stderr, "robots2policy: user-agent=%s groups=%d matched=%d allow=%d disallow=%d skipped_empty=%d skipped_non_path=%d action=%s mode=%s default=%s\n",
		*userAgent, st.Groups, st.MatchedGroups, st.AllowRules, st.DisallowRules, st.SkippedEmpty, st.SkippedNonPath, *action, *mode, *defAction)
	if *fragment {
		fmt.Fprintln(os.Stderr, "robots2policy: fragment mode — reference with `import: <file>` in your policy rules (note: imported rules use the target policy's mode/thresholds)")
	}

	if outPath == "-" || strings.TrimSpace(outPath) == "" {
		_, err := os.Stdout.Write(append(out, '\n'))
		return err
	}
	// Atomic write: create a temp file in the same directory and rename, so a
	// failure never leaves a half-written policy on disk.
	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".robots2policy-*.yaml")
	if err != nil {
		return fmt.Errorf("creating temporary output in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(append(out, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, outPath)
}

const maxRobotsBytes = 16 << 20

func readRobotsInput(in string) ([]byte, error) {
	if strings.HasPrefix(in, "http://") || strings.HasPrefix(in, "https://") {
		cl := &http.Client{Timeout: 15 * time.Second}
		req, err := http.NewRequest(http.MethodGet, in, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "blink-gate-robots2policy")
		resp, err := cl.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetching robots.txt from %s: %w", in, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetching robots.txt from %s: unexpected HTTP status %s", in, resp.Status)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxRobotsBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxRobotsBytes {
			return nil, fmt.Errorf("robots.txt from %s exceeds %d MiB limit", in, maxRobotsBytes>>20)
		}
		return data, nil
	}
	if in == "-" || in == "" {
		return io.ReadAll(io.LimitReader(os.Stdin, maxRobotsBytes+1))
	}
	data, err := os.ReadFile(in)
	if err != nil {
		return nil, fmt.Errorf("reading robots.txt %s: %w", in, err)
	}
	if len(data) > maxRobotsBytes {
		return nil, fmt.Errorf("robots.txt %s exceeds %d MiB limit", in, maxRobotsBytes>>20)
	}
	return data, nil
}
