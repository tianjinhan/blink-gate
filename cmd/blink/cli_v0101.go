package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"text/tabwriter"

	"github.com/tianjinhan/blink-gate/internal/policytest"
	"github.com/tianjinhan/blink-gate/internal/replay"
)

// writeAtomicFile writes data to a temp file in the target directory, chmods it
// to perm and renames it over path so readers never see a half-written report.
func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".blink-out-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func cmdTest(args []string) error {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print machine-readable JSON results to stdout")
	failOnUncovered := fs.Bool("fail-on-uncovered", false, "exit non-zero when any rule has zero coverage")
	verifiersPath := fs.String("verifiers", "", "range table JSON file; empty uses the compiled-in snapshot")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := fs.Args()
	if len(paths) == 0 {
		if st, err := os.Stat("tests"); err == nil && st.IsDir() {
			paths = []string{"tests"}
		} else {
			return fmt.Errorf("usage: blink test <file.test.yaml|directory> [more...] (or place suites in ./tests)")
		}
	}
	rep, err := policytest.RunPaths(paths, policytest.Options{
		FailOnUncovered: *failOnUncovered, VerifiersPath: *verifiersPath,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		if err := policytest.RenderJSON(os.Stdout, rep); err != nil {
			return err
		}
		if !rep.OK {
			return fmt.Errorf("policy tests failed (%d failed case(s), %d suite error(s))", rep.Failed, len(rep.Errors))
		}
		return nil
	}

	fmt.Printf("policy tests: %d cases (%d passed, %d failed)\n", rep.TotalCases, rep.Passed, rep.Failed)
	for _, serr := range rep.Errors {
		fmt.Printf("  SUITE ERROR %s\n", serr)
	}
	for _, c := range rep.Cases {
		if !c.OK {
			fmt.Printf("  FAIL %s (%s): expected action=%s", c.Name, c.Policy, c.ExpectedAction)
			if c.ExpectedRule != "" && c.ExpectedRule != "*" {
				fmt.Printf(" rule=%s", c.ExpectedRule)
			}
			if c.Err != "" {
				fmt.Printf(" — %s\n", c.Err)
			} else {
				fmt.Printf(", got action=%s rule=%s", c.GotAction, c.GotRule)
				if c.GotScore != 0 {
					fmt.Printf(" score=%d", c.GotScore)
				}
				fmt.Println()
			}
		}
	}
	fmt.Println("\nrule coverage (hard rules count when they decide a case; weight rules when they match):")
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, pc := range rep.Coverage {
		fmt.Fprintf(tw, "  %s\t%d/%d rules (%.0f%%)\n", pc.Policy, pc.CoveredRules, pc.TotalRules, pc.Percent)
		if len(pc.UncoveredRules) > 0 {
			fmt.Fprintf(tw, "    uncovered: %v\n", pc.UncoveredRules)
		}
	}
	tw.Flush()
	if !rep.OK {
		return fmt.Errorf("policy tests failed (%d failed case(s), %d suite error(s))", rep.Failed, len(rep.Errors))
	}
	fmt.Println("PASS")
	return nil
}

var logFormatNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func cmdLogfmt(args []string) error {
	fs := flag.NewFlagSet("logfmt", flag.ContinueOnError)
	name := fs.String("name", replay.SuggestedLogFormatName, "nginx log_format name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !logFormatNameRe.MatchString(*name) {
		return fmt.Errorf("invalid log_format name %q", *name)
	}
	fmt.Printf("# Paste inside the http { ... } block of nginx.conf, then enable with:\n")
	fmt.Printf("#   access_log /var/log/nginx/blink-access.json %s;\n", *name)
	fmt.Printf("# Replay offline with: blink replay -policy policy.yaml -log-format nginx-json -log /var/log/nginx/blink-access.json\n")
	fmt.Println(replay.SuggestedNginxLogFormat(*name))
	return nil
}
