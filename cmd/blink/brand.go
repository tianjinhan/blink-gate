package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/tianjinhan/blink-gate/internal/challenge"
)

// brandYAMLTemplate is what `blink brand init` writes: every key the loader
// understands, with the defaults spelled out so the file can be edited in place
// instead of read as documentation.
const brandYAMLTemplate = `# Appearance pack for the blink-gate challenge page.
# Every key is optional. Delete a line and the built-in default comes back.
# The directory is read once at startup and again on SIGHUP; a pack that fails
# to load keeps the previous one serving, so a typo never takes the page down.

# capybara (warm cream, illustration on) or clean (system colours, no art).
theme: capybara

# Pins the page language to en or zh-CN. Empty keeps following the browser,
# and -challenge-lang on the command line overrides this either way.
lang: ""

# Replaces the label above the card. Empty uses the request's Host.
site_name: ""

# One short line under the card.
footer_text: ""

# A second, smaller line under footer_text — a credit. footer_by_url is https:
# only and turns that line into a link.
footer_by: ""
footer_by_url: ""

# Where a visitor can ask about the check. Only https: and mailto: are accepted.
contact_url: ""
contact_label: ""

# Keep the palette and copy but drop the illustration.
hide_mascot: false

# Page copy, per language. The page speaks en and zh-CN.
# Keys: title heading lead starting verifying retrying manual_hint retry passed
#       quiz_toggle quiz_heading quiz_lead quiz_label quiz_submit
#       err_wrong err_too_fast err_expired err_bad_token err_rate
#       explain_title explain_body contact
strings:
  en:
    heading: "Checking your browser"
  zh-CN:
    heading: "正在确认你是真人"
`

// brandCSSTemplate is the starting stylesheet: the variables the built-in
// theme already uses, so a pack can recolour the page without guessing names.
const brandCSSTemplate = `/* Appended after the theme stylesheet, in the same <style> element.
   The built-in themes are written entirely in custom properties, so most packs
   only need to set a few of them. Images sit next to this file and are served
   from /challenge/brand/<name> with a content-hash query string. */

:root {
  --bg1: #fdf6ec;
  --bg2: #f7e9db;
  --card: #fffcf7;
  --ink: #3a2720;
  --muted: #8c6e5b;
  --accent: #c97c3b;
  --accent-strong: #a96228;
  --track: #f0e2d3;
  --border: rgba(120, 80, 45, 0.12);
}

.card {
  border-radius: 22px;
}
`

func cmdBrand(args []string) error {
	if len(args) == 0 {
		return &exitError{code: 2, err: errors.New("usage: blink brand init <dir> [-force] | blink brand lint <dir> [-json] | blink brand preview <dir> [-listen 127.0.0.1:19140]")}
	}
	switch args[0] {
	case "init":
		return cmdBrandInit(args[1:])
	case "lint":
		return cmdBrandLint(args[1:])
	case "preview":
		return cmdBrandPreview(args[1:])
	case "-h", "--help", "help":
		fmt.Print(`blink brand — appearance packs for the built-in challenge page

  blink brand init <dir>       write a working pack: brand.yaml, override.css and
                               the three built-in illustrations, ready to edit
  blink brand lint <dir>       validate a pack offline without serving it
                               (-json prints machine-readable JSON; exit 0 on
                               pass, 1 on invalid pack, 2 on usage error)
  blink brand preview <dir>    serve the pack on loopback with the three states
                               and a button that runs a real check

Serve a pack with: blink serve -challenge -challenge-brand-dir <dir> ...
`)
		return nil
	default:
		return &exitError{code: 2, err: fmt.Errorf("brand: unknown subcommand %q (want init, lint or preview)", args[0])}
	}
}

// brandLintReport is the machine-readable result of `blink brand lint -json`.
type brandLintReport struct {
	OK               bool           `json:"ok"`
	Dir              string         `json:"dir"`
	Theme            string         `json:"theme"` // "" means the server's configured theme
	Lang             string         `json:"lang"`  // "" means browser language negotiation
	Images           []string       `json:"images"`
	OverrideCSSBytes int            `json:"override_css_bytes"`
	CopyOverrides    map[string]int `json:"copy_overrides"`
	Error            string         `json:"error,omitempty"`
}

func cmdBrandLint(args []string) error {
	fs := flag.NewFlagSet("brand lint", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the validation result as JSON to stdout")
	if err := fs.Parse(permuteArgs(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &exitError{code: 2, err: err}
	}
	if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		return &exitError{code: 2, err: errors.New("usage: blink brand lint <dir> [-json]")}
	}
	dir := fs.Arg(0)
	b, err := challenge.LoadBrand(dir)
	if err != nil {
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(brandLintReport{OK: false, Dir: dir, Images: []string{}, CopyOverrides: map[string]int{}, Error: err.Error()})
		}
		return err
	}

	images := make([]string, 0, len(b.Images))
	for name := range b.Images {
		images = append(images, name)
	}
	sort.Strings(images)
	overrides := make(map[string]int, len(b.Strings))
	for lang, m := range b.Strings {
		overrides[lang] = len(m)
	}
	rep := brandLintReport{
		OK:               true,
		Dir:              b.Dir,
		Theme:            b.Theme,
		Lang:             b.Lang,
		Images:           images,
		OverrideCSSBytes: len(b.CSS),
		CopyOverrides:    overrides,
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(rep)
	}

	theme := rep.Theme
	if theme == "" {
		theme = "server default"
	}
	lang := rep.Lang
	if lang == "" {
		lang = "browser negotiation"
	}
	imgLabel := strings.Join(images, ", ")
	if imgLabel == "" {
		imgLabel = "none (all built-in)"
	}
	langs := make([]string, 0, len(overrides))
	for l := range overrides {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	parts := make([]string, 0, len(langs))
	for _, l := range langs {
		parts = append(parts, fmt.Sprintf("%s (%d keys)", l, overrides[l]))
	}
	copyLabel := strings.Join(parts, ", ")
	if copyLabel == "" {
		copyLabel = "none"
	}
	fmt.Printf("brand pack OK: %s\n", rep.Dir)
	fmt.Printf("  theme: %s; lang: %s\n", theme, lang)
	fmt.Printf("  custom images: %s\n", imgLabel)
	fmt.Printf("  override.css: %d bytes; copy overrides: %s\n", rep.OverrideCSSBytes, copyLabel)
	return nil
}

func cmdBrandInit(args []string) error {
	fs := flag.NewFlagSet("brand init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite files that already exist")
	if err := fs.Parse(permuteArgs(fs, args)); err != nil {
		return err
	}
	dir := fs.Arg(0)
	if dir == "" {
		return errors.New("brand init: name the directory to write, e.g. blink brand init /etc/blink/brand")
	}

	files := map[string][]byte{
		"brand.yaml":   []byte(brandYAMLTemplate),
		"override.css": []byte(brandCSSTemplate),
	}
	for _, variant := range []string{"working", "done", "fail"} {
		data, ok := challenge.BuiltinMascot(variant)
		if !ok {
			return fmt.Errorf("brand init: no built-in illustration named %q", variant)
		}
		files[variant+".webp"] = data
	}

	// Check every target before writing any of them: a half-written pack is
	// exactly the state that wastes an operator's next ten minutes.
	if !*force {
		for name := range files {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				return fmt.Errorf("brand init: %s already exists; pass -force to overwrite", filepath.Join(dir, name))
			}
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{"brand.yaml", "override.css", "working.webp", "done.webp", "fail.webp"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, files[name], 0o644); err != nil {
			return err
		}
	}
	abs, _ := filepath.Abs(dir)
	fmt.Printf("wrote a challenge appearance pack to %s\n", abs)
	fmt.Println("  brand.yaml, override.css, working.webp, done.webp, fail.webp")
	fmt.Println()
	fmt.Printf("preview it:  blink brand preview %s\n", dir)
	fmt.Printf("serve it:    blink serve -challenge -challenge-brand-dir %s ...\n", dir)
	return nil
}

func cmdBrandPreview(args []string) error {
	fs := flag.NewFlagSet("brand preview", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:19140", "listen address (loopback only by default)")
	lang := fs.String("lang", "auto", "page language: auto, zh-CN or en")
	bits := fs.Int("bits", 10, "difficulty used by the real-run button, kept low so the preview is quick")
	site := fs.String("site-name", "", "site name shown on the preview page")
	if err := fs.Parse(permuteArgs(fs, args)); err != nil {
		return err
	}
	dir := fs.Arg(0)
	if dir == "" {
		return errors.New("brand preview: name the pack directory, e.g. blink brand preview ./examples/brand/wink-sakura")
	}

	// A throwaway key: the preview issues genuine signed cookies, but they only
	// mean anything inside this process.
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	kr, err := challenge.ParseKeys([]byte("preview=" + base64.StdEncoding.EncodeToString(key)))
	if err != nil {
		return err
	}
	h, err := challenge.New(challenge.Config{
		Keys:       kr,
		Bits:       *bits,
		MobileBits: *bits,
		BrandDir:   dir,
		Lang:       *lang,
		Preview:    true,
		SiteName:   *site,
	})
	if err != nil {
		return err
	}

	dirAbs, images, cssBytes := h.BrandInfo()
	log.Printf("brand pack: %s (images: %s; override.css: %d bytes)", dirAbs, brandImagesLabel(images), cssBytes)
	log.Printf("preview: http://%s/challenge — Working / Done / Fail plus a real run; Ctrl+C stops it", *listen)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			// force=1 so a visitor who just passed sees the page again instead
			// of bouncing between "/" and a redirect off a valid cookie — the
			// loop a real deployment never hits because nginx serves "/" itself.
			http.Redirect(w, r, "/challenge?force=1", http.StatusFound)
			return
		}
		h.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("preview stopped: %v", err)
			stop()
		}
	}()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	return nil
}

// permuteArgs moves positional arguments after the flags. Go's flag package
// stops parsing at the first non-flag argument, but the usage examples put the
// directory first (`blink brand preview ./pack -listen 127.0.0.1:19140`), so
// both orders have to work.
func permuteArgs(fs *flag.FlagSet, args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) < 2 || a[0] != '-' || a == "--" {
			positional = append(positional, a)
			continue
		}
		flags = append(flags, a)
		if strings.Contains(a, "=") {
			continue
		}
		name := strings.TrimLeft(a, "-")
		if f := fs.Lookup(name); f != nil {
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
		}
		if i+1 < len(args) {
			flags = append(flags, args[i+1])
			i++
		}
	}
	return append(flags, positional...)
}
