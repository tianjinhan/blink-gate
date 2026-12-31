package challenge

// A brand pack is a directory of appearance files for the challenge page:
// brand.yaml (optional), override.css (optional) and any of working.webp,
// done.webp, fail.webp. Everything is validated and loaded into memory; a pack
// that fails to load leaves the previous appearance in force rather than
// serving half of a theme.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Limits on a brand pack. They exist so that a directory a packaging tool
// happened to dump cannot turn a challenge page into a megabyte download or a
// decompression bomb.
const (
	// MaxBrandImageBytes caps one mascot image (working/done/fail).
	MaxBrandImageBytes = 512 << 10
	// MaxBrandCSSBytes caps override.css.
	MaxBrandCSSBytes = 64 << 10
	// MaxBrandYAMLBytes caps brand.yaml.
	MaxBrandYAMLBytes = 32 << 10
	// MaxBrandImageEdge is the longest allowed side of a mascot image.
	MaxBrandImageEdge = 1024
	// MinBrandImageEdge is the shortest allowed side of a mascot image.
	MinBrandImageEdge = 16
	// MaxBrandStringLen caps one line of replacement text.
	MaxBrandStringLen = 400
)

// brandVariants are the three states the page can show.
var brandVariants = []string{"working", "done", "fail"}

// brandAsset is one validated file from a pack (or from the binary).
type brandAsset struct {
	File        string
	Data        []byte
	ContentType string
	Version     string
}

// pageURL builds a cache-busted URL for the asset. The version is the content
// hash, so replacing a file changes the URL and no visitor keeps the old image
// — the failure mode that a long-lived Cache-Control header causes elsewhere.
func (a brandAsset) pageURL(prefix string) string {
	return prefix + a.File + "?v=" + a.Version
}

// Brand is a loaded brand pack.
type Brand struct {
	// Dir is the absolute, symlink-resolved directory the pack came from.
	Dir string
	// Theme is "capybara" or "clean"; empty keeps the configured theme.
	Theme string
	// SiteName overrides the eyebrow label above the card.
	SiteName string
	// FooterText is shown in small type under the card.
	FooterText string
	// ContactURL is an https: or mailto: link shown next to FooterText.
	ContactURL string
	// ContactLabel is the link text for ContactURL.
	ContactLabel string
	// FooterBy is the credit line under FooterText ("Made by …").
	FooterBy string
	// FooterByURL turns FooterBy into a link. https: only.
	FooterByURL string
	// Lang pins the page language of the pack itself: "en", "zh-CN" or empty
	// to keep following the browser. -challenge-lang still wins over it.
	Lang string
	// HideMascot drops the illustration but keeps everything else.
	HideMascot bool
	// CSS is the contents of override.css, appended after the theme.
	CSS string
	// Images holds whichever of working/done/fail the pack supplied.
	Images map[string]brandAsset
	// Strings holds per-language replacements for the page copy.
	Strings map[string]map[string]string
}

type brandFile struct {
	Theme        string                       `yaml:"theme"`
	SiteName     string                       `yaml:"site_name"`
	FooterText   string                       `yaml:"footer_text"`
	ContactURL   string                       `yaml:"contact_url"`
	ContactLabel string                       `yaml:"contact_label"`
	FooterBy     string                       `yaml:"footer_by"`
	FooterByURL  string                       `yaml:"footer_by_url"`
	Lang         string                       `yaml:"lang"`
	HideMascot   bool                         `yaml:"hide_mascot"`
	Strings      map[string]map[string]string `yaml:"strings"`
}

// brandStringKeys maps a brand.yaml key to the copy it replaces. Anything not
// listed here is refused, so a typo fails the load instead of being ignored.
var brandStringKeys = map[string]func(*stringsUI, string){
	"title":          func(s *stringsUI, v string) { s.Title = v },
	"heading":        func(s *stringsUI, v string) { s.Heading = v },
	"lead":           func(s *stringsUI, v string) { s.Lead = v },
	"starting":       func(s *stringsUI, v string) { s.Starting = v },
	"verifying":      func(s *stringsUI, v string) { s.verifying = v },
	"retrying":       func(s *stringsUI, v string) { s.retrying = v },
	"manual_hint":    func(s *stringsUI, v string) { s.manualHint = v },
	"retry":          func(s *stringsUI, v string) { s.Retry = v },
	"passed":         func(s *stringsUI, v string) { s.Passed = v },
	"quiz_toggle":    func(s *stringsUI, v string) { s.QuizToggle = v },
	"quiz_heading":   func(s *stringsUI, v string) { s.QuizHeading = v },
	"quiz_lead":      func(s *stringsUI, v string) { s.QuizLead = v },
	"quiz_label":     func(s *stringsUI, v string) { s.QuizLabel = v },
	"quiz_submit":    func(s *stringsUI, v string) { s.QuizSubmit = v },
	"err_wrong":      func(s *stringsUI, v string) { s.ErrWrong = v },
	"err_too_fast":   func(s *stringsUI, v string) { s.ErrTooFast = v },
	"err_expired":    func(s *stringsUI, v string) { s.ErrExpired = v },
	"err_bad_token":  func(s *stringsUI, v string) { s.ErrBadToken = v },
	"err_rate":       func(s *stringsUI, v string) { s.ErrRate = v },
	"cookie_blocked": func(s *stringsUI, v string) { s.CookieBlocked = v },
	"explain_title":  func(s *stringsUI, v string) { s.ExplainTitle = v },
	"explain_body":   func(s *stringsUI, v string) { s.ExplainBody = v },
	"contact":        func(s *stringsUI, v string) { s.Contact = v },
}

// LoadBrand reads and validates a brand pack directory. brand.yaml,
// override.css and the images are all optional: a directory holding only
// override.css is a valid pack that recolours the built-in page.
func LoadBrand(dir string) (*Brand, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("brand: %s: %w", dir, err)
	}
	root, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("brand: %s: %w", dir, err)
	}
	st, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("brand: %s: %w", dir, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("brand: %s is not a directory", dir)
	}

	b := &Brand{Dir: root, Images: map[string]brandAsset{}, Strings: map[string]map[string]string{}}

	if err := b.loadYAML(root); err != nil {
		return nil, err
	}
	if err := b.loadCSS(root); err != nil {
		return nil, err
	}
	if err := b.loadImages(root); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Brand) loadYAML(root string) error {
	raw, err := readBrandFile(root, "brand.yaml", MaxBrandYAMLBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var f brandFile
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("brand: brand.yaml: %w", err)
	}

	switch f.Theme {
	case "", "capybara", "clean":
		b.Theme = f.Theme
	default:
		return fmt.Errorf("brand: brand.yaml: theme must be capybara or clean, got %q", f.Theme)
	}

	if err := checkBrandText("site_name", f.SiteName, 80); err != nil {
		return err
	}
	if err := checkBrandText("footer_text", f.FooterText, 120); err != nil {
		return err
	}
	if err := checkBrandText("contact_label", f.ContactLabel, 40); err != nil {
		return err
	}
	if err := checkBrandText("footer_by", f.FooterBy, 80); err != nil {
		return err
	}
	if f.ContactURL != "" {
		if err := checkBrandURL("contact_url", f.ContactURL, true); err != nil {
			return err
		}
	}
	if f.FooterByURL != "" {
		if err := checkBrandURL("footer_by_url", f.FooterByURL, false); err != nil {
			return err
		}
	}
	if f.Lang != "" {
		lang, err := normalizeBrandLang(f.Lang)
		if err != nil {
			return err
		}
		b.Lang = lang
	}
	b.SiteName, b.FooterText, b.ContactURL, b.ContactLabel = f.SiteName, strings.TrimSpace(f.FooterText), f.ContactURL, f.ContactLabel
	b.FooterBy, b.FooterByURL = strings.TrimSpace(f.FooterBy), f.FooterByURL
	b.HideMascot = f.HideMascot

	for lang, entries := range f.Strings {
		key, err := normalizeBrandLang(lang)
		if err != nil {
			return err
		}
		if len(b.Strings[key]) != 0 {
			return fmt.Errorf("brand: brand.yaml: language %q is listed twice", key)
		}
		if len(entries) == 0 {
			continue
		}
		out := make(map[string]string, len(entries))
		for name, value := range entries {
			if _, ok := brandStringKeys[name]; !ok {
				return fmt.Errorf("brand: brand.yaml: strings.%s: unknown key %q", lang, name)
			}
			if err := checkBrandText("strings."+lang+"."+name, value, MaxBrandStringLen); err != nil {
				return err
			}
			out[name] = value
		}
		b.Strings[key] = out
	}
	return nil
}

func (b *Brand) loadCSS(root string) error {
	raw, err := readBrandFile(root, "override.css", MaxBrandCSSBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !utf8.Valid(raw) {
		return fmt.Errorf("brand: override.css is not valid UTF-8")
	}
	css := string(raw)
	// The stylesheet is inlined inside <style> with the page nonce, so the one
	// thing it must never contain is a way to close that element.
	low := strings.ToLower(css)
	for _, bad := range []string{"</style", "<script", "<!--"} {
		if strings.Contains(low, bad) {
			return fmt.Errorf("brand: override.css contains %q, which cannot be inlined into the page", bad)
		}
	}
	b.CSS = css
	return nil
}

func (b *Brand) loadImages(root string) error {
	for _, variant := range brandVariants {
		loaded := false
		for _, ext := range []string{".webp", ".png"} {
			name := variant + ext
			raw, err := readBrandFile(root, name, MaxBrandImageBytes)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			ct, w, h, err := sniffImage(raw, ext)
			if err != nil {
				return fmt.Errorf("brand: %s: %w", name, err)
			}
			if w > MaxBrandImageEdge || h > MaxBrandImageEdge || w < MinBrandImageEdge || h < MinBrandImageEdge {
				return fmt.Errorf("brand: %s is %dx%d; each side must be between %d and %d pixels",
					name, w, h, MinBrandImageEdge, MaxBrandImageEdge)
			}
			b.Images[variant] = brandAsset{File: name, Data: raw, ContentType: ct, Version: assetVersion(raw)}
			loaded = true
			break
		}
		if loaded {
			continue
		}
	}
	return nil
}

// checkBrandText refuses control characters and absurd lengths in copy that
// ends up in the page. Text is always rendered escaped; this is about layout
// and about not smuggling a terminal escape into a log line.
func checkBrandText(field, value string, max int) error {
	if value == "" {
		return nil
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("brand: brand.yaml: %s is not valid UTF-8", field)
	}
	if n := utf8.RuneCountInString(value); n > max {
		return fmt.Errorf("brand: brand.yaml: %s is %d characters, limit %d", field, n, max)
	}
	for _, r := range value {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return fmt.Errorf("brand: brand.yaml: %s contains a control character", field)
		}
	}
	return nil
}

func checkBrandURL(field, raw string, allowMailto bool) error {
	if len(raw) > 512 {
		return fmt.Errorf("brand: brand.yaml: %s is longer than 512 bytes", field)
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return fmt.Errorf("brand: brand.yaml: %s contains a space or control character", field)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("brand: brand.yaml: %s: %w", field, err)
	}
	if u.Scheme == "https" || (allowMailto && u.Scheme == "mailto") {
		return nil
	}
	if u.Scheme == "" {
		if allowMailto {
			return fmt.Errorf("brand: brand.yaml: %s needs an https:// or mailto: scheme", field)
		}
		return fmt.Errorf("brand: brand.yaml: %s needs an https:// scheme", field)
	}
	if allowMailto {
		return fmt.Errorf("brand: brand.yaml: %s scheme %q is not allowed (use https or mailto)", field, u.Scheme)
	}
	return fmt.Errorf("brand: brand.yaml: %s scheme %q is not allowed (use https)", field, u.Scheme)
}

func normalizeBrandLang(lang string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "en", "en-us", "en-gb":
		return "en", nil
	case "zh", "zh-cn", "zh-hans":
		return "zh-CN", nil
	default:
		return "", fmt.Errorf("brand: brand.yaml: strings.%s is not a language the page speaks (use en or zh-CN)", lang)
	}
}

// readBrandFile reads one file from the pack, refusing anything that resolves
// outside the directory (a symlink to /etc/shadow) or that is not a plain file.
func readBrandFile(root, name string, max int64) ([]byte, error) {
	path := filepath.Join(root, name)
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if !withinDir(root, real) {
		return nil, fmt.Errorf("brand: %s resolves outside the pack directory", name)
	}
	st, err := os.Stat(real)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("brand: %s is not a regular file", name)
	}
	if st.Size() > max {
		return nil, fmt.Errorf("brand: %s is %d bytes, limit %d", name, st.Size(), max)
	}
	data, err := os.ReadFile(real)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("brand: %s grew past the %d-byte limit while reading", name, max)
	}
	return data, nil
}

func withinDir(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// sniffImage checks the file's magic bytes and reads its dimensions without
// decoding the pixels: a pack is a place where a 40 MB PNG could otherwise be
// handed to every visitor.
func sniffImage(data []byte, ext string) (contentType string, w, h int, err error) {
	switch ext {
	case ".png":
		if len(data) < 8 || !bytes.Equal(data[:8], []byte("\x89PNG\r\n\x1a\n")) {
			return "", 0, 0, errors.New("not a PNG file")
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return "", 0, 0, fmt.Errorf("unreadable PNG: %w", err)
		}
		return "image/png", cfg.Width, cfg.Height, nil
	case ".webp":
		w, h, err := webpSize(data)
		if err != nil {
			return "", 0, 0, err
		}
		return "image/webp", w, h, nil
	default:
		return "", 0, 0, fmt.Errorf("unsupported image type %q (use .webp or .png)", ext)
	}
}

// webpSize reads the canvas size out of a WebP container. Three frame layouts
// exist and all three carry the size in the first few bytes of their chunk:
// VP8X (extended, always present when there is alpha), VP8 (lossy) and VP8L
// (lossless).
func webpSize(data []byte) (int, int, error) {
	if len(data) < 16 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return 0, 0, errors.New("not a WebP file")
	}
	for off := 12; off+8 <= len(data); {
		fourcc := string(data[off : off+4])
		size := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		body := off + 8
		if size < 0 || body+size > len(data) {
			size = len(data) - body
		}
		switch fourcc {
		case "VP8X":
			if size < 10 {
				return 0, 0, errors.New("VP8X chunk is too short")
			}
			w := 1 + int(data[body+4]) + int(data[body+5])<<8 + int(data[body+6])<<16
			h := 1 + int(data[body+7]) + int(data[body+8])<<8 + int(data[body+9])<<16
			return w, h, nil
		case "VP8 ":
			if size < 10 {
				return 0, 0, errors.New("VP8 chunk is too short")
			}
			if data[body+3] != 0x9d || data[body+4] != 0x01 || data[body+5] != 0x2a {
				return 0, 0, errors.New("VP8 frame start code is missing")
			}
			w := int(binary.LittleEndian.Uint16(data[body+6:body+8])) & 0x3fff
			h := int(binary.LittleEndian.Uint16(data[body+8:body+10])) & 0x3fff
			return w, h, nil
		case "VP8L":
			if size < 5 {
				return 0, 0, errors.New("VP8L chunk is too short")
			}
			if data[body] != 0x2f {
				return 0, 0, errors.New("VP8L signature is missing")
			}
			bits := binary.LittleEndian.Uint32(data[body+1 : body+5])
			w := 1 + int(bits&0x3fff)
			h := 1 + int((bits>>14)&0x3fff)
			return w, h, nil
		}
		if size%2 == 1 {
			size++
		}
		off = body + size
	}
	return 0, 0, errors.New("no image frame found in the WebP container")
}

func assetVersion(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:12]
}

// BuiltinMascot returns one of the three illustrations compiled into the
// binary ("working", "done" or "fail"), so `blink brand init` can hand out a
// pack that works before anyone draws anything.
func BuiltinMascot(variant string) ([]byte, bool) {
	data, ok := builtinArt[variant]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), data...), true
}
