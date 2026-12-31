package challenge

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func writeBrandFile(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func pngBytes(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: 200, G: 160, B: 120, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestBrandLoadDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()
	writeBrandFile(t, dir, "brand.yaml", []byte(`theme: clean
site_name: example.org
footer_text: "protected by blink-gate"
contact_url: "mailto:ops@example.org"
contact_label: "write to us"
hide_mascot: false
strings:
  en:
    heading: "One moment"
  zh-CN:
    heading: "稍等一下"
`))
	writeBrandFile(t, dir, "override.css", []byte(":root { --accent: #2f6f4f; }\n"))
	writeBrandFile(t, dir, "working.webp", builtinArt["working"])

	b, err := LoadBrand(dir)
	if err != nil {
		t.Fatalf("LoadBrand: %v", err)
	}
	if b.Dir == "" || !filepath.IsAbs(b.Dir) {
		t.Fatalf("Dir should be absolute, got %q", b.Dir)
	}
	if b.Theme != "clean" || b.SiteName != "example.org" || b.HideMascot {
		t.Fatalf("unexpected basics: %+v", b)
	}
	if b.FooterText != "protected by blink-gate" || b.ContactURL != "mailto:ops@example.org" || b.ContactLabel != "write to us" {
		t.Fatalf("unexpected footer: %+v", b)
	}
	if !strings.Contains(b.CSS, "--accent: #2f6f4f") {
		t.Fatalf("override.css not loaded: %q", b.CSS)
	}
	if len(b.Images) != 1 {
		t.Fatalf("only working.webp was supplied, got %d images: %v", len(b.Images), b.Images)
	}
	if got := b.Images["working"].File; got != "working.webp" {
		t.Fatalf("image file name = %q", got)
	}
	if b.Strings["en"]["heading"] != "One moment" || b.Strings["zh-CN"]["heading"] != "稍等一下" {
		t.Fatalf("strings not loaded: %v", b.Strings)
	}
}

func TestBrandEmptyDirectoryIsValid(t *testing.T) {
	b, err := LoadBrand(t.TempDir())
	if err != nil {
		t.Fatalf("an empty pack should load with defaults: %v", err)
	}
	if b.Theme != "" || len(b.Images) != 0 || b.CSS != "" {
		t.Fatalf("empty pack should keep every default: %+v", b)
	}
}

func TestBrandRejectsBadPacks(t *testing.T) {
	cases := []struct {
		name string
		file string
		data []byte
		want string
	}{
		{"unknown yaml key", "brand.yaml", []byte("tema: clean\n"), "field tema not found"},
		{"bad theme", "brand.yaml", []byte("theme: neon\n"), "theme must be capybara or clean"},
		{"bad language", "brand.yaml", []byte("strings:\n  fr:\n    heading: Bonjour\n"), "not a language"},
		{"unknown string key", "brand.yaml", []byte("strings:\n  en:\n    headnig: typo\n"), "unknown key"},
		{"script contact url", "brand.yaml", []byte("contact_url: \"javascript:alert(1)\"\n"), "not allowed"},
		{"relative contact url", "brand.yaml", []byte("contact_url: \"//evil.example/x\"\n"), "needs an https:// or mailto: scheme"},
		{"control char in copy", "brand.yaml", []byte("site_name: \"a\\u0001b\"\n"), "control character"},
		{"style breakout", "override.css", []byte("body{}</style><script>alert(1)</script>"), "cannot be inlined"},
		{"not a png", "working.png", []byte("this is not a png at all"), "not a PNG"},
		{"not a webp", "done.webp", []byte("RIFFxxxxWEBP trailing junk"), "WebP"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeBrandFile(t, dir, tc.file, tc.data)
			_, err := LoadBrand(dir)
			if err == nil {
				t.Fatalf("expected the pack to be refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q should mention %q", err, tc.want)
			}
		})
	}
}

func TestBrandRefusesOversizedAndEscapingFiles(t *testing.T) {
	dir := t.TempDir()
	writeBrandFile(t, dir, "working.webp", bytes.Repeat([]byte("x"), MaxBrandImageBytes+1))
	if _, err := LoadBrand(dir); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("an oversized image should be refused, got %v", err)
	}

	outer := t.TempDir()
	outside := filepath.Join(outer, "huge.png")
	if err := os.WriteFile(outside, pngBytes(t, 32, 32), 0o644); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(outer, "pack")
	if err := os.Mkdir(linkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(linkDir, "done.png")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := LoadBrand(linkDir); err == nil || !strings.Contains(err.Error(), "outside the pack directory") {
		t.Fatalf("a symlink out of the pack should be refused, got %v", err)
	}
}

func TestBrandImageDimensions(t *testing.T) {
	dir := t.TempDir()
	writeBrandFile(t, dir, "working.png", pngBytes(t, MaxBrandImageEdge+8, 64))
	if _, err := LoadBrand(dir); err == nil || !strings.Contains(err.Error(), "between") {
		t.Fatalf("an image wider than the limit should be refused, got %v", err)
	}

	ok := t.TempDir()
	writeBrandFile(t, ok, "working.png", pngBytes(t, 128, 96))
	b, err := LoadBrand(ok)
	if err != nil {
		t.Fatalf("a 128x96 PNG should load: %v", err)
	}
	if b.Images["working"].ContentType != "image/png" {
		t.Fatalf("content type = %q", b.Images["working"].ContentType)
	}
}

func TestWebpSizeReadsEveryLayout(t *testing.T) {
	// The illustrations compiled into the binary are VP8X (they carry alpha),
	// so this also checks that the art we ship is what the page claims.
	for variant, data := range builtinArt {
		w, h, err := webpSize(data)
		if err != nil {
			t.Fatalf("%s: %v", variant, err)
		}
		if w != 384 || h != 384 {
			t.Fatalf("%s is %dx%d, want 384x384", variant, w, h)
		}
	}

	vp8x := make([]byte, 30)
	copy(vp8x, "RIFF")
	binary.LittleEndian.PutUint32(vp8x[4:], 22)
	copy(vp8x[8:], "WEBP")
	copy(vp8x[12:], "VP8X")
	binary.LittleEndian.PutUint32(vp8x[16:], 10)
	vp8x[20+0] = 0x10       // alpha present
	vp8x[20+4] = 511 & 0xff // canvas width - 1, little endian, 24 bits
	vp8x[20+5] = (511 >> 8) & 0xff
	vp8x[20+7] = 255 & 0xff // canvas height - 1
	vp8x[20+8] = 255 >> 8
	if w, h, err := webpSize(vp8x); err != nil || w != 512 || h != 256 {
		t.Fatalf("VP8X: %dx%d %v", w, h, err)
	}

	vp8 := make([]byte, 30)
	copy(vp8, "RIFF")
	copy(vp8[8:], "WEBP")
	copy(vp8[12:], "VP8 ")
	binary.LittleEndian.PutUint32(vp8[16:], 10)
	vp8[20+3], vp8[20+4], vp8[20+5] = 0x9d, 0x01, 0x2a
	binary.LittleEndian.PutUint16(vp8[20+6:], 320)
	binary.LittleEndian.PutUint16(vp8[20+8:], 240)
	if w, h, err := webpSize(vp8); err != nil || w != 320 || h != 240 {
		t.Fatalf("VP8: %dx%d %v", w, h, err)
	}

	vp8l := make([]byte, 30)
	copy(vp8l, "RIFF")
	copy(vp8l[8:], "WEBP")
	copy(vp8l[12:], "VP8L")
	binary.LittleEndian.PutUint32(vp8l[16:], 5)
	vp8l[20] = 0x2f
	bits := uint32(1023) | uint32(767)<<14
	binary.LittleEndian.PutUint32(vp8l[21:], bits)
	if w, h, err := webpSize(vp8l); err != nil || w != 1024 || h != 768 {
		t.Fatalf("VP8L: %dx%d %v", w, h, err)
	}

	if _, _, err := webpSize([]byte("RIFF....WEBPjunk")); err == nil {
		t.Fatal("a WebP without any frame chunk should be refused")
	}
}

func TestBrandPageRendersPackAndHotReload(t *testing.T) {
	dir := t.TempDir()
	writeBrandFile(t, dir, "brand.yaml", []byte(`site_name: pack.example
footer_text: "kept small"
contact_url: "https://example.org/why"
contact_label: "ask why"
strings:
  en:
    heading: "Pack heading"
    explain_title: "Pack explainer"
`))
	writeBrandFile(t, dir, "override.css", []byte(":root { --accent: #123456; }\n"))
	writeBrandFile(t, dir, "done.webp", builtinArt["done"])

	h := testHandler(t, func(c *Config) {
		c.BrandDir = dir
		c.Lang = "en"
	})

	page := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", "/challenge", nil))
		return rr
	}

	rr := page()
	body := rr.Body.String()
	if !strings.Contains(body, "Pack heading") || !strings.Contains(body, "Pack explainer") {
		t.Fatalf("brand copy not used: %s", body[:500])
	}
	if !strings.Contains(body, "pack.example") || !strings.Contains(body, `href="https://example.org/why"`) {
		t.Fatalf("brand site name / contact link missing")
	}
	if !strings.Contains(body, "--accent: #123456") {
		t.Fatal("override.css not inlined")
	}
	// Only done.webp came from the pack; working and fail fall back to the
	// illustrations in the binary.
	if !strings.Contains(body, "/challenge/brand/done.webp?v=") {
		t.Fatal("pack illustration should be served from /challenge/brand/")
	}
	if !strings.Contains(body, "/challenge/art/working.webp?v=") {
		t.Fatal("missing pack art should fall back to the built-in illustration")
	}

	assetURL := regexpMatch(t, body, `/challenge/brand/done\.webp\?v=[0-9a-f]{12}`)
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, httptest.NewRequest("GET", assetURL, nil))
	if rr2.Code != http.StatusOK || rr2.Header().Get("Content-Type") != "image/webp" {
		t.Fatalf("brand asset: %d %q", rr2.Code, rr2.Header().Get("Content-Type"))
	}
	if !strings.Contains(rr2.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("a hash-carrying URL should be permanently cacheable: %q", rr2.Header().Get("Cache-Control"))
	}
	etag := rr2.Header().Get("ETag")
	cond := httptest.NewRequest("GET", assetURL, nil)
	cond.Header.Set("If-None-Match", etag)
	rr3 := httptest.NewRecorder()
	h.ServeHTTP(rr3, cond)
	if rr3.Code != http.StatusNotModified {
		t.Fatalf("revalidation should be a 304, got %d", rr3.Code)
	}

	// A broken edit is refused and the pack in force keeps serving.
	writeBrandFile(t, dir, "override.css", []byte("body{}</style>"))
	if err := h.ReloadBrand(); err == nil {
		t.Fatal("a stylesheet that closes <style> should refuse the reload")
	}
	if !strings.Contains(page().Body.String(), "--accent: #123456") {
		t.Fatal("a refused reload must keep the previous pack serving")
	}

	// A good edit lands on the next request, and the asset hash changes with it.
	writeBrandFile(t, dir, "override.css", []byte(":root { --accent: #654321; }\n"))
	newArt := pngBytes(t, 200, 200)
	writeBrandFile(t, dir, "done.png", newArt)
	if err := os.Remove(filepath.Join(dir, "done.webp")); err != nil {
		t.Fatal(err)
	}
	if err := h.ReloadBrand(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	reloaded := page().Body.String()
	if !strings.Contains(reloaded, "--accent: #654321") {
		t.Fatal("a reloaded pack should replace the stylesheet")
	}
	if !strings.Contains(reloaded, "/challenge/brand/done.png?v=") {
		t.Fatal("the reloaded pack should serve done.png")
	}
	oldVer := assetURL[strings.Index(assetURL, "v=")+2:]
	newVer := regexpMatch(t, reloaded, `/challenge/brand/done\.png\?v=[0-9a-f]{12}`)
	newVer = newVer[strings.Index(newVer, "v=")+2:]
	if oldVer == newVer {
		t.Fatal("a replaced illustration must get a new content hash")
	}
}

// regexpMatch returns the first match of re in s, failing the test otherwise.
func regexpMatch(t *testing.T, s, re string) string {
	t.Helper()
	m := regexp.MustCompile(re).FindString(s)
	if m == "" {
		t.Fatalf("%q not found in page", re)
	}
	return m
}

func TestBrandAssetRouteRefusesTraversalAndUnknownFiles(t *testing.T) {
	dir := t.TempDir()
	writeBrandFile(t, dir, "working.webp", builtinArt["working"])
	h := testHandler(t, func(c *Config) { c.BrandDir = dir })

	for _, path := range []string{
		"/challenge/brand/../brand.yaml",
		"/challenge/brand/brand.yaml",
		"/challenge/brand/nope.webp",
		"/challenge/art/nope.webp",
	} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("%s should 404, got %d", path, rr.Code)
		}
	}

	head := httptest.NewRecorder()
	h.ServeHTTP(head, httptest.NewRequest("HEAD", "/challenge/art/working.webp", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD should answer with headers only: %d %d bytes", head.Code, head.Body.Len())
	}

	post := httptest.NewRecorder()
	h.ServeHTTP(post, httptest.NewRequest("POST", "/challenge/art/working.webp", nil))
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST on an asset should be 405, got %d", post.Code)
	}
}

func TestPreviewSwitchOnlyInPreviewMode(t *testing.T) {
	plain := httptest.NewRecorder()
	testHandler(t, nil).ServeHTTP(plain, httptest.NewRequest("GET", "/challenge", nil))
	if strings.Contains(plain.Body.String(), `data-phase="run"`) {
		t.Fatal("the state switcher must not ship on the public page")
	}

	preview := httptest.NewRecorder()
	testHandler(t, func(c *Config) { c.Preview = true }).ServeHTTP(preview, httptest.NewRequest("GET", "/challenge", nil))
	body := preview.Body.String()
	for _, want := range []string{`data-phase="working"`, `data-phase="done"`, `data-phase="fail"`, `data-phase="run"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("preview page missing %s", want)
		}
	}
	if !strings.Contains(body, `"preview":true`) {
		t.Fatal("preview flag should reach the page config")
	}
}

func TestHideMascotKeepsEverythingElse(t *testing.T) {
	dir := t.TempDir()
	writeBrandFile(t, dir, "brand.yaml", []byte("hide_mascot: true\nfooter_text: \"still here\"\n"))
	h := testHandler(t, func(c *Config) { c.BrandDir = dir })
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/challenge", nil))
	body := rr.Body.String()
	if strings.Contains(body, `class="mascot"`) {
		t.Fatal("hide_mascot should drop the illustration")
	}
	if !strings.Contains(body, "still here") {
		t.Fatal("hide_mascot should keep the rest of the card")
	}
}

func TestNegotiateLang(t *testing.T) {
	cases := map[string]string{
		"":                               "en",
		"zh-CN,zh;q=0.9,en;q=0.8":        "zh-CN",
		"en-US,en;q=0.9":                 "en",
		"en;q=0.9, zh-CN;q=0.8":          "en",
		"fr-FR,fr;q=0.9,zh-TW;q=0.5":     "zh-CN",
		"zh;q=0, en;q=0.5":               "en",
		"*":                              "en",
		"de-DE,de;q=0.8,en;q=0.2,zh;q=0": "en",
	}
	for header, want := range cases {
		if got := negotiateLang(header); got != want {
			t.Fatalf("Accept-Language %q → %q, want %q", header, got, want)
		}
	}
}

func TestForcedLanguageOverridesHeader(t *testing.T) {
	h := testHandler(t, func(c *Config) { c.Lang = "zh-CN" })
	req := httptest.NewRequest("GET", "/challenge", nil)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if !strings.Contains(rr.Body.String(), "正在确认你是真人") {
		t.Fatal("-challenge-lang zh-CN should win over the header")
	}
	if !strings.Contains(rr.Body.String(), `lang="zh-CN"`) {
		t.Fatal("html lang attribute should match the forced language")
	}

	if _, err := New(Config{Keys: testKeyring(t, "main="+strings.Repeat("a1", 32)), Lang: "fr"}); err == nil {
		t.Fatal("an unsupported -challenge-lang should be refused")
	}
}

func TestBrandStringsMatchTheLanguageInForce(t *testing.T) {
	dir := t.TempDir()
	writeBrandFile(t, dir, "brand.yaml", []byte("strings:\n  zh-CN:\n    heading: \"请稍候\"\n"))
	h := testHandler(t, func(c *Config) { c.BrandDir = dir; c.Lang = "zh-CN" })
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/challenge", nil))
	if !strings.Contains(rr.Body.String(), "请稍候") {
		t.Fatalf("a zh-CN override should be used for the forced language")
	}

	en := testHandler(t, func(c *Config) { c.BrandDir = dir; c.Lang = "en" })
	rrEn := httptest.NewRecorder()
	en.ServeHTTP(rrEn, httptest.NewRequest("GET", "/challenge", nil))
	if !strings.Contains(rrEn.Body.String(), "Checking your browser") {
		t.Fatal("the English page should keep the default heading")
	}
}

func TestPackLanguagePinsThePage(t *testing.T) {
	dir := t.TempDir()
	writeBrandFile(t, dir, "brand.yaml", []byte(`lang: en
strings:
  en:
    heading: "Pinned copy"
`))
	h := testHandler(t, func(c *Config) { c.BrandDir = dir })

	req := httptest.NewRequest("GET", "/challenge", nil)
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	body := rr.Body.String()
	if !strings.Contains(body, "Pinned copy") || !strings.Contains(body, `lang="en"`) {
		t.Fatalf("a pack-level lang should beat the Accept-Language header: %s", body[:400])
	}

	// The command line still has the last word over the pack.
	forced := testHandler(t, func(c *Config) { c.BrandDir = dir; c.Lang = "zh-CN" })
	rrZh := httptest.NewRecorder()
	forced.ServeHTTP(rrZh, httptest.NewRequest("GET", "/challenge", nil))
	if !strings.Contains(rrZh.Body.String(), `lang="zh-CN"`) {
		t.Fatal("-challenge-lang should override the language pinned by the pack")
	}

	bad := t.TempDir()
	writeBrandFile(t, bad, "brand.yaml", []byte("lang: fr\n"))
	if _, err := LoadBrand(bad); err == nil {
		t.Fatal("an unsupported pack lang should be refused")
	}
}

func TestFooterCreditLine(t *testing.T) {
	dir := t.TempDir()
	writeBrandFile(t, dir, "brand.yaml", []byte(`footer_text: "blink-gate"
footer_by: "Made by JinhanTian"
footer_by_url: "https://github.com/tianjinhan"
`))
	h := testHandler(t, func(c *Config) { c.BrandDir = dir })
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/challenge", nil))
	body := rr.Body.String()
	if !strings.Contains(body, `foot-line foot-by`) || !strings.Contains(body, "Made by JinhanTian") {
		t.Fatalf("credit line missing: %s", body)
	}
	if !strings.Contains(body, `href="https://github.com/tianjinhan"`) || !strings.Contains(body, `rel="noopener noreferrer"`) {
		t.Fatal("the credit line should link to footer_by_url")
	}
	// Without a URL the line stays plain text.
	plain := t.TempDir()
	writeBrandFile(t, plain, "brand.yaml", []byte("footer_by: \"Made by JinhanTian\"\n"))
	hPlain := testHandler(t, func(c *Config) { c.BrandDir = plain })
	rrPlain := httptest.NewRecorder()
	hPlain.ServeHTTP(rrPlain, httptest.NewRequest("GET", "/challenge", nil))
	if strings.Contains(rrPlain.Body.String(), "Made by JinhanTian</a>") {
		t.Fatal("footer_by without footer_by_url should not be a link")
	}
	if _, err := LoadBrand(t.TempDir()); err != nil {
		t.Fatalf("empty pack: %v", err)
	}
}
