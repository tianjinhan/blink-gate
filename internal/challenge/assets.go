package challenge

import (
	"html/template"
	"net/http"
	"strconv"
	"strings"
)

// brandView is one immutable snapshot of everything the page takes from the
// configured theme and the brand pack. It is swapped whole on reload, so a
// request never renders with half of an old pack.
type brandView struct {
	theme        string
	siteName     string
	footerText   string
	contactURL   string
	contactLabel string
	footerBy     string
	footerByURL  string
	lang         string
	hideMascot   bool
	css          string
	brandCSS     string
	images       map[string]brandAsset
	strings      map[string]map[string]string
}

func themeCSS(theme string) string {
	if theme == "clean" {
		return cssClean
	}
	return cssCapybara
}

// applyBrand installs b as the appearance in force. Passing nil resets to the
// configured theme and the illustrations compiled into the binary.
func (h *Handler) applyBrand(b *Brand) {
	v := &brandView{
		theme:    h.cfg.Theme,
		siteName: h.cfg.SiteName,
		css:      themeCSS(h.cfg.Theme),
		images:   map[string]brandAsset{},
	}
	if b != nil {
		if b.Theme != "" {
			v.theme = b.Theme
			v.css = themeCSS(b.Theme)
		}
		if b.SiteName != "" {
			v.siteName = b.SiteName
		}
		v.footerText = b.FooterText
		v.contactURL = b.ContactURL
		v.contactLabel = b.ContactLabel
		v.footerBy = b.FooterBy
		v.footerByURL = b.FooterByURL
		v.lang = b.Lang
		v.hideMascot = b.HideMascot
		if b.CSS != "" {
			v.css += "\n" + b.CSS
			v.brandCSS = b.CSS
		}
		v.images = b.Images
		v.strings = b.Strings
	}
	h.brand.Store(v)
}

// brandView returns the appearance in force. A handler built by New always has
// one; the nil branch only covers a zero-value Handler in tests.
func (h *Handler) brandView() *brandView {
	if v := h.brand.Load(); v != nil {
		return v
	}
	return &brandView{theme: h.cfg.Theme, siteName: h.cfg.SiteName, css: h.themeCSS, images: map[string]brandAsset{}}
}

// ReloadBrand re-reads -challenge-brand-dir and swaps the appearance. A pack
// that fails validation keeps the previous one serving.
func (h *Handler) ReloadBrand() error {
	if strings.TrimSpace(h.cfg.BrandDir) == "" {
		return nil
	}
	b, err := LoadBrand(h.cfg.BrandDir)
	if err != nil {
		return err
	}
	h.applyBrand(b)
	return nil
}

// BrandInfo describes the pack in force, for the startup log line.
func (h *Handler) BrandInfo() (dir string, images []string, cssBytes int) {
	v := h.brandView()
	dir = h.cfg.BrandDir
	for _, variant := range brandVariants {
		if a, ok := v.images[variant]; ok {
			images = append(images, a.File)
		}
	}
	return dir, images, len(v.brandCSS)
}

func (v *brandView) stringsFor(lang string) stringsUI {
	s := uiStrings(lang)
	over := v.strings[lang]
	if len(over) == 0 {
		// A pack that only speaks "zh-CN" should still cover a forced "zh".
		alt := "en"
		if strings.HasPrefix(lang, "zh") {
			alt = "zh-CN"
		}
		over = v.strings[alt]
	}
	for key, value := range over {
		if set, ok := brandStringKeys[key]; ok {
			set(&s, value)
		}
	}
	return s
}

func (v *brandView) showsMascot() bool {
	return v.theme == "capybara" && !v.hideMascot
}

// mascotURL prefers the pack's own illustration for the state and falls back to
// the built-in capybara. Both carry a content-hash query so a replacement is
// picked up on the next page load, not when a year-long cache expires.
func (v *brandView) mascotURL(h *Handler, variant string) template.URL {
	if a, ok := v.images[variant]; ok {
		return template.URL(a.pageURL("/challenge/brand/"))
	}
	if a, ok := h.art[variant]; ok {
		return template.URL(a.pageURL("/challenge/art/"))
	}
	return ""
}

// serveArt serves the illustrations compiled into the binary.
func (h *Handler) serveArt(w http.ResponseWriter, r *http.Request) {
	h.serveAsset(w, r, h.art, strings.TrimPrefix(r.URL.Path, "/challenge/art/"))
}

// serveBrandAsset serves an illustration from the brand pack in force.
func (h *Handler) serveBrandAsset(w http.ResponseWriter, r *http.Request) {
	h.serveAsset(w, r, h.brandView().images, strings.TrimPrefix(r.URL.Path, "/challenge/brand/"))
}

func (h *Handler) serveAsset(w http.ResponseWriter, r *http.Request, set map[string]brandAsset, file string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	asset, ok := assetByFile(set, file)
	if !ok {
		http.NotFound(w, r)
		return
	}
	etag := `"` + asset.Version + `"`
	w.Header().Set("Content-Type", asset.ContentType)
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex")
	// The page always links ?v=<content hash>, so a new file is a new URL. Only
	// a matching version earns the permanent cache; a hand-edited URL has to
	// revalidate rather than pin yesterday's mascot for a year.
	if r.URL.Query().Get("v") == asset.Version {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Contains(inm, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(asset.Data)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(asset.Data)
}

func assetByFile(set map[string]brandAsset, file string) (brandAsset, bool) {
	if file == "" || strings.Contains(file, "/") {
		return brandAsset{}, false
	}
	for _, a := range set {
		if a.File == file {
			return a, true
		}
	}
	return brandAsset{}, false
}
