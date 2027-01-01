package metrics_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tianjinhan/blink-gate/internal/metrics"
	"github.com/tianjinhan/blink-gate/internal/rdns"
	"gopkg.in/yaml.v3"
)

// sampleRegistry renders /metrics with every optional stats hook populated so
// every metric family (including challenge events) appears in the exposition.
func sampleRegistry(t *testing.T) (string, map[string]map[string]bool, []string) {
	t.Helper()
	reg := metrics.New()
	reg.SetPolicy(12, "enforce")
	reg.Observe("deny", "ai-training-bots", true, 120*time.Microsecond)
	reg.Observe("allow", "default", false, 30*time.Microsecond)
	reg.ReloadOK()
	reg.ReloadFailed()
	reg.VerifiersReload("ok")
	reg.VerifiersReload("refused")
	reg.VerifiersReload("failed")
	reg.ObserveChallenge("issued", "pow")
	reg.ObserveChallenge("verified", "pow")
	reg.ObserveChallenge("failed", "quiz")
	reg.ObserveChallengeCookie("pow")
	reg.ObserveChallengeCookie("quiz")
	reg.ObserveChallengeCookie("metarefresh")
	reg.LogStats = func() (uint64, uint64) { return 1, 2 }
	reg.RdnsStats = func() rdns.Stats {
		return rdns.Stats{Entries: 10, Verified: 5, Mismatch: 1, Errors: 2, Cold: 3, Dropped: 1, Refreshes: 7}
	}
	reg.VerifiersStats = func() (time.Time, int) {
		return time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), 12
	}
	reg.BehaviorStats = func() int { return 6 }
	reg.BanStats = func() (int, int) { return 2, 1 }
	reg.ObservePenalty("deny")
	reg.ObservePenalty("challenge")
	reg.ObservePenalty("honeypot")
	reg.ObservePenalty("rate_limit")
	reg.ObservePenalty("challenge_fail")
	reg.ObserveEscalation("challenge")
	reg.ObserveEscalation("deny")
	reg.ObserveBanEvent("add", 3)
	reg.ObserveBanEvent("remove", 1)
	reg.ObserveBanEvent("reject", 1)
	var buf bytes.Buffer
	if err := reg.Write(&buf); err != nil {
		t.Fatal(err)
	}
	text := buf.String()

	labels := map[string]map[string]bool{}
	families := []string{}
	typeLine := regexp.MustCompile(`^# TYPE (\S+) (\S+)$`)
	sampleLine := regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+\S+$`)
	labelKey := regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*=`)
	labelSet := func(spec string) map[string]bool {
		m := map[string]bool{"job": true, "instance": true}
		for _, km := range labelKey.FindAllStringSubmatch(spec, -1) {
			m[km[1]] = true
		}
		return m
	}
	mergeLabels := func(a, b map[string]bool) {
		for k := range b {
			a[k] = true
		}
	}

	histogramBases := []string{}
	for _, line := range strings.Split(text, "\n") {
		if m := typeLine.FindStringSubmatch(line); m != nil {
			families = append(families, m[1])
			if m[2] == "histogram" {
				histogramBases = append(histogramBases, m[1])
			}
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if m := sampleLine.FindStringSubmatch(line); m != nil {
			if labels[m[1]] == nil {
				labels[m[1]] = map[string]bool{}
			}
			mergeLabels(labels[m[1]], labelSet(m[2]))
		}
	}
	for _, base := range histogramBases {
		bLabels := labels[base+"_bucket"]
		labels[base] = bLabels
		labels[base+"_sum"] = map[string]bool{"job": true, "instance": true}
		labels[base+"_count"] = map[string]bool{"job": true, "instance": true}
	}
	return text, labels, families
}

var (
	promQLMetricRef = regexp.MustCompile(`(?:up|blink_[a-z0-9_]+)(?:\{[^}]*\})?`)
	promQLLabelKey  = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=~|!~|!=|=)`)
)

func checkPromQL(t *testing.T, expr string, allowed map[string]map[string]bool) {
	t.Helper()
	if strings.Count(expr, "(") != strings.Count(expr, ")") {
		t.Fatalf("unbalanced parentheses in PromQL %q", expr)
	}
	if strings.Count(expr, "{") != strings.Count(expr, "}") {
		t.Fatalf("unbalanced braces in PromQL %q", expr)
	}
	matches := promQLMetricRef.FindAllString(expr, -1)
	if len(matches) == 0 {
		t.Fatalf("no metric reference found in %q", expr)
	}
	for _, m := range matches {
		name, spec, _ := strings.Cut(m, "{")
		spec = strings.TrimSuffix(spec, "}")
		allowedLabels, ok := allowed[name]
		if !ok {
			t.Fatalf("metric %s referenced in %q is not exported by /metrics", name, expr)
		}
		for _, km := range promQLLabelKey.FindAllStringSubmatch(spec, -1) {
			if !allowedLabels[km[1]] {
				t.Fatalf("label %q on metric %s is not exported (in %q)", km[1], name, expr)
			}
		}
	}
}

type dashboardDoc struct {
	UID           string `json:"uid"`
	Title         string `json:"title"`
	SchemaVersion int    `json:"schemaVersion"`
	Templating    struct {
		List []struct {
			Name       string `json:"name"`
			Type       string `json:"type"`
			Definition string `json:"definition"`
		} `json:"list"`
	} `json:"templating"`
	Panels []struct {
		ID         int    `json:"id"`
		Type       string `json:"type"`
		Title      string `json:"title"`
		Datasource struct {
			UID string `json:"uid"`
		} `json:"datasource"`
		GridPos struct {
			X int `json:"x"`
			Y int `json:"y"`
			W int `json:"w"`
			H int `json:"h"`
		} `json:"gridPos"`
		Targets []struct {
			Expr       string `json:"expr"`
			Datasource struct {
				UID string `json:"uid"`
			} `json:"datasource"`
		} `json:"targets"`
	} `json:"panels"`
}

func TestGrafanaDashboardMatchesMetrics(t *testing.T) {
	_, allowed, families := sampleRegistry(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "integrations", "grafana", "blink-gate-overview.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc dashboardDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("dashboard is not valid JSON: %v", err)
	}
	if doc.UID == "" || doc.Title == "" || doc.SchemaVersion < 30 {
		t.Fatalf("dashboard metadata incomplete: uid=%q schema=%d", doc.UID, doc.SchemaVersion)
	}

	hasDatasourceVar := false
	for _, v := range doc.Templating.List {
		if v.Name == "DS_PROMETHEUS" && v.Type == "datasource" {
			hasDatasourceVar = true
		}
		if v.Definition != "" {
			checkPromQL(t, v.Definition, allowed)
		}
	}
	if !hasDatasourceVar {
		t.Fatal("dashboard is missing the DS_PROMETHEUS datasource variable")
	}

	seenIDs := map[int]bool{}
	var allExpr strings.Builder
	for _, p := range doc.Panels {
		if seenIDs[p.ID] {
			t.Fatalf("duplicate panel id %d", p.ID)
		}
		seenIDs[p.ID] = true
		gp := p.GridPos
		if gp.X < 0 || gp.Y < 0 || gp.W <= 0 || gp.H <= 0 || gp.X+gp.W > 24 {
			t.Fatalf("panel %q has invalid gridPos %+v", p.Title, gp)
		}
		if p.Type != "row" {
			if p.Datasource.UID != "${DS_PROMETHEUS}" {
				t.Fatalf("panel %q datasource uid = %q, want ${DS_PROMETHEUS}", p.Title, p.Datasource.UID)
			}
			if len(p.Targets) == 0 {
				t.Fatalf("panel %q has no targets", p.Title)
			}
		}
		for _, tg := range p.Targets {
			checkPromQL(t, tg.Expr, allowed)
			allExpr.WriteString(tg.Expr + "\n")
		}
	}

	// Grid rectangles must not overlap.
	for i, a := range doc.Panels {
		for _, b := range doc.Panels[i+1:] {
			if a.GridPos.X < b.GridPos.X+b.GridPos.W && b.GridPos.X < a.GridPos.X+a.GridPos.W &&
				a.GridPos.Y < b.GridPos.Y+b.GridPos.H && b.GridPos.Y < a.GridPos.Y+a.GridPos.H {
				t.Fatalf("panels %q and %q overlap on the grid", a.Title, b.Title)
			}
		}
	}

	exprAll := allExpr.String()
	for _, fam := range families {
		if !strings.Contains(exprAll, fam) {
			t.Errorf("metric family %s is never visualised in the dashboard", fam)
		}
	}
}

func TestPrometheusAlertRulesMatchMetrics(t *testing.T) {
	_, allowed, _ := sampleRegistry(t)
	allowed["up"] = map[string]bool{"job": true, "instance": true}
	raw, err := os.ReadFile(filepath.Join("..", "..", "integrations", "prometheus", "blink-gate-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []struct {
			Name  string `yaml:"name"`
			Rules []struct {
				Alert       string            `yaml:"alert"`
				Expr        string            `yaml:"expr"`
				For         string            `yaml:"for"`
				Labels      map[string]string `yaml:"labels"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("alert rules YAML invalid: %v", err)
	}
	if len(doc.Groups) == 0 {
		t.Fatal("no alert groups defined")
	}
	groupNames := map[string]bool{}
	alertCount := 0
	for _, g := range doc.Groups {
		if g.Name == "" || groupNames[g.Name] {
			t.Fatalf("missing or duplicate group name %q", g.Name)
		}
		groupNames[g.Name] = true
		for _, r := range g.Rules {
			alertCount++
			if r.Alert == "" || r.For == "" || r.Labels["severity"] == "" || r.Annotations["summary"] == "" {
				t.Fatalf("incomplete alert rule %+v", r)
			}
			checkPromQL(t, r.Expr, allowed)
		}
	}
	if alertCount < 5 {
		t.Fatalf("expected a useful set of alert rules, got %d", alertCount)
	}
}
