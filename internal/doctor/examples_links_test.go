package doctor_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestExamplesOverviewLinksAndPortsResolve(t *testing.T) {
	readme := filepath.Join("..", "..", "examples", "README.md")
	b, err := os.ReadFile(readme)
	if err != nil {
		t.Fatal(err)
	}
	linkRe := regexp.MustCompile(`\]\(([^)#]+)(?:#[^)]*)?\)`)
	matches := linkRe.FindAllStringSubmatch(string(b), -1)
	if len(matches) < 15 {
		t.Fatalf("expected rich example links, got %d", len(matches))
	}
	for _, m := range matches {
		target := m[1]
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		p := filepath.Join(filepath.Dir(readme), target)
		if _, err := os.Stat(p); err != nil {
			t.Errorf("examples/README.md link %q does not resolve to existing file/dir: %v", target, err)
		}
	}

	// Matrix must not have an index/numbering column (user style preference).
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "|") && (strings.Contains(strings.Split(line, "|")[1], "№") || strings.Contains(strings.ToLower(strings.Split(line, "|")[1]), "#")) {
			t.Errorf("unexpected index column in table row: %s", line)
		}
	}
}
