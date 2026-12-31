package doctor

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
)

// RenderSARIF encodes non-PASS doctor findings as SARIF 2.1.0 JSON so GitHub
// code scanning or CI SARIF viewers can ingest them. PASS findings are omitted
// by convention (SARIF results represent findings to act on).
func RenderSARIF(rep Report, policyPath string) ([]byte, error) {
	levelOf := func(l Level) string {
		switch l {
		case LevelFail:
			return "error"
		case LevelWarn:
			return "warning"
		default:
			return "note"
		}
	}
	ruleSeen := map[string]bool{}
	var rules []map[string]any
	var results []map[string]any
	uri := filepath.ToSlash(policyPath)
	for _, f := range rep.Findings {
		if f.Level == LevelPass {
			continue
		}
		if !ruleSeen[f.Code] {
			ruleSeen[f.Code] = true
			rules = append(rules, map[string]any{
				"id":                   f.Code,
				"shortDescription":     map[string]any{"text": f.Title},
				"fullDescription":      map[string]any{"text": strings.TrimSpace(f.Title + ". " + f.Detail)},
				"defaultConfiguration": map[string]any{"level": levelOf(f.Level)},
			})
		}
		msg := f.Title
		if f.Detail != "" {
			msg += " — " + f.Detail
		}
		if f.Fix != "" {
			msg += " Fix: " + f.Fix
		}
		results = append(results, map[string]any{
			"ruleId":  f.Code,
			"level":   levelOf(f.Level),
			"message": map[string]any{"text": msg},
			"locations": []map[string]any{
				{"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": uri},
				}},
			},
		})
	}
	if rules == nil {
		rules = []map[string]any{}
	}
	if results == nil {
		results = []map[string]any{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "blink-gate",
						"informationUri": "https://github.com/tianjinhan/blink-gate",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
