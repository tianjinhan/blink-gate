package doctor_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestGitHubWorkflowsLeastPrivilegeAndNoBotCommits locks down CI security:
//  1. Every workflow declares explicit top-level permissions, all read/none.
//  2. No write-all permissions anywhere; publish jobs on push+PR workflows must
//     gate publishing away from pull_request via job if: or step if: conditions.
//  3. No workflow runs `git commit` or `git push` (no bot-authored commits to main)
//     and none use `pull_request_target`.
func TestGitHubWorkflowsLeastPrivilegeAndNoBotCommits(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflow files found: %v", err)
	}

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: YAML parse error: %v", f, err)
		}
		name := filepath.Base(f)

		topPerms, ok := doc["permissions"].(map[string]any)
		if !ok {
			t.Errorf("%s: missing top-level permissions map (must be explicit read-only defaults)", name)
		} else {
			for k, v := range topPerms {
				val := strings.ToLower(strings.TrimSpace(toStr(v)))
				if val != "read" && val != "none" {
					t.Errorf("%s: top-level permission %q is %q — top-level permissions must be read or none", name, k, val)
				}
			}
		}

		triggerMap, _ := doc["on"].(map[string]any)
		_, hasPR := triggerMap["pull_request"]
		if doc["on"] == "pull_request" {
			hasPR = true
		}
		_, hasPRTarget := triggerMap["pull_request_target"]
		if doc["on"] == "pull_request_target" || hasPRTarget {
			t.Errorf("%s: pull_request_target trigger is forbidden", name)
		}

		jobs, _ := doc["jobs"].(map[string]any)
		for jobName, jv := range jobs {
			jm, _ := jv.(map[string]any)
			perms, hasPerms := jm["permissions"].(map[string]any)
			if !hasPerms {
				continue
			}
			hasWrite := false
			for pk, pv := range perms {
				pval := strings.ToLower(strings.TrimSpace(toStr(pv)))
				if pk == "write-all" || pval == "write-all" {
					t.Errorf("%s job %s: write-all permission forbidden", name, jobName)
				}
				if pval == "write" {
					hasWrite = true
				}
			}
			if hasWrite && hasPR {
				jobIf := toStr(jm["if"])
				if strings.Contains(jobIf, "workflow_dispatch") || strings.Contains(jobIf, "push") {
					continue // job itself never runs on pull_request
				}
				// Otherwise verify that release/publish/signing steps skip pull_request.
				steps, _ := jm["steps"].([]any)
				for _, sv := range steps {
					sm, _ := sv.(map[string]any)
					sRun := toStr(sm["run"])
					sUses := toStr(sm["uses"])
					sName := toStr(sm["name"])
					usesSignOrRelease := strings.Contains(sUses, "build-push-action") || strings.Contains(sRun, "cosign") || strings.Contains(sRun, "gh release") || strings.Contains(sName, "Publish") || strings.Contains(sName, "Sign")
					if usesSignOrRelease {
						stepIf := toStr(sm["if"])
						if strings.Contains(stepIf, "github.event_name != 'pull_request'") {
							continue
						}
						if strings.Contains(sUses, "build-push-action") {
							// docker/build-push-action respects with: push condition
							if withMap, ok := sm["with"].(map[string]any); ok {
								if pushVal, hasPush := withMap["push"].(string); hasPush && strings.Contains(pushVal, "pull_request") {
									continue
								}
							}
						}
						t.Errorf("%s job %s step %q requests write via job perms without skipping pull_request", name, jobName, sName)
					}
				}
			}
		}

		for _, bad := range []string{"git commit", "git push", "pull_request_target"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s: contains forbidden pattern %q (no bot commits to default branch, no pull_request_target)", name, bad)
			}
		}
	}
}

func toStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
