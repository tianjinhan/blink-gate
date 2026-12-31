package policy

import (
	"encoding/json"
)

// PolicySchemaID is the canonical raw URL of the committed JSON Schema for
// policy.yaml (`version: 1`). YAML editors (Red Hat YAML / yaml-language-server)
// can reference it with `# yaml-language-server: $schema=...` or a YAML extension.
const PolicySchemaID = "https://raw.githubusercontent.com/tianjinhan/blink-gate/main/schema/policy-v1.schema.json"

// JSONSchema returns the deterministic Draft 2020-12 JSON Schema for policy
// files (`version: 1`). It mirrors what the policy compiler validates; for
// cross-field and runtime checks (such as importing fragments, CIDR list file
// contents or GeoIP database wiring) run `blink check -validate` and
// `blink check -doctor`.
func JSONSchema() ([]byte, error) {
	actionEnum := []any{"allow", "challenge", "deny"}
	methodEnum := []any{"pow", "quiz", "metarefresh"}

	obj := func(props map[string]any, required ...string) map[string]any {
		m := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties":           props,
		}
		if len(required) > 0 {
			m["required"] = required
		}
		return m
	}
	strArr := func(desc string) map[string]any {
		m := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
		if desc != "" {
			m["description"] = desc
		}
		return m
	}
	intArr := func(desc string) map[string]any {
		m := map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": 1, "maximum": 4294967295}}
		if desc != "" {
			m["description"] = desc
		}
		return m
	}

	challengeSpec := obj(map[string]any{
		"method": map[string]any{"type": "string", "enum": append([]any{""}, methodEnum...), "description": "Challenge method; omit or '' for server default"},
		"bits":   map[string]any{"type": "integer", "minimum": 0, "maximum": 30, "description": "PoW leading-zero bits (4..30, or 0 for server default); only with method pow"},
	})
	challengeSpec["description"] = "Per-rule challenge method and difficulty (action: challenge only)."

	tier := obj(map[string]any{
		"min_score": map[string]any{"type": "integer", "minimum": -1000000, "maximum": 1000000, "description": "Inclusive lower score bound; omit for -inf"},
		"max_score": map[string]any{"type": "integer", "minimum": -1000000, "maximum": 1000000, "description": "Inclusive upper score bound; omit for +inf"},
		"action":    map[string]any{"type": "string", "enum": []any{"", "allow", "challenge", "deny"}, "description": "Default when omitted: challenge"},
		"method":    map[string]any{"type": "string", "enum": append([]any{""}, methodEnum...)},
		"bits":      map[string]any{"type": "integer", "minimum": 0, "maximum": 30},
	})
	tier["anyOf"] = []any{map[string]any{"required": []string{"min_score"}}, map[string]any{"required": []string{"max_score"}}}
	tier["description"] = "Non-overlapping integer score band (at least one of min_score/max_score required). Hard thresholds.deny is always evaluated before tiers."

	thresholds := obj(map[string]any{
		"challenge": map[string]any{"type": "integer", "minimum": 0, "description": "Score >= challenge (when > 0) triggers a challenge when no tier matches"},
		"deny":      map[string]any{"type": "integer", "minimum": 0, "description": "Score >= deny (when > 0) hard-denies (evaluated before tiers)"},
		"tiers":     map[string]any{"type": "array", "items": map[string]any{"$ref": "#/$defs/tier"}},
	})
	thresholds["anyOf"] = []any{
		map[string]any{"properties": map[string]any{"challenge": map[string]any{"minimum": 1}}, "required": []string{"challenge"}},
		map[string]any{"properties": map[string]any{"deny": map[string]any{"minimum": 1}}, "required": []string{"deny"}},
	}
	thresholds["description"] = "Optional score-mode configuration; enables weight rules. At least one of challenge/deny must be > 0."

	limits := obj(map[string]any{
		"rate_per_min": map[string]any{"type": "integer", "minimum": 1},
		"burst":        map[string]any{"type": "integer", "minimum": 0, "description": "Burst tokens (0 or omitted defaults to rate_per_min)"},
		"key":          map[string]any{"type": "string", "enum": []any{"", "ip", "ip_prefix"}, "description": "Bucket key: client IP or prefix (server default when omitted)"},
		"action":       map[string]any{"type": "string", "enum": []any{"", "challenge", "deny"}, "description": "Action on over-limit requests (default challenge)"},
		"max_entries":  map[string]any{"type": "integer", "minimum": 0, "description": "Max tracked buckets (0 or omitted defaults to 65536, minimum when positive 256)"},
		"ttl":          map[string]any{"type": "string", "description": "Idle bucket lifetime Go duration, e.g. 5m (>= 1s)"},
		"exempt_paths": strArr("Path regexes exempt from rate limiting"),
	}, "rate_per_min")

	pluginSpec := obj(map[string]any{
		"name":       map[string]any{"type": "string", "minLength": 1},
		"wasm":       map[string]any{"type": "string", "description": "Relative path to a .wasm module inside the policy directory"},
		"config":     map[string]any{"type": "string", "description": "Opaque config string passed to the plugin"},
		"on_error":   map[string]any{"type": "string", "enum": []any{"", "skip", "allow", "challenge", "deny"}, "description": "Fallback verdict on plugin error/timeout (default skip)"},
		"timeout_ms": map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Per-evaluation timeout in ms (default 100)"},
	}, "name", "wasm")

	listSpec := obj(map[string]any{
		"file":   map[string]any{"type": "string", "minLength": 1, "description": "Relative CIDR file path inside the policy directory (no .. escape, <= 4 MiB)"},
		"format": map[string]any{"type": "string", "enum": []any{"", "cidr"}, "description": "Only 'cidr' (default when omitted)"},
	}, "file")

	match := obj(map[string]any{
		"ua":       strArr("User-Agent regexes (OR within list, AND with other fields)"),
		"ip":       strArr("Client IP addresses or CIDRs"),
		"ip_list":  strArr("Names of top-level lists: CIDR sets; matches if IP is in any listed set"),
		"asn":      intArr("Autonomous system numbers (requires -geoip-asn)"),
		"country":  strArr("2-letter ISO 3166-1 alpha-2 country codes (requires -geoip-country)"),
		"path":     strArr("Path regexes matched WITHOUT the query string"),
		"host":     strArr("Requested Host header regexes"),
		"method":   strArr("HTTP request methods (e.g. GET, POST; case-insensitive uppercase normalised)"),
		"headers":  map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}},
		"query":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}},
		"css_load": map[string]any{"type": "boolean", "description": "Whether visitor holds a verified CSS-probe cookie (requires -css-probe)"},
		"honeypot": map[string]any{"type": "boolean", "description": "Whether client IP prefix is in the honeypot TTL table (requires -honeypot; pass-cookie holders exempt)"},
		"verified": strArr("Verified crawler providers from range table, reverse-DNS providers, or 'challenge' for pass cookie"),
	})
	match["description"] = "All fields in one match block are AND-ed together. Values inside a single list are OR-ed. For country codes uppercase normalisation applies at compile time."

	behaviorPenalties := obj(map[string]any{
		"honeypot":       map[string]any{"type": "integer", "minimum": 0, "maximum": 1000000, "description": "Points added on a fresh honeypot trap visit (default 10; 0 disables)"},
		"rate_limit":     map[string]any{"type": "integer", "minimum": 0, "maximum": 1000000, "description": "Points added when limits rejects the request (default 5; 0 disables)"},
		"deny":           map[string]any{"type": "integer", "minimum": 0, "maximum": 1000000, "description": "Points added on a policy deny verdict (default 5; 0 disables)"},
		"challenge":      map[string]any{"type": "integer", "minimum": 0, "maximum": 1000000, "description": "Points added on a policy challenge verdict (default 0)"},
		"challenge_fail": map[string]any{"type": "integer", "minimum": 0, "maximum": 1000000, "description": "Points added when a built-in challenge solve fails (default 10; 0 disables)"},
	})
	behaviorPenalties["description"] = "Omitted keys keep their defaults; explicit 0 disables that penalty source. Pass-cookie holders never accumulate points."
	behaviorThresholds := obj(map[string]any{
		"challenge": map[string]any{"type": "integer", "minimum": 0, "description": "Escalate allow verdicts to challenge when decayed score reaches this value"},
		"deny":      map[string]any{"type": "integer", "minimum": 0, "description": "Escalate allow/challenge verdicts to deny when decayed score reaches this value (must exceed challenge when both set)"},
	})
	behaviorThresholds["anyOf"] = []any{
		map[string]any{"required": []string{"challenge"}},
		map[string]any{"required": []string{"deny"}},
	}
	behaviorSpec := obj(map[string]any{
		"half_life":    map[string]any{"type": "string", "description": "Score half-life duration, >= 1s (default 10m): points decay by half every half_life"},
		"key":          map[string]any{"type": "string", "enum": []any{"", "ip", "ip_prefix"}, "description": "Tracking key: ip (default, /32 or /128) or ip_prefix (IPv4 /24, IPv6 /64)"},
		"max_entries":  map[string]any{"type": "integer", "minimum": 0, "description": "Maximum tracked keys across all shards (default 65536, min 256; live entries are never evicted by floods)"},
		"penalties":    map[string]any{"$ref": "#/$defs/behaviorPenalties"},
		"thresholds":   map[string]any{"$ref": "#/$defs/behaviorThresholds"},
		"exempt_paths": strArr("Path regexes exempt from behavior score accumulation and behavior thresholds"),
	})
	behaviorSpec["required"] = []string{"thresholds"}
	behaviorSpec["description"] = "Optional active behavior penalty accumulator. Decay is computed lazily from the half-life; state lives in a bounded TTL-style in-memory table shared across SIGHUP reloads."

	rule := obj(map[string]any{
		"name":      map[string]any{"type": "string", "minLength": 1},
		"action":    map[string]any{"type": "string", "enum": actionEnum},
		"weight":    map[string]any{"type": "integer", "description": "Score weight when matched (requires top-level thresholds; mutually exclusive with action)"},
		"challenge": map[string]any{"$ref": "#/$defs/challengeSpec"},
		"import":    map[string]any{"type": "string", "description": "Import-only entry key (not allowed together with other rule keys); normal rules use match"},
		"plugin":    map[string]any{"type": "string", "description": "Declared plugins[].name; a rule may use plugin alone or together with match"},
		"note":      map[string]any{"type": "string", "description": "Free-text annotation carried into logs/report notes"},
		"match":     map[string]any{"$ref": "#/$defs/match"},
		"exclude":   map[string]any{"$ref": "#/$defs/match", "description": "Negative condition block with the same syntax as match; when exclude matches the request this rule is skipped (also applies to weight rules and plugin rules)"},
		"simulation": map[string]any{
			"description": "Single-rule simulation / canary rollout: true (or ratio 0) reports matches as simulated without enforcing them; a ratio 0..1 or {ratio: r} enforces only for the deterministic sample of client IPs, reporting unsampled matches as simulated",
			"oneOf": []any{
				map[string]any{"type": "boolean"},
				map[string]any{"type": "number", "minimum": 0, "maximum": 1},
				map[string]any{"type": "object", "additionalProperties": false, "required": []string{"ratio"}, "properties": map[string]any{"ratio": map[string]any{"type": "number", "minimum": 0, "maximum": 1}}},
			},
		},
	})
	rule["allOf"] = []any{
		map[string]any{"not": map[string]any{"required": []string{"import"}}},
		map[string]any{"required": []string{"name"}},
		map[string]any{"anyOf": []any{map[string]any{"required": []string{"match"}}, map[string]any{"required": []string{"plugin"}}}},
		map[string]any{"not": map[string]any{"allOf": []any{map[string]any{"required": []string{"action"}}, map[string]any{"required": []string{"weight"}}}}},
		map[string]any{"if": map[string]any{"required": []string{"challenge"}}, "then": map[string]any{"properties": map[string]any{"action": map[string]any{"const": "challenge"}}, "not": map[string]any{"required": []string{"weight"}}}},
	}
	rule["description"] = "A single policy rule: either a direct-verdict rule (action + optional challenge spec) or a score weight rule (weight + top-level thresholds). For complete cross-field compilation checks run `blink check -validate`."

	importEntry := obj(map[string]any{
		"import": map[string]any{"type": "string", "minLength": 1, "description": "Local fragment filename (relative to policy dir, inside policy root) or builtin:<name>"},
	}, "import")
	importEntry["description"] = "Import entry: mixes with no other keys (name, action, weight, challenge, plugin, note, match, exclude and simulation are all forbidden)."

	root := obj(map[string]any{
		"version":       map[string]any{"const": 1},
		"default":       map[string]any{"type": "string", "enum": actionEnum, "description": "Action when no rule matches (default when omitted: challenge)"},
		"mode":          map[string]any{"type": "string", "enum": []any{"shadow", "enforce"}, "description": "Default when omitted: shadow"},
		"enforce_ratio": map[string]any{"type": "number", "minimum": 0, "maximum": 1, "description": "Share of client addresses whose verdict is enforced in enforce mode (default 1)"},
		"thresholds":    map[string]any{"$ref": "#/$defs/thresholds"},
		"limits":        map[string]any{"$ref": "#/$defs/limits"},
		"lists":         map[string]any{"type": "object", "additionalProperties": map[string]any{"$ref": "#/$defs/listSpec"}, "propertyNames": map[string]any{"minLength": 1}},
		"plugins":       map[string]any{"type": "array", "items": map[string]any{"$ref": "#/$defs/pluginSpec"}},
		"ignore_rules":  map[string]any{"type": "array", "items": map[string]any{"type": "string", "minLength": 1}, "description": "Rule names (from rules, imports or -packs-dir merges) to disable entirely without editing imported files; missing names produce a warning"},
		"behavior":      map[string]any{"$ref": "#/$defs/behaviorSpec"},
		"rules":         map[string]any{"type": "array", "items": map[string]any{"oneOf": []any{map[string]any{"$ref": "#/$defs/importEntry"}, map[string]any{"$ref": "#/$defs/rule"}}}},
	}, "version")
	root["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	root["$id"] = PolicySchemaID
	root["title"] = "blink-gate policy (version 1)"
	root["description"] = "JSON Schema for blink-gate policy.yaml files. Strict field names mirror the Go compiler; semantic checks (file imports, CIDR lists, GeoIP DBs) belong to `blink check -validate`."
	root["$defs"] = map[string]any{
		"rule":               rule,
		"importEntry":        importEntry,
		"match":              match,
		"thresholds":         thresholds,
		"tier":               tier,
		"challengeSpec":      challengeSpec,
		"limits":             limits,
		"pluginSpec":         pluginSpec,
		"listSpec":           listSpec,
		"behaviorSpec":       behaviorSpec,
		"behaviorPenalties":  behaviorPenalties,
		"behaviorThresholds": behaviorThresholds,
	}

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
