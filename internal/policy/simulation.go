package policy

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"

	"gopkg.in/yaml.v3"
)

// SimulationSpec configures per-rule simulation / canary rollout.
//
// Accepted YAML forms on a rule:
//   - simulation: true        -> shadow simulation (ratio 0): matches are reported, never enforced
//   - simulation: false       -> no simulation (rule behaves normally)
//   - simulation: 0.25        -> 25% of client IPs enforce this rule; the rest log it as simulated
//   - simulation: {ratio: 0.25} -> explicit mapping form of the same ratio
type SimulationSpec struct {
	Enabled bool
	Ratio   float64
}

func (s *SimulationSpec) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		switch value.Tag {
		case "!!bool":
			var b bool
			if err := value.Decode(&b); err != nil {
				return err
			}
			s.Enabled = b
			s.Ratio = 0
			return nil
		case "!!int", "!!float":
			var f float64
			if err := value.Decode(&f); err != nil {
				return fmt.Errorf("simulation ratio must be a number between 0 and 1: %w", err)
			}
			if f < 0 || f > 1 {
				return fmt.Errorf("simulation ratio must be between 0 and 1, got %v", f)
			}
			s.Enabled = true
			s.Ratio = f
			return nil
		}
	case yaml.MappingNode:
		var ratio *float64
		for i := 0; i+1 < len(value.Content); i += 2 {
			k := value.Content[i].Value
			if k != "ratio" {
				return fmt.Errorf("simulation mapping only accepts key 'ratio', got %q", k)
			}
			var f float64
			if err := value.Content[i+1].Decode(&f); err != nil {
				return fmt.Errorf("simulation.ratio must be a number between 0 and 1: %w", err)
			}
			ratio = &f
		}
		if ratio == nil {
			return fmt.Errorf("simulation mapping requires 'ratio'")
		}
		if *ratio < 0 || *ratio > 1 {
			return fmt.Errorf("simulation.ratio must be between 0 and 1, got %v", *ratio)
		}
		s.Enabled = true
		s.Ratio = *ratio
		return nil
	}
	return fmt.Errorf("simulation must be a boolean, a ratio (0..1), or {ratio: 0.2}")
}

// MarshalYAML emits the canonical mapping form so expanded import hashes stay
// stable regardless of which shorthand the author wrote.
func (s SimulationSpec) MarshalYAML() (any, error) {
	return map[string]any{"ratio": s.Ratio}, nil
}

// SimulatedMatch describes a rule that matched in simulation mode but was held
// back for this client (outside the rule's rollout sample).
type SimulatedMatch struct {
	Rule     string
	Action   Action // empty for a weight rule
	Weight   int    // non-zero only for weight rules
	IsWeight bool
}

// SamplesRule reports whether client IP addr is in the rollout sample for a
// simulated rule. Sampling is deterministic per (rule, IP), domain-separated
// from policy-wide enforce_ratio so one visitor does not flip in and out.
func (p *Policy) SamplesRule(rule string, addr netip.Addr, ratio float64) bool {
	if ratio <= 0 {
		return false
	}
	if ratio >= 1 {
		return true
	}
	if !addr.IsValid() {
		return false
	}
	sum := sha256.Sum256([]byte("blink.rule-sim.v1/" + rule + "/" + addr.Unmap().String()))
	h := binary.BigEndian.Uint64(sum[:8]) >> 11
	return float64(h)/float64(uint64(1)<<53) < ratio
}
