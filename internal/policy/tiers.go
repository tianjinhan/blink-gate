package policy

import (
	"fmt"
	"math"
	"sort"
)

// ChallengeSpec overrides how a single challenge is presented to the visitor.
// It never grants a pass by itself: passing still mints the same signed pass
// cookie, and /check keeps returning the same 401 status under auth_request.
type ChallengeSpec struct {
	// Method is "pow", "quiz", "metarefresh", or "" (server default).
	Method string `yaml:"method,omitempty"`
	// Bits is the PoW leading-zero difficulty (4..30). Zero keeps the server
	// default (which may also apply the mobile override). Only valid with pow.
	Bits int `yaml:"bits,omitempty"`
}

// Tier is an optional score band inside top-level `thresholds`. Tiers are
// plain integer intervals (inclusive bounds, either side optional), never a
// scripting expression language. Intervals may not overlap.
type Tier struct {
	MinScore *int   `yaml:"min_score,omitempty"`
	MaxScore *int   `yaml:"max_score,omitempty"`
	Action   Action `yaml:"action,omitempty"`
	Method   string `yaml:"method,omitempty"`
	Bits     int    `yaml:"bits,omitempty"`
}

type compiledTier struct {
	min    int // math.MinInt when unbounded below
	max    int // math.MaxInt when unbounded above
	index  int // original position in YAML, for log readability
	action Action
	spec   *ChallengeSpec
}

func (t compiledTier) boundsLabel() string {
	lo, hi := "-inf", "+inf"
	if t.min != math.MinInt {
		lo = fmt.Sprint(t.min)
	}
	if t.max != math.MaxInt {
		hi = fmt.Sprint(t.max)
	}
	return "[" + lo + ", " + hi + "]"
}

func validateChallengeSpec(name string, s *ChallengeSpec) error {
	switch s.Method {
	case "", "pow", "quiz", "metarefresh":
	default:
		return fmt.Errorf("%s: invalid challenge method %q (want pow, quiz or metarefresh)", name, s.Method)
	}
	if s.Bits < 0 || (s.Bits != 0 && (s.Bits < 4 || s.Bits > 30)) {
		return fmt.Errorf("%s: challenge bits %d out of range (want 0 for server default, or 4..30)", name, s.Bits)
	}
	if s.Bits > 0 && s.Method != "pow" {
		return fmt.Errorf("%s: challenge bits is only meaningful with method: pow", name)
	}
	return nil
}

func compileTiers(tiers []Tier) ([]compiledTier, error) {
	if len(tiers) == 0 {
		return nil, nil
	}
	out := make([]compiledTier, 0, len(tiers))
	for i, tr := range tiers {
		label := fmt.Sprintf("thresholds.tiers[%d]", i)
		if tr.MinScore == nil && tr.MaxScore == nil {
			return nil, fmt.Errorf("%s must set min_score or max_score (both omitted would catch every score)", label)
		}
		if tr.MinScore != nil && (int64(*tr.MinScore) < -1000000 || int64(*tr.MinScore) > 1000000) {
			return nil, fmt.Errorf("%s min_score %d is out of range (-1000000..1000000)", label, *tr.MinScore)
		}
		if tr.MaxScore != nil && (int64(*tr.MaxScore) < -1000000 || int64(*tr.MaxScore) > 1000000) {
			return nil, fmt.Errorf("%s max_score %d is out of range (-1000000..1000000)", label, *tr.MaxScore)
		}
		lo, hi := math.MinInt, math.MaxInt
		if tr.MinScore != nil {
			lo = *tr.MinScore
		}
		if tr.MaxScore != nil {
			hi = *tr.MaxScore
		}
		if lo > hi {
			return nil, fmt.Errorf("%s min_score (%d) must be <= max_score (%d)", label, lo, hi)
		}
		act := tr.Action
		if act == "" {
			act = ActionChallenge
		}
		switch act {
		case ActionAllow, ActionChallenge, ActionDeny:
		default:
			return nil, fmt.Errorf("%s has an invalid action %q (want allow, challenge or deny)", label, act)
		}
		ct := compiledTier{min: lo, max: hi, index: i, action: act}
		if tr.Method != "" || tr.Bits != 0 {
			if act != ActionChallenge {
				return nil, fmt.Errorf("%s sets method/bits but action is %q; challenge options only apply to action: challenge", label, act)
			}
			spec := &ChallengeSpec{Method: tr.Method, Bits: tr.Bits}
			if err := validateChallengeSpec(label, spec); err != nil {
				return nil, err
			}
			ct.spec = spec
		}
		out = append(out, ct)
	}
	sorted := append([]compiledTier(nil), out...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].min < sorted[j].min })
	for i := 1; i < len(sorted); i++ {
		if sorted[i].min <= sorted[i-1].max {
			return nil, fmt.Errorf("thresholds.tiers intervals overlap at %s and %s", sorted[i-1].boundsLabel(), sorted[i].boundsLabel())
		}
	}
	return out, nil
}

func (p *Policy) matchTier(score int) (compiledTier, bool) {
	for _, ct := range p.tiers {
		if score >= ct.min && score <= ct.max {
			return ct, true
		}
	}
	return compiledTier{}, false
}
