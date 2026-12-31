package policy

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const maxListKiB = 4096 // 4 MiB per CIDR list file

var listNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// ListSpec is one entry of the top-level `lists:` map. Only local CIDR/prefix
// files are supported (bare addresses are accepted as /32 or /128); `format`
// defaults to "cidr".
type ListSpec struct {
	File   string `yaml:"file"`
	Format string `yaml:"format,omitempty"`
}

// cidrSet is a sorted slice of non-overlapping CIDR prefixes, queried with a
// binary search instead of per-entry regexes or linear scans.
type cidrSet struct {
	prefixes []netip.Prefix
}

func (s *cidrSet) Contains(ip netip.Addr) bool {
	if s == nil || len(s.prefixes) == 0 || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	i := sort.Search(len(s.prefixes), func(i int) bool {
		return s.prefixes[i].Addr().Compare(ip) > 0
	}) - 1
	return i >= 0 && s.prefixes[i].Contains(ip)
}

// compileLists loads every list declared in the base policy from disk. It is
// only permitted for policies loaded from disk (allowLocal and rootDir set) and
// returns a deterministic canonical digest input of all list contents so that
// editing a list file changes the policy hash.
func compileLists(specs map[string]ListSpec, rootDir string, allowLocal bool) (map[string]*cidrSet, []byte, error) {
	if len(specs) == 0 {
		return nil, nil, nil
	}
	if !allowLocal || rootDir == "" {
		return nil, nil, fmt.Errorf("lists: local CIDR lists are only allowed in a policy loaded from disk; policies parsed in memory may not read list files")
	}
	names := make([]string, 0, len(specs))
	for name := range specs {
		if !listNameRE.MatchString(name) {
			return nil, nil, fmt.Errorf("lists: invalid list name %q (want 1..64 letters, digits, _ or -, starting with a letter or digit)", name)
		}
		names = append(names, name)
	}
	sort.Strings(names)

	out := make(map[string]*cidrSet, len(specs))
	var digestInput strings.Builder
	for _, name := range names {
		spec := specs[name]
		format := strings.ToLower(strings.TrimSpace(spec.Format))
		if format == "" {
			format = "cidr"
		}
		if format != "cidr" {
			return nil, nil, fmt.Errorf("lists.%s: unsupported format %q (only cidr is supported)", name, spec.Format)
		}
		set, err := loadCIDRList(spec.File, rootDir, name)
		if err != nil {
			return nil, nil, err
		}
		out[name] = set
		fmt.Fprintf(&digestInput, "list:%s\n", name)
		for _, p := range set.prefixes {
			digestInput.WriteString(p.String())
			digestInput.WriteByte('\n')
		}
	}
	return out, []byte(digestInput.String()), nil
}

func loadCIDRList(ref, rootDir, listName string) (*cidrSet, error) {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("lists.%s: "+format, append([]any{listName}, a...)...)
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, fail("file is required (a relative path inside the policy directory)")
	}
	if strings.ContainsRune(ref, 0) {
		return nil, fail("file path contains NUL byte")
	}
	if filepath.IsAbs(ref) || strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, `\`) || strings.HasPrefix(ref, "~") || strings.Contains(ref[:min(3, len(ref))], ":") {
		return nil, fail("file %q must be a relative path inside the policy directory, not an absolute path or URL", ref)
	}
	joined := filepath.Clean(filepath.Join(rootDir, filepath.Clean(ref)))
	if !withinRoot(rootDir, joined) {
		return nil, fail("file %q escapes the policy directory", ref)
	}
	realPath, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return nil, fail("resolving file %q: %v", ref, err)
	}
	realRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		realRoot = rootDir
	}
	if !withinRoot(realRoot, realPath) {
		return nil, fail("file %q resolves through a symlink outside the policy directory", ref)
	}
	info, err := os.Stat(realPath)
	if err != nil {
		return nil, fail("stat file %q: %v", ref, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fail("file %q is not a regular file", ref)
	}
	if info.Size() > maxListKiB*1024 {
		return nil, fail("file %q is larger than 4 MiB (%d bytes)", ref, info.Size())
	}
	data, err := os.ReadFile(realPath)
	if err != nil {
		return nil, fail("reading file %q: %v", ref, err)
	}
	if strings.IndexByte(string(data), 0) >= 0 {
		return nil, fail("file %q contains NUL bytes (not a text CIDR list)", ref)
	}

	var prefixes []netip.Prefix
	lines := strings.Split(string(data), "\n")
	for idx, line := range lines {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		pfx, err := parsePrefix(line)
		if err != nil {
			return nil, fail("line %d of %s is not a valid CIDR or IP address %q", idx+1, ref, line)
		}
		pfx = pfx.Masked()
		prefixes = append(prefixes, pfx)
	}

	// Sort by network start address, then by prefix length ascending (larger
	// networks first). CIDR blocks are laminar: any prefix contained in the last
	// kept prefix's network address is wholly redundant.
	sort.Slice(prefixes, func(i, j int) bool {
		c := prefixes[i].Addr().Compare(prefixes[j].Addr())
		if c != 0 {
			return c < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
	merged := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if len(merged) > 0 && merged[len(merged)-1].Contains(p.Addr()) {
			continue
		}
		merged = append(merged, p)
	}
	return &cidrSet{prefixes: merged}, nil
}
