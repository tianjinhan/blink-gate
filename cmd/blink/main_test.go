package main

import (
	"net/netip"
	"testing"
)

func TestParseTrusted(t *testing.T) {
	def, err := parseTrusted("127.0.0.0/8,::1/128")
	if err != nil {
		t.Fatalf("default value should parse: %v", err)
	}
	if len(def) != 2 {
		t.Fatalf("default should be 2 prefixes, got %d", len(def))
	}
	if !def[0].Contains(netip.MustParseAddr("127.0.0.1")) {
		t.Fatalf("default should trust 127.0.0.1")
	}
	if !def[1].Contains(netip.MustParseAddr("::1")) {
		t.Fatalf("default should trust ::1")
	}

	for _, s := range []string{"", "  ", "none", "NONE"} {
		got, err := parseTrusted(s)
		if err != nil || got != nil {
			t.Fatalf("parseTrusted(%q) = %v, %v; want nil, nil", s, got, err)
		}
	}

	mixed, err := parseTrusted(" 10.0.0.0/8 , 192.168.1.5 ")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(mixed) != 2 {
		t.Fatalf("want 2 prefixes, got %d", len(mixed))
	}
	if mixed[1].Bits() != 32 || !mixed[1].Contains(netip.MustParseAddr("192.168.1.5")) {
		t.Fatalf("a bare address should become a /32, got %s", mixed[1])
	}

	if _, err := parseTrusted("10.0.0.0/33"); err == nil {
		t.Fatalf("an invalid prefix should be an error")
	}
	if _, err := parseTrusted("nginx"); err == nil {
		t.Fatalf("a hostname should be an error, not a silent trust")
	}
}

func TestExposed(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:9100":   false,
		"[::1]:9100":       false,
		"0.0.0.0:9100":     true,
		"[::]:9100":        true,
		":9100":            true,
		"localhost:9100":   true,
		"192.168.1.5:9100": true,
		"not-an-address":   true,
	}
	for listen, want := range cases {
		if got := exposed(listen); got != want {
			t.Fatalf("exposed(%q) = %v, want %v", listen, got, want)
		}
	}
}
