package main

import (
	"net/netip"
	"strings"
	"testing"
)

// The chain for nft 0.5 (Ubuntu 16.04), which can't add a range to a set: as
// tested there, a chain declared in a table block plus one "add rule" each.
func TestRangesScript(t *testing.T) {
	got := rangesScript(map[netip.Prefix]bool{
		mustTarget("203.0.113.0/24"): true,
		mustTarget("2001:db8::/32"):  true,
		mustTarget("198.51.100.7"):   true,
	})
	want := `table inet scanner_guard {
	chain ranges {
		type filter hook prerouting priority -300; policy accept;
	}
}
flush chain inet scanner_guard ranges
add rule inet scanner_guard ranges ip saddr 198.51.100.7/32 drop
add rule inet scanner_guard ranges ip saddr 203.0.113.0/24 drop
add rule inet scanner_guard ranges ip6 saddr 2001:db8::/32 drop
`
	if got != want {
		t.Errorf("rangesScript =\n%s\nwant\n%s", got, want)
	}
	// Removing the last range empties the chain but keeps it.
	if got := rangesScript(nil); !strings.HasSuffix(got, "flush chain inet scanner_guard ranges\n") {
		t.Errorf("empty rangesScript = %q", got)
	}
}
