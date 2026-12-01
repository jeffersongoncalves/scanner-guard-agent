package main

import (
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

type Firewall interface {
	Init() error
	// Ban blocks p for d; d == 0 means until unbanned (static entries).
	Ban(p netip.Prefix, d time.Duration) error
	Unban(p netip.Prefix) error
}

func newFirewall(name string) (Firewall, error) {
	switch name {
	case "nftables":
		return &nftables{}, nil
	case "none":
		return logOnly{}, nil
	}
	return nil, fmt.Errorf("unknown firewall %q (nftables | none)", name)
}

// nftables keeps its own table, so it never touches the host's other rules.
// Timed bans (single IPs) and static entries (may be CIDRs) live in separate
// sets: timeouts on interval sets are not reliable on older kernels.
// The chain hooks prerouting before Docker's DNAT (-100), so one drop covers
// the host and every published container port (input never sees those).
//
// nft 0.5 (Ubuntu 16.04) aborts adding a CIDR or a range to an interval set
// ("BUG: invalid data expression type prefix"). After the first such failure,
// ranges go to a chain of their own instead, one drop rule each, rewritten as
// a whole on every change. Timed bans of single IPs stay in their sets.
// ponytail: status and ip read only the sets, so they don't list those ranges.
type nftables struct {
	mu          sync.Mutex
	rangeRules  bool                  // this nft can't hold a range in a set
	rangesChain bool                  // the chain exists (created in a batch of its own)
	ranges      map[netip.Prefix]bool // the ranges in the chain, when rangeRules
}

const nftSetup = `table inet scanner_guard {}
delete table inet scanner_guard
` + nftCreateTable

const nftCreateTable = `table inet scanner_guard {
	set ban4 { type ipv4_addr; flags timeout; }
	set ban6 { type ipv6_addr; flags timeout; }
	set static4 { type ipv4_addr; flags interval; }
	set static6 { type ipv6_addr; flags interval; }
	chain prerouting {
		type filter hook prerouting priority -300; policy accept;
		ip saddr @static4 drop
		ip6 saddr @static6 drop
		ip saddr @ban4 drop
		ip6 saddr @ban6 drop
	}
}
`

// Init recreates the table, so every start begins empty; the first pull
// restores whatever the central app still lists.
func (n *nftables) Init() error {
	n.mu.Lock()
	n.ranges, n.rangesChain = nil, false
	n.mu.Unlock()
	if nft(nftSetup) == nil {
		return nil
	}
	// nft 0.5 sees nothing created earlier in the same batch: neither the set
	// after the delete ("Set 'static4' does not exist") nor the empty table
	// before it. Delete on its own (absent is fine), then create. Only at
	// start, so no running ban is lost in between.
	_ = nft("delete table inet scanner_guard")
	return nft(nftCreateTable)
}

// Ensure creates the table only when it is missing (agent never started),
// keeping an existing one and its running bans.
// ponytail: checks the table only, not each set; a hand-edited table needs a restart to be fixed.
func (n *nftables) Ensure() error {
	if exec.Command("nft", "list", "table", "inet", "scanner_guard").Run() == nil {
		return nil
	}
	return n.Init()
}

func (n *nftables) Ban(p netip.Prefix, d time.Duration) error {
	set, elem := nftSet(p, d), nftElem(p)
	if strings.HasPrefix(set, "ban") {
		elem += fmt.Sprintf(" timeout %ds", max(1, int(d.Seconds())))
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	interval := strings.HasPrefix(set, "static")
	if interval && n.rangeRules {
		return n.setRange(p, true)
	}
	// Delete first so a re-ban refreshes the timeout; absent is fine.
	_ = nft(fmt.Sprintf("delete element inet scanner_guard %s { %s }", set, nftElem(p)))
	err := nft(fmt.Sprintf("add element inet scanner_guard %s { %s }", set, elem))
	if err == nil || !interval {
		return err
	}
	log.Printf("nft can't add %s to an interval set (%v): static entries go to the chain ranges from now on", p, err)
	n.rangeRules = true
	return n.setRange(p, true)
}

func (n *nftables) Unban(p netip.Prefix) error {
	for _, d := range []time.Duration{0, 1} {
		_ = nft(fmt.Sprintf("delete element inet scanner_guard %s { %s }", nftSet(p, d), nftElem(p)))
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ranges[p] {
		return n.setRange(p, false)
	}
	return nil
}

// setRange adds or removes p and rewrites the chain; n.mu is held. n.ranges
// changes only once nft took the rewrite, so it always matches the chain.
func (n *nftables) setRange(p netip.Prefix, on bool) error {
	next := maps.Clone(n.ranges)
	if next == nil {
		next = map[netip.Prefix]bool{}
	}
	if on {
		next[p] = true
	} else {
		delete(next, p)
	}
	// nft 0.5 can't add rules to a chain created in the same batch.
	if !n.rangesChain {
		if err := nft(rangesChain); err != nil {
			return err
		}
		n.rangesChain = true
	}
	if err := nft(rangesScript(next)); err != nil {
		return err
	}
	n.ranges = next
	return nil
}

const rangesChain = `table inet scanner_guard {
	chain ranges {
		type filter hook prerouting priority -300; policy accept;
	}
}
`

// rangesScript replaces the rules of the chain in one transaction: no moment
// with the ranges unblocked.
func rangesScript(ranges map[netip.Prefix]bool) string {
	ps := make([]string, 0, len(ranges))
	for p := range ranges {
		fam := "ip6"
		if p.Addr().Is4() {
			fam = "ip"
		}
		ps = append(ps, fmt.Sprintf("add rule inet scanner_guard ranges %s saddr %s drop\n", fam, p))
	}
	slices.Sort(ps)
	return "flush chain inet scanner_guard ranges\n" + strings.Join(ps, "")
}

func nftSet(p netip.Prefix, d time.Duration) string {
	fam := "6"
	if p.Addr().Is4() {
		fam = "4"
	}
	if d > 0 && p.IsSingleIP() {
		return "ban" + fam
	}
	return "static" + fam
}

// p comes from parseTarget, so it is a valid address or range: safe to splice
// into an nft script.
func nftElem(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// The script goes through /dev/stdin, not "-": nft before 0.9 has no stdin
// shorthand and reads "-" as a file name (Ubuntu 18.04 ships 0.8.2). It always
// ends with a newline: 0.8 fails a last statement without one ("unexpected
// end of file").
func nft(script string) error {
	cmd := exec.Command("nft", "-f", "/dev/stdin")
	cmd.Stdin = strings.NewReader(nftScript(script))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func nftScript(script string) string {
	if strings.HasSuffix(script, "\n") {
		return script
	}
	return script + "\n"
}

// logOnly is a dry run: decide and report bans, block nothing.
type logOnly struct{}

func (logOnly) Init() error { return nil }

func (logOnly) Ban(p netip.Prefix, d time.Duration) error {
	log.Printf("dry-run: would block %s for %s", p, d)
	return nil
}

func (logOnly) Unban(p netip.Prefix) error {
	log.Printf("dry-run: would unblock %s", p)
	return nil
}
