package main

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Replace <ip> and <peer> in a pattern; the match is then validated with netip.
// <ip> is the client (a forwarded header behind a proxy), <peer> the address
// that opened the connection.
const (
	ipGroup   = `(?P<ip>[0-9A-Fa-f:.]{3,45})`
	peerGroup = `(?P<peer>[0-9A-Fa-f:.]{3,45})`
)

// How a match picked the IP it counts (test and replay say so).
const (
	viaIP      = ""          // a pattern without <peer>: <ip>, as it always was
	viaProxy   = "proxy"     // <ip>, forwarded by a trusted proxy (<peer>)
	viaPeer    = "peer"      // <peer>, not a trusted proxy: it is the client
	viaSpoofed = "untrusted" // <peer> again, which also sent a forwarded <ip>: ignored
)

// Rule counts pattern matches per IP and trips once threshold matches land
// inside window. Owned by a single goroutine: no locking. Escalation (which
// step of ban applies) lives in the agent's persisted state.
type Rule struct {
	Name     string
	file     string
	journald []string
	docker   *dockerSource
	patterns []*regexp.Regexp
	raw      []string
	local    limits                 // agent.yaml's
	cur      atomic.Pointer[limits] // in force: local, or the central app's (swapped by a pull)
	report   bool                   // never bans: each match is an event for the central app
	trusted  []netip.Prefix         // trusted_proxies: a <peer> in them vouches for <ip>

	hits    map[netip.Addr][]hit
	matched atomic.Int64 // matches since the last heartbeat that got through
}

// limits are the knobs of a rule the central app may set (agent_rules).
type limits struct {
	threshold int
	window    time.Duration
	ban       []time.Duration
	central   bool // set by the central app, not agent.yaml
}

func (r *Rule) limits() *limits { return r.cur.Load() }

// RuleSettings is one entry of the central app's agent_rules, in seconds.
type RuleSettings struct {
	Threshold int     `json:"threshold"`
	Window    int64   `json:"window"`
	Ban       []int64 `json:"ban"`
}

// setCentral puts s in force, or agent.yaml's limits back when s is nil.
// false: s is invalid, agent.yaml's apply.
func (r *Rule) setCentral(s *RuleSettings) bool {
	if s == nil {
		r.cur.Store(&r.local)
		return true
	}
	l := &limits{threshold: s.Threshold, window: time.Duration(s.Window) * time.Second, central: true}
	for _, d := range s.Ban {
		l.ban = append(l.ban, time.Duration(d)*time.Second)
	}
	if l.threshold < 1 || l.window <= 0 || len(l.ban) == 0 || slices.ContainsFunc(l.ban, func(d time.Duration) bool { return d <= 0 }) {
		r.cur.Store(&r.local)
		return false
	}
	r.cur.Store(l)
	return true
}

func (l *limits) String() string {
	steps := make([]string, len(l.ban))
	for i, d := range l.ban {
		steps[i] = shortDur(d)
	}
	return fmt.Sprintf("%d in %s, ban %s", l.threshold, shortDur(l.window), strings.Join(steps, "/"))
}

// hit is one matching line, kept until the threshold trips so the ban can show
// what led to it.
type hit struct {
	at   time.Time
	line string
}

// Evidence limits: at most threshold-1 lines wait per IP, and a ban sends the
// last maxEvidence of them, each cut to maxEvidenceLine bytes.
const (
	maxEvidence     = 20
	maxEvidenceLine = 512
)

type Ban struct {
	IP       netip.Addr
	Reason   string
	Pattern  string
	Hits     int
	Offense  int
	Duration time.Duration
	At       time.Time
	Evidence []string // the lines that tripped the rule, oldest first
}

func newRule(rc RuleConfig) (*Rule, error) {
	docker, err := newDockerSource(rc.Docker, rc.DockerLabel)
	if err != nil {
		return nil, err
	}
	sources := 0
	for _, set := range []bool{rc.File != "", len(rc.Journald) > 0, docker != nil} {
		if set {
			sources++
		}
	}
	switch {
	case rc.Name == "" || len(rc.Name) > 30:
		return nil, errors.New("name is required, at most 30 characters (the central app's limit)")
	case sources != 1:
		return nil, errors.New("set exactly one of file, journald or docker (docker_label)")
	case len(rc.Patterns) == 0:
		return nil, errors.New("no patterns")
	case rc.Report && (rc.Threshold != 0 || rc.Window != 0 || len(rc.Ban) != 0):
		return nil, errors.New("a report rule never bans: drop threshold, window and ban")
	case rc.Report:
	case rc.Threshold < 1:
		return nil, errors.New("threshold must be at least 1")
	case rc.Window <= 0:
		return nil, errors.New("window must be positive")
	case len(rc.Ban) == 0:
		return nil, errors.New("ban needs at least one duration")
	}

	r := &Rule{
		Name:     rc.Name,
		file:     rc.File,
		journald: rc.Journald,
		docker:   docker,
		raw:      rc.Patterns,
		local:    limits{threshold: rc.Threshold, window: time.Duration(rc.Window)},
		report:   rc.Report,
		hits:     map[netip.Addr][]hit{},
	}
	for _, d := range rc.Ban {
		if d <= 0 {
			return nil, errors.New("ban durations must be positive")
		}
		r.local.ban = append(r.local.ban, time.Duration(d))
	}
	r.cur.Store(&r.local)
	for _, p := range rc.Patterns {
		ips, peers := strings.Count(p, "<ip>"), strings.Count(p, "<peer>")
		if ips > 1 || peers > 1 || ips+peers == 0 {
			return nil, errors.New("pattern must contain <ip> and/or <peer>, each at most once: " + p)
		}
		re, err := regexp.Compile(strings.Replace(strings.Replace(p, "<ip>", ipGroup, 1), "<peer>", peerGroup, 1))
		if err != nil {
			return nil, err
		}
		r.patterns = append(r.patterns, re)
	}
	return r, nil
}

// Match returns the IP and the pattern (as configured) a line matched.
func (r *Rule) Match(line string) (netip.Addr, string, bool) {
	ip, pattern, _, _, ok := r.matchHow(line)
	return ip, pattern, ok
}

// Most a field of an event carries.
const maxFieldLen = 255

// matchFields is Match plus the other named groups of the pattern, (?P<user>\S+)
// say, as the fields of an event. Empty groups are left out.
func (r *Rule) matchFields(line string) (netip.Addr, string, map[string]string, bool) {
	ip, pattern, fields, _, ok := r.matchHow(line)
	return ip, pattern, fields, ok
}

// matchHow is matchFields plus how the IP was picked. The first pattern that
// matches decides. With <peer>, the forwarded <ip> only counts when <peer> is a
// trusted proxy: anyone reaching the origin directly can write any header, and
// a ban of the IP they name would block a stranger. An untrusted <peer> is the
// client, so it is the one counted. A trusted <peer> without a valid <ip> (a
// proxy's own request) is no hit at all.
func (r *Rule) matchHow(line string) (netip.Addr, string, map[string]string, string, bool) {
	for i, re := range r.patterns {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ip, ipErr := group(re, m, "ip")
		peer, peerErr := group(re, m, "peer")
		how := viaIP
		switch {
		case re.SubexpIndex("peer") < 0:
			if ipErr != nil {
				continue
			}
		case peerErr != nil:
			continue
		case r.trustedProxy(peer):
			if ipErr != nil {
				return netip.Addr{}, "", nil, "", false
			}
			how = viaProxy
		default:
			how = viaPeer
			if ipErr == nil && ip != peer {
				how = viaSpoofed
			}
			ip = peer
		}
		fields := map[string]string{}
		for j, name := range re.SubexpNames() {
			if name != "" && name != "ip" && name != "peer" && m[j] != "" {
				fields[name] = truncate(m[j], maxFieldLen)
			}
		}
		return ip, r.raw[i], fields, how, true
	}
	return netip.Addr{}, "", nil, "", false
}

// group parses the named IP group of a match; an error when the pattern has
// none or it isn't an IP.
func group(re *regexp.Regexp, m []string, name string) (netip.Addr, error) {
	i := re.SubexpIndex(name)
	if i < 0 {
		return netip.Addr{}, errors.New("no " + name)
	}
	a, err := netip.ParseAddr(m[i])
	return a.Unmap().WithZone(""), err
}

func (r *Rule) trustedProxy(a netip.Addr) bool {
	return slices.ContainsFunc(r.trusted, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Hit records one matching line; once the threshold is reached it returns the
// number of hits inside the window, the last lines (evidence) and true, and
// starts counting from zero again.
func (r *Rule) Hit(ip netip.Addr, now time.Time, line string) (int, []string, bool) {
	l := r.limits()
	cutoff := now.Add(-l.window)
	hits := r.hits[ip][:0]
	for _, h := range r.hits[ip] {
		if h.at.After(cutoff) {
			hits = append(hits, h)
		}
	}
	hits = append(hits, hit{now, truncate(line, maxEvidenceLine)})

	if len(hits) < l.threshold {
		r.hits[ip] = hits
		return 0, nil, false
	}

	delete(r.hits, ip)
	lines := make([]string, 0, min(len(hits), maxEvidence))
	for _, h := range hits[max(0, len(hits)-maxEvidence):] {
		lines = append(lines, h.line)
	}
	return len(hits), lines, true
}

// Prune drops counters with no hit inside the window, so IPs that never
// reach the threshold don't pile up.
func (r *Rule) Prune(now time.Time) {
	cutoff := now.Add(-r.limits().window)
	for ip, hits := range r.hits {
		if !hits[len(hits)-1].at.After(cutoff) {
			delete(r.hits, ip)
		}
	}
}
