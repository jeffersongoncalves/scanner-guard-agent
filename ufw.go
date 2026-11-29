package main

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ufwRules is what `ufw status verbose` says about incoming TCP: whether the
// default denies it, and who each ALLOW (or LIMIT) rule lets in. Forge, and
// most panels that "open a port to an IP", write their firewall as ufw rules.
type ufwRules struct {
	denyByDefault bool
	allows        []ufwAllow
}

type ufwAllow struct {
	all    bool // every port
	ports  [][2]int
	from   string // an IP or CIDR; "" for Anywhere
	unsure bool   // a part it can't read (an app profile, an interface): taken as open to anyone
}

// The app profiles servers ship with; any other name is read as open to anyone.
var ufwProfiles = map[string][][2]int{
	"OpenSSH":       {{22, 22}},
	"Nginx HTTP":    {{80, 80}},
	"Nginx HTTPS":   {{443, 443}},
	"Nginx Full":    {{80, 80}, {443, 443}},
	"Apache":        {{80, 80}},
	"Apache Secure": {{443, 443}},
	"Apache Full":   {{80, 80}, {443, 443}},
	"WWW":           {{80, 80}},
	"WWW Secure":    {{443, 443}},
	"WWW Full":      {{80, 80}, {443, 443}},
}

var ufwLine = regexp.MustCompile(`^(.+?)\s{2,}(ALLOW|LIMIT)(?: IN)?\s{2,}(.+?)\s*(?:#.*)?$`)

// parseUFW reads `ufw status verbose`; nil when ufw is missing or inactive.
func parseUFW(out string) *ufwRules {
	if !strings.Contains(out, "Status: active") {
		return nil
	}
	r := &ufwRules{}
	for line := range strings.Lines(out) {
		line = strings.TrimRight(line, "\r\n")
		if def, ok := strings.CutPrefix(line, "Default: "); ok {
			r.denyByDefault = strings.Contains(def, "deny (incoming)") || strings.Contains(def, "reject (incoming)")
			continue
		}
		m := ufwLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		to := strings.TrimSpace(strings.Replace(m[1], "(v6)", "", 1))
		from := strings.TrimSpace(strings.Replace(m[3], "(v6)", "", 1))
		a := ufwAllow{}
		if strings.Contains(to, " on ") || strings.Contains(from, " on ") {
			a.unsure = true // allowed on an interface: whatever network it faces
		}
		if from != "Anywhere" {
			if _, err := parseTarget(from); err != nil {
				a.unsure = true
			} else {
				a.from = from
			}
		}
		// "10.0.0.5 6379/tcp": a destination address first.
		if f := strings.Fields(to); len(f) == 2 {
			if _, err := parseTarget(f[0]); err == nil {
				to = f[1]
			}
		}
		switch {
		case to == "Anywhere":
			a.all = true
		default:
			if _, err := parseTarget(to); err == nil {
				a.all = true // a destination address, every port
				break
			}
			if ports, ok := ufwProfiles[to]; ok {
				a.ports = ports
				break
			}
			spec, proto, _ := strings.Cut(to, "/")
			if proto == "udp" {
				continue
			}
			for p := range strings.SplitSeq(spec, ",") {
				lo, hi, isRange := strings.Cut(p, ":")
				l, err1 := strconv.Atoi(lo)
				h, err2 := l, error(nil)
				if isRange {
					h, err2 = strconv.Atoi(hi)
				}
				if err1 != nil || err2 != nil {
					a.unsure = true // an app profile ("Nginx Full", "OpenSSH")
					continue
				}
				a.ports = append(a.ports, [2]int{l, h})
			}
		}
		r.allows = append(r.allows, a)
	}
	return r
}

// allowedFrom: who ufw lets reach port, and whether that is a closed list.
// Open (false) when ufw doesn't deny by default, or a rule lets anyone (or
// someone it can't read) in. DENY rules are left out: they can only close more.
func (r *ufwRules) allowedFrom(port int) ([]string, bool) {
	if r == nil || !r.denyByDefault {
		return nil, false
	}
	var from []string
	for _, a := range r.allows {
		if !a.all && !slices.ContainsFunc(a.ports, func(p [2]int) bool { return port >= p[0] && port <= p[1] }) && !a.unsure {
			continue
		}
		if a.from == "" || a.unsure {
			return nil, false
		}
		if !slices.Contains(from, a.from) {
			from = append(from, a.from)
		}
	}
	return from, true
}

// firewalled marks the services bound to every address that ufw only lets
// chosen addresses reach (or none): not open to the internet. Docker's
// published ports skip ufw, so a container's port is never marked.
func (c *collector) firewalled(svcs []Service) {
	if !slices.ContainsFunc(svcs, func(s Service) bool { return publicBind(s.Bind) }) {
		return
	}
	out, _ := c.exec(5*time.Second, "ufw", "status", "verbose")
	r := parseUFW(out)
	for i, s := range svcs {
		if !publicBind(s.Bind) || s.Manager == "docker" || s.Name == "docker-proxy" {
			continue
		}
		if from, closed := r.allowedFrom(s.Port); closed {
			svcs[i].Firewall = truncate("ufw: "+cmp.Or(strings.Join(from, ", "), "nobody"), 255)
		}
	}
}

func publicBind(bind string) bool { return bind == "0.0.0.0" || bind == "::" }
