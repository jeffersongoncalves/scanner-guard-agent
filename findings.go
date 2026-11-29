package main

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The finding rules of the snapshot. Each finding's ID only depends on what it
// is about (a service and port, a mount, a domain), so the same problem keeps
// the same ID from one snapshot to the next.

var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

const (
	diskFullPct  = 85
	certWarnDays = 15
	certHighDays = 3
)

func findings(s Snapshot, f facts, now time.Time) []Finding {
	var out []Finding
	out = append(out, publicBinds(s.Services)...)
	for _, conf := range f.redisOpen {
		out = append(out, Finding{ID: "redis-protected-mode:" + conf, Severity: "critical", Title: "Redis runs with protected-mode no", Evidence: conf})
	}
	for _, d := range f.disks {
		if d.pct >= diskFullPct {
			out = append(out, Finding{ID: "disk:" + d.mount, Severity: "high", Title: fmt.Sprintf("Disk %s at %.0f%%", d.mount, d.pct), Evidence: fmt.Sprintf("%s %.0f%% used", d.mount, d.pct)})
		}
	}
	out = append(out, outdated(s, f)...)
	for _, c := range f.certs {
		days := c.notAfter.Sub(now).Hours() / 24
		sev := ""
		switch {
		case days <= certHighDays:
			sev = "high"
		case days <= certWarnDays:
			sev = "low"
		}
		if sev == "" {
			continue
		}
		title := fmt.Sprintf("TLS certificate of %s expires in %.0f days", cmp.Or(c.domain, c.path), max(days, 0))
		if days < 0 {
			title = fmt.Sprintf("TLS certificate of %s expired", cmp.Or(c.domain, c.path))
		}
		out = append(out, Finding{ID: "tls-expiry:" + c.path, Severity: sev, Title: title, Evidence: c.path + " not after " + c.notAfter.UTC().Format(time.RFC3339)})
	}

	slices.SortFunc(out, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(severityRank[a.Severity], severityRank[b.Severity]), cmp.Compare(a.ID, b.ID))
	})
	for i := range out {
		out[i].ID = truncate(out[i].ID, 150)
		out[i].Title = truncate(out[i].Title, 255)
		out[i].Evidence = truncate(out[i].Evidence, 2000)
	}
	return out
}

// publicBinds: a non-web service on every address. A database or cache is
// critical, anything else high. sshd is left out: it is meant to be reached
// (and the agent's own ssh rule guards it). So is a service ufw only lets
// chosen addresses reach (Service.Firewall).
func publicBinds(svcs []Service) []Finding {
	var out []Finding
	binds := map[string][]string{}
	var keys []string
	for _, s := range svcs {
		if !publicBind(s.Bind) || s.Port == 80 || s.Port == 443 || s.Name == "sshd" || s.Firewall != "" {
			continue
		}
		key := s.Name + ":" + strconv.Itoa(s.Port)
		if binds[key] == nil {
			keys = append(keys, key)
		}
		binds[key] = append(binds[key], s.Bind)
	}
	for _, key := range keys {
		name, port, _ := strings.Cut(key, ":")
		sev := "high"
		if isDatabase(name) {
			sev = "critical"
		}
		out = append(out, Finding{
			ID: "public-bind:" + key, Severity: sev,
			Title:    fmt.Sprintf("%s listens on every address (port %s)", name, port),
			Evidence: strings.Join(binds[key], ", ") + " port " + port,
		})
	}
	return out
}

func isDatabase(name string) bool {
	for _, p := range []string{"redis", "mysqld", "mariadbd", "postgres", "mongod", "memcached", "elasticsearch"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// outdated: runtimes past their support. PHP older than 8.0 high, 8.0 medium;
// MySQL 5.7 and older high; Ubuntu 18.04 and older high.
func outdated(s Snapshot, f facts) []Finding {
	var out []Finding
	php := map[string][]string{} // major.minor -> where
	for _, sv := range s.Services {
		if strings.HasPrefix(sv.Name, "php") && sv.Version != "" {
			v := majorMinor(sv.Version)
			php[v] = append(php[v], sv.Name)
		}
	}
	for _, sys := range s.Systems {
		if m := phpSocket.FindStringSubmatch(sys.Stack); m != nil && sys.Domain != nil {
			php[m[1]] = append(php[m[1]], *sys.Domain)
		}
	}
	for _, v := range slices.Sorted(maps.Keys(php)) {
		if !versionLess(v, "8.1") {
			continue
		}
		sev := "medium"
		if versionLess(v, "8.0") {
			sev = "high"
		}
		out = append(out, Finding{ID: "eol-php:" + v, Severity: sev, Title: "PHP " + v + " is out of support", Evidence: strings.Join(slices.Compact(slices.Sorted(slices.Values(php[v]))), ", ")})
	}

	for _, sv := range s.Services {
		if sv.Name == "mysqld" && sv.Version != "" && !strings.Contains(sv.Version, "MariaDB") && !versionLess("5.7", majorMinor(sv.Version)) {
			v := majorMinor(sv.Version)
			out = append(out, Finding{ID: "eol-mysql:" + v, Severity: "high", Title: "MySQL " + v + " is out of support", Evidence: "mysqld " + sv.Version})
			break
		}
	}

	if f.osID == "ubuntu" && f.osVer != "" && !versionLess("18.04", f.osVer) {
		out = append(out, Finding{ID: "eol-os:ubuntu-" + f.osVer, Severity: "high", Title: "Ubuntu " + f.osVer + " is out of standard support", Evidence: s.Host.OS})
	}
	return out
}

// majorMinor: "8.3.6" -> "8.3", "8.0.36-0ubuntu0.22.04.1" -> "8.0".
func majorMinor(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}

// versionLess compares dotted versions numerically: 7.4 < 8.0 < 8.10.
func versionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(pa), len(pb)) {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}
