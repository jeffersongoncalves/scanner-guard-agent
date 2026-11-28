package main

import (
	"slices"
	"testing"
	"time"
)

func findingIDs(fs []Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Severity+" "+f.ID)
	}
	return out
}

func TestPublicBindFindings(t *testing.T) {
	svcs := []Service{
		{Name: "redis-server", Port: 6379, Bind: "0.0.0.0"},
		{Name: "redis-server", Port: 6379, Bind: "::"},
		{Name: "mysqld", Port: 3306, Bind: "0.0.0.0"},
		{Name: "mariadbd", Port: 3307, Bind: "::"},
		{Name: "node", Port: 3000, Bind: "0.0.0.0"},
		{Name: "nginx", Port: 443, Bind: "0.0.0.0"},
		{Name: "nginx", Port: 80, Bind: "::"},
		{Name: "sshd", Port: 22, Bind: "0.0.0.0"},
		{Name: "redis-server", Port: 6380, Bind: "127.0.0.1"},
		{Name: "mysqld", Port: 3306, Bind: "10.0.0.20"},
	}
	got := findingIDs(findings(Snapshot{Services: svcs}, facts{}, time.Now()))
	want := []string{
		"critical public-bind:mariadbd:3307",
		"critical public-bind:mysqld:3306",
		"critical public-bind:redis-server:6379", // v4 and v6: one finding
		"high public-bind:node:3000",
	}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}

func TestDiskFindings(t *testing.T) {
	got := findingIDs(findings(Snapshot{}, facts{disks: []disk{{"/", 84.9}, {"/data", 85}, {"/var", 99}}}, time.Now()))
	if want := []string{"high disk:/data", "high disk:/var"}; !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}

func TestRedisProtectedModeFinding(t *testing.T) {
	got := findingIDs(findings(Snapshot{}, facts{redisOpen: []string{"/etc/redis/redis.conf"}}, time.Now()))
	if want := []string{"critical redis-protected-mode:/etc/redis/redis.conf"}; !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}

func TestOutdatedRuntimeFindings(t *testing.T) {
	site := func(d, stack string) System { return System{Domain: &d, Stack: stack} }
	s := Snapshot{
		Host: SnapshotHost{OS: "Ubuntu 16.04.7 LTS"},
		Services: []Service{
			{Name: "php-fpm8.0", Version: "8.0.30"},
			{Name: "php-fpm8.1", Version: "8.1.2"},
			{Name: "php-fpm8.3", Version: "8.3.6"},
			{Name: "mysqld", Version: "5.7.42"},
		},
		Systems: []System{
			site("old.test", "php (php5.6)"),
			site("older.test", "php (php5.6)"),
			site("shop.test", "laravel (php7.4)"),
			{Stack: "horizon"},
		},
	}
	got := findingIDs(findings(s, facts{osID: "ubuntu", osVer: "16.04"}, time.Now()))
	want := []string{"high eol-mysql:5.7", "high eol-os:ubuntu-16.04", "high eol-php:5.6", "high eol-php:7.4", "medium eol-php:8.0"}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}

	// Supported ones: nothing.
	s = Snapshot{Services: []Service{{Name: "mysqld", Version: "8.0.36-0ubuntu0.22.04.1"}, {Name: "mysqld", Version: "10.3.39-MariaDB"}, {Name: "php-fpm8.10", Version: "8.10.0"}}}
	for _, ver := range []string{"20.04", "22.04", "24.04"} {
		if got := findings(s, facts{osID: "ubuntu", osVer: ver}, time.Now()); len(got) != 0 {
			t.Errorf("ubuntu %s: findings = %q", ver, findingIDs(got))
		}
	}
	if got := findings(Snapshot{}, facts{osID: "debian", osVer: "10"}, time.Now()); len(got) != 0 {
		t.Errorf("debian: findings = %q", findingIDs(got))
	}
}

func TestCertificateFindings(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	in := func(days float64) time.Time { return now.Add(time.Duration(days * 24 * float64(time.Hour))) }
	f := facts{certs: []cert{
		{"a.test", "/ssl/a", in(16)},
		{"b.test", "/ssl/b", in(15)},
		{"c.test", "/ssl/c", in(3.5)},
		{"d.test", "/ssl/d", in(3)},
		{"e.test", "/ssl/e", in(-1)},
	}}
	got := findingIDs(findings(Snapshot{}, f, now))
	want := []string{"high tls-expiry:/ssl/d", "high tls-expiry:/ssl/e", "low tls-expiry:/ssl/b", "low tls-expiry:/ssl/c"}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}

func TestFindingIDsAreStable(t *testing.T) {
	s := Snapshot{Services: []Service{{Name: "redis-server", Port: 6379, Bind: "0.0.0.0"}}}
	f := facts{disks: []disk{{"/", 90}}}
	first := findings(s, f, time.Now())
	f.disks[0].pct = 95 // the title changes, the ID doesn't
	second := findings(s, f, time.Now().Add(time.Hour))
	if !slices.Equal(findingIDs(first), findingIDs(second)) || first[1].Title == second[1].Title {
		t.Errorf("first %q, second %q", findingIDs(first), findingIDs(second))
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{{"7.4", "8.0", true}, {"8.0", "8.1", true}, {"8.10", "8.2", false}, {"18.04", "18.04", false}, {"16.04", "18.04", true}, {"5.7", "5.7.0", false}} {
		if got := versionLess(c.a, c.b); got != c.less {
			t.Errorf("versionLess(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestGuessRole(t *testing.T) {
	d := func(s string) *string { return &s }
	for _, c := range []struct {
		svcs    []Service
		systems []System
		want    string
	}{
		{nil, []System{{Domain: d("a.test"), Stack: "laravel (php8.3)"}}, "app"},
		{nil, []System{{Domain: d("a.test"), Stack: "php (php5.6)"}}, "legacy"},
		{nil, []System{{Stack: "horizon"}}, "worker"},
		{[]Service{{Name: "mysqld"}}, nil, "db"},
		{nil, nil, "app"},
	} {
		if got := guessRole(c.svcs, c.systems); got != c.want {
			t.Errorf("guessRole(%v, %v) = %q, want %q", c.svcs, c.systems, got, c.want)
		}
	}
}
