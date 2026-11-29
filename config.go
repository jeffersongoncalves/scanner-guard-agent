package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Source string `yaml:"source"`
	// The server's role on the central app's map (app, worker, db, legacy...).
	// Empty: guessed from what runs on it.
	Role     string        `yaml:"role"`
	Central  CentralConfig `yaml:"central"`
	Firewall string        `yaml:"firewall"`
	Ignore   []string      `yaml:"ignore"`
	// Proxies whose forwarded client IP (a pattern's <ip> next to <peer>) is
	// believed: cloudflare, IPs or CIDRs. Any other <peer> is the client itself.
	TrustedProxies []string     `yaml:"trusted_proxies"`
	Rules          []RuleConfig `yaml:"rules"`

	Denylists []DenylistConfig `yaml:"denylists"`

	StateFile          string   `yaml:"state_file"`
	EscalationLookback Duration `yaml:"escalation_lookback"`

	rules  []*Rule
	ignore []netip.Prefix
	secret string
	path   string // the file it was loaded from
}

type CentralConfig struct {
	URL          string   `yaml:"url"`
	SecretFile   string   `yaml:"secret_file"`
	PullInterval Duration `yaml:"pull_interval"`
	Timeout      Duration `yaml:"timeout"`

	RequireSigned bool `yaml:"require_signed_response"`
	// Run the diagnoses the central app asks for (read-only, see diagnose).
	// nil: on.
	Diagnose *bool `yaml:"diagnose"`
	// Send the server's snapshot (services, sites, dependencies, findings)
	// every snapshot_interval. nil: on.
	Snapshots        *bool    `yaml:"snapshots"`
	SnapshotInterval Duration `yaml:"snapshot_interval"`
	// Install the newer release the central app asks for (update.go). nil: on.
	AutoUpdate *bool `yaml:"auto_update"`
}

func (c CentralConfig) snapshotsOn() bool  { return c.Snapshots == nil || *c.Snapshots }
func (c CentralConfig) autoUpdateOn() bool { return c.AutoUpdate == nil || *c.AutoUpdate }

type RuleConfig struct {
	Name     string   `yaml:"name"`
	File     string   `yaml:"file"`
	Journald []string `yaml:"journald"`
	// Docker follows containers by name (globs: app-*) and/or DockerLabel
	// (key=value), through the docker CLI: it needs the Docker socket.
	Docker      []string   `yaml:"docker"`
	DockerLabel string     `yaml:"docker_label"`
	Patterns    []string   `yaml:"patterns"`
	Threshold   int        `yaml:"threshold"`
	Window      Duration   `yaml:"window"`
	Ban         []Duration `yaml:"ban"`
	// Report sends each match to the central app as an event (an accepted SSH
	// login, say) instead of counting it toward a ban.
	Report bool `yaml:"report"`
}

// Duration accepts Go durations plus a "d" (days) suffix: 90s, 10m, 1d.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := parseDuration(n.Value)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func parseDuration(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

var roleName = regexp.MustCompile(`^[a-z0-9_-]{1,30}$`)

// Never banned, whatever the config says.
var alwaysIgnore = []string{"127.0.0.0/8", "::1/128"}

func loadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	cfg := &Config{path: path}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true) // a typo'd key is an error, not a silently ignored rule
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	// rules.d/*.yaml next to the config adds rules (scanner-guard-agent monitor
	// writes them there), so the main file is never rewritten.
	extra, _ := filepath.Glob(filepath.Join(rulesDir(path), "*.yaml"))
	for _, f := range extra {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var part struct {
			Rules []RuleConfig `yaml:"rules"`
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&part); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		cfg.Rules = append(cfg.Rules, part.Rules...)
	}

	if cfg.Source == "" {
		cfg.Source, _ = os.Hostname()
	}
	if cfg.Firewall == "" {
		cfg.Firewall = "nftables"
	}
	if cfg.Central.PullInterval == 0 {
		cfg.Central.PullInterval = Duration(time.Minute)
	}
	if cfg.Central.Timeout == 0 {
		cfg.Central.Timeout = Duration(5 * time.Second)
	}
	if cfg.Central.SnapshotInterval == 0 {
		cfg.Central.SnapshotInterval = Duration(5 * time.Minute)
	}
	if time.Duration(cfg.Central.SnapshotInterval) < 30*time.Second {
		return nil, errors.New("central.snapshot_interval: at least 30s")
	}
	if cfg.Role != "" && !roleName.MatchString(cfg.Role) {
		return nil, fmt.Errorf("role %q: lower-case letters, digits, - and _ only, up to 30", cfg.Role)
	}
	if cfg.StateFile == "" {
		cfg.StateFile = "/var/lib/scanner-guard/state.json"
	}
	if cfg.EscalationLookback == 0 {
		cfg.EscalationLookback = Duration(365 * 24 * time.Hour)
	}

	for _, s := range append(alwaysIgnore, cfg.Ignore...) {
		for _, n := range namedRanges(s) {
			p, err := parseTarget(n)
			if err != nil {
				return nil, fmt.Errorf("ignore %q: %w", n, err)
			}
			cfg.ignore = append(cfg.ignore, p)
		}
	}
	trusted, err := parseProxies(strings.Join(cfg.TrustedProxies, ","))
	if err != nil {
		return nil, fmt.Errorf("trusted_proxies: %w", err)
	}

	if cfg.Central.URL != "" {
		u, err := url.Parse(cfg.Central.URL)
		if err == nil {
			err = requireSecure(u)
		}
		if err != nil {
			return nil, fmt.Errorf("central.url: %w", err)
		}
		secret, err := os.ReadFile(cfg.Central.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("central.secret_file: %w", err)
		}
		if fi, err := os.Stat(cfg.Central.SecretFile); err == nil && fi.Mode().Perm()&0o077 != 0 {
			log.Printf("warning: %s is readable by group/others, chmod 600 it", cfg.Central.SecretFile)
		}
		cfg.secret = strings.TrimSpace(string(secret))
		if cfg.secret == "" {
			return nil, errors.New("central.secret_file is empty")
		}
	}

	if err := validateDenylists(cfg); err != nil {
		return nil, err
	}

	if len(cfg.Rules) == 0 {
		return nil, errors.New("no rules configured")
	}
	seen := map[string]bool{}
	for _, rc := range cfg.Rules {
		if seen[rc.Name] {
			return nil, fmt.Errorf("duplicate rule name %q", rc.Name)
		}
		seen[rc.Name] = true

		r, err := newRule(rc)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", rc.Name, err)
		}
		if len(trusted) == 0 && slices.ContainsFunc(rc.Patterns, func(p string) bool { return strings.Contains(p, "<peer>") && strings.Contains(p, "<ip>") }) {
			log.Printf("rule %q: no trusted_proxies, so <ip> next to <peer> never counts, only <peer>", rc.Name)
		}
		r.trusted = trusted
		cfg.rules = append(cfg.rules, r)
	}

	return cfg, nil
}

func rulesDir(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "rules.d")
}

// ignored reports whether p overlaps any ignored address or range.
func (c *Config) ignored(p netip.Prefix) bool {
	for _, ig := range c.ignore {
		if ig.Overlaps(p) {
			return true
		}
	}
	return false
}

// tooBroad refuses ranges that would cover a large part of the internet where a
// list is trusted to exempt or to vouch for clients.
func tooBroad(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 8
	}
	return p.Bits() < 16
}

// parseTarget parses an IP or CIDR into a prefix (a single IP is a /32 or /128).
// Everything handed to the firewall goes through here, pulled entries included.
func parseTarget(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func mustTarget(s string) netip.Prefix {
	p, err := parseTarget(s)
	if err != nil {
		panic(err)
	}
	return p
}
