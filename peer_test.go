package main

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Traefik's JSON access log: ClientHost is the connection, the header the claimed client.
const (
	viaCloudflare = `{"ClientHost":"172.70.1.2","DownstreamStatus":404,"request_Cf-Connecting-Ip":"203.0.113.7"}`
	forged        = `{"ClientHost":"198.51.100.9","DownstreamStatus":404,"request_Cf-Connecting-Ip":"192.0.2.55"}`
	direct        = `{"ClientHost":"198.51.100.10","DownstreamStatus":404}`
	edgeNoHeader  = `{"ClientHost":"172.70.1.2","DownstreamStatus":404}`
)

func peerRule(t *testing.T, trusted ...string) *Rule {
	t.Helper()
	r, err := newRule(RuleConfig{
		Name: "not_found_flood", File: "/var/log/traefik/access.log", Threshold: 30, Window: Duration(time.Minute), Ban: []Duration{Duration(time.Hour)},
		Patterns: []string{
			`"ClientHost":"<peer>".*"DownstreamStatus":404.*"request_Cf-Connecting-Ip":"<ip>"`,
			`"ClientHost":"<peer>".*"DownstreamStatus":404`,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.trusted, err = parseProxies(strings.Join(trusted, ","))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPeerDecidesWhichIPCounts(t *testing.T) {
	r := peerRule(t, "cloudflare")

	for _, c := range []struct {
		line, ip, how string
		ok            bool
	}{
		{viaCloudflare, "203.0.113.7", viaProxy, true}, // the CDN vouches for the header
		{forged, "198.51.100.9", viaSpoofed, true},     // straight to the origin: the forger is counted, never the victim
		{direct, "198.51.100.10", viaPeer, true},       // straight to the origin, no header
		{edgeNoHeader, "", "", false},                  // the CDN itself: no hit
		{`{"ClientHost":"nope","DownstreamStatus":404}`, "", "", false},
	} {
		ip, _, fields, how, ok := r.matchHow(c.line)
		if ok != c.ok || (ok && (ip.String() != c.ip || how != c.how)) {
			t.Errorf("%s: got %v %q %v, want %s %q %v", c.line, ip, how, ok, c.ip, c.how, c.ok)
		}
		if _, leaked := fields["peer"]; leaked {
			t.Errorf("%s: peer is no event field", c.line)
		}
	}
}

// Real Traefik lines (trimmed) behind Cloudflare: ClientAddr is the edge with
// its port, an IPv6 one in []; ClientHost is already the client.
func TestPeerFromTraefikClientAddr(t *testing.T) {
	r, err := newRule(RuleConfig{
		Name: "not_found_flood", File: "/x", Threshold: 30, Window: Duration(time.Minute), Ban: []Duration{Duration(time.Hour)},
		Patterns: []string{
			`"ClientAddr":"\[?<peer>\]?:\d+".*"DownstreamStatus":404.*"request_Cf-Connecting-Ip":"<ip>"`,
			`"ClientAddr":"\[?<peer>\]?:\d+".*"DownstreamStatus":404`,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.trusted, _ = parseProxies("cloudflare")

	for line, want := range map[string]string{
		`{"ClientAddr":"172.71.147.112:14064","ClientHost":"17.166.25.175","DownstreamStatus":404,"request_Cf-Connecting-Ip":"17.166.25.175"}`:                      "17.166.25.175 " + viaProxy,
		`{"ClientAddr":"104.23.243.88:14125","ClientHost":"2600:1f16:743:ac02::f64a","DownstreamStatus":404,"request_Cf-Connecting-Ip":"2600:1f16:743:ac02::f64a"}`: "2600:1f16:743:ac02::f64a " + viaProxy,
		`{"ClientAddr":"[2606:4700::1]:443","ClientHost":"203.0.113.7","DownstreamStatus":404,"request_Cf-Connecting-Ip":"203.0.113.7"}`:                            "203.0.113.7 " + viaProxy,
		`{"ClientAddr":"198.51.100.9:50000","ClientHost":"198.51.100.9","DownstreamStatus":404,"request_Cf-Connecting-Ip":"192.0.2.55"}`:                            "198.51.100.9 " + viaSpoofed,
	} {
		ip, _, _, how, ok := r.matchHow(line)
		if got := ip.String() + " " + how; !ok || got != want {
			t.Errorf("%s: got %q, want %q", line, got, want)
		}
	}
}

func TestPeerWithoutTrustedProxiesNeverBelievesTheHeader(t *testing.T) {
	r := peerRule(t)
	if ip, _, _, how, _ := r.matchHow(viaCloudflare); ip.String() != "172.70.1.2" || how != viaSpoofed {
		t.Errorf("got %v %q: with no trusted proxy the connection is the client", ip, how)
	}
}

func TestPatternsNeedIPOrPeerOnce(t *testing.T) {
	base := RuleConfig{Name: "x", File: "/x", Threshold: 1, Window: Duration(time.Minute), Ban: []Duration{Duration(time.Hour)}}
	for p, ok := range map[string]bool{
		`from <ip>`:          true,
		`peer <peer>`:        true,
		`<peer> says <ip>`:   true,
		`nothing`:            false,
		`<ip> and <ip>`:      false,
		`<peer> <peer> <ip>`: false,
	} {
		rc := base
		rc.Patterns = []string{p}
		if _, err := newRule(rc); (err == nil) != ok {
			t.Errorf("%q: err %v, want ok %v", p, err, ok)
		}
	}
}

func TestConfigTrustedProxiesAndNamedIgnore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	yaml := `firewall: none
ignore: [cloudflare, 10.0.0.0/8]
trusted_proxies: [cloudflare, 172.18.0.0/16]
rules:
  - name: not_found_flood
    file: /var/log/traefik/access.log
    patterns: ['"ClientHost":"<peer>".*"request_Cf-Connecting-Ip":"<ip>"']
    threshold: 30
    window: 1m
    ban: [1h]
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ignored(netip.MustParsePrefix("104.16.0.1/32")) {
		t.Error("ignore: cloudflare must expand to its ranges")
	}
	if r := cfg.rules[0]; !r.trustedProxy(netip.MustParseAddr("172.18.0.5")) || !r.trustedProxy(netip.MustParseAddr("2606:4700::1")) {
		t.Error("trusted_proxies must reach the rules")
	}

	bad := strings.Replace(yaml, "172.18.0.0/16", "0.0.0.0/0", 1)
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Error("a trusted proxy range as broad as the internet must be refused")
	}
}

func TestTestCommandSaysWhichIPWasCounted(t *testing.T) {
	r := peerRule(t, "cloudflare")
	tl := newTally()
	for _, line := range []string{viaCloudflare, viaCloudflare, forged} {
		tl.add(r, line, false)
	}
	var out bytes.Buffer
	judge(&out, []*Rule{r}, map[*Rule]*tally{r: tl}, func(netip.Prefix) bool { return false }, nil, time.Now())
	got := out.String()
	for _, want := range []string{
		"203.0.113.7  [2 forwarded by a trusted proxy]",
		"198.51.100.9  [1 direct, its forwarded header ignored: not a trusted proxy]",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "192.0.2.55") {
		t.Errorf("the forged IP must never be counted:\n%s", got)
	}
}
