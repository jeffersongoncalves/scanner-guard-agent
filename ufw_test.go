package main

import (
	"slices"
	"testing"
	"time"
)

// A Forge server: Redis opened to one internal IP, MySQL to a range.
const forgeUFW = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22                         ALLOW IN    Anywhere
80                         ALLOW IN    Anywhere
443                        ALLOW IN    Anywhere
6379                       ALLOW IN    10.166.121.41              # Redis app-41
3306/tcp                   ALLOW IN    10.166.121.0/24
6000:6100/tcp              ALLOW IN    203.0.113.10
9000                       DENY IN     Anywhere
8080                       ALLOW IN    Anywhere
OpenSSH                    ALLOW IN    Anywhere
22 (v6)                    ALLOW IN    Anywhere (v6)
6379 (v6)                  ALLOW IN    fd00::41                   # Redis app-41
`

func TestUFWAllowedFrom(t *testing.T) {
	r := parseUFW(forgeUFW)
	for port, want := range map[int]struct {
		from   []string
		closed bool
	}{
		6379: {[]string{"10.166.121.41", "fd00::41"}, true},
		3306: {[]string{"10.166.121.0/24"}, true},
		6050: {[]string{"203.0.113.10"}, true},
		9000: {nil, true},  // no ALLOW for it: the default denies it
		8080: {nil, false}, // open to anyone
		22:   {nil, false},
	} {
		from, closed := r.allowedFrom(port)
		if closed != want.closed || !slices.Equal(from, want.from) {
			t.Errorf("port %d: %v %v, want %v %v", port, from, closed, want.from, want.closed)
		}
	}
}

func TestUFWOpenWhenItCantTell(t *testing.T) {
	for name, out := range map[string]string{
		"inactive":        "Status: inactive\n",
		"missing":         "",
		"default allow":   "Status: active\nDefault: allow (incoming), allow (outgoing)\n\n6379   ALLOW IN    10.0.0.5\n",
		"all from anyone": "Status: active\nDefault: deny (incoming)\n\nAnywhere                   ALLOW IN    Anywhere\n",
		"unknown profile": "Status: active\nDefault: deny (incoming)\n\nMyApp                      ALLOW IN    Anywhere\n",
		"interface":       "Status: active\nDefault: deny (incoming)\n\n6379 on eth1               ALLOW IN    Anywhere\n",
	} {
		if _, closed := parseUFW(out).allowedFrom(6379); closed {
			t.Errorf("%s: read as closed", name)
		}
	}
	if from, closed := parseUFW("Status: active\nDefault: reject (incoming)\n\nAnywhere                   ALLOW IN    10.0.0.0/8\n").allowedFrom(6379); !closed || !slices.Equal(from, []string{"10.0.0.0/8"}) {
		t.Errorf("every port from a range: %v %v", from, closed)
	}
}

// The redis of ADPROD-04: bound to every address, ufw lets only app-41 in. No
// public-bind finding, and the service says why; a container's port skips ufw.
func TestFirewalledServicesAreNoPublicBind(t *testing.T) {
	c := &collector{exec: func(_ time.Duration, name string, _ ...string) (string, error) {
		if name == "ufw" {
			return forgeUFW, nil
		}
		return "", nil
	}}
	svcs := []Service{
		{Name: "redis-server", Port: 6379, Bind: "0.0.0.0"},
		{Name: "redis-server", Port: 6379, Bind: "::"},
		{Name: "node", Port: 8080, Bind: "0.0.0.0"},
		{Name: "mysqld", Port: 3306, Bind: "0.0.0.0", Manager: "docker"},
		{Name: "redis-server", Port: 6380, Bind: "127.0.0.1"},
	}
	c.firewalled(svcs)

	if svcs[0].Firewall != "ufw: 10.166.121.41, fd00::41" || svcs[1].Firewall != svcs[0].Firewall {
		t.Errorf("redis firewall = %q", svcs[0].Firewall)
	}
	if svcs[2].Firewall != "" || svcs[3].Firewall != "" || svcs[4].Firewall != "" {
		t.Errorf("open, docker or loopback marked: %+v", svcs[2:])
	}
	got := findingIDs(publicBinds(svcs))
	slices.Sort(got)
	if want := []string{"critical public-bind:mysqld:3306", "high public-bind:node:8080"}; !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}
