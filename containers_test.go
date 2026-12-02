package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const fakeDockerPS = `{"Command":"\"docker-entrypoint.sh\"","CreatedAt":"2026-11-01 10:00:00 -0300 -03","ID":"aaa","Image":"chatwoot/chatwoot:v3.13.0","Labels":"com.docker.compose.project=chatwoot,com.docker.compose.service=rails","Names":"chatwoot-rails-1","Ports":"0.0.0.0:3000->3000/tcp, [::]:3000->3000/tcp","State":"running","Status":"Up 3 days"}
{"ID":"bbb","Image":"atendai/evolution-api:latest","Labels":"org.opencontainers.image.version=2.1.1,com.docker.compose.project=evolution","Names":"evolution_api","Ports":"0.0.0.0:8080->8080/tcp","State":"running","Status":"Up 3 days"}
{"ID":"ccc","Image":"portainer/portainer-ce","Labels":"","Names":"portainer","Ports":"0.0.0.0:9443->9443/tcp","State":"running","Status":"Up 2 weeks"}
{"ID":"ddd","Image":"localhost:5000/ocr@sha256:abcd","Labels":"","Names":"ocr-old,ocr-link","Ports":"","State":"exited","Status":"Exited (0) 2 hours ago"}
not json
`

func TestParseContainers(t *testing.T) {
	got := parseContainers(fakeDockerPS)
	var lines []string
	for _, c := range got {
		lines = append(lines, strings.Join([]string{c.Name, c.Image, c.Version, c.State, c.Project, c.Ports}, "|"))
	}
	want := []string{
		"chatwoot-rails-1|chatwoot/chatwoot|v3.13.0|running|chatwoot|0.0.0.0:3000->3000/tcp, [::]:3000->3000/tcp",
		"evolution_api|atendai/evolution-api|2.1.1|running|evolution|0.0.0.0:8080->8080/tcp", // latest: the image label
		"ocr-old|localhost:5000/ocr||exited||",                                               // registry port is not a tag, digest dropped
		"portainer|portainer/portainer-ce||running||0.0.0.0:9443->9443/tcp",                  // no tag
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("containers =\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if got[0].Status != "Up 3 days" {
		t.Errorf("status = %q", got[0].Status)
	}
}

func TestSnapshotContainers(t *testing.T) {
	now := time.Now()
	c, cfg := fakeServer(t, now)

	// No docker: always an empty JSON list, never null.
	raw, _ := json.Marshal(c.collect(cfg, now))
	if !strings.Contains(string(raw), `"containers":[]`) {
		t.Errorf("no docker: %s", raw)
	}

	exec := c.exec
	c.exec = func(d time.Duration, name string, args ...string) (string, error) {
		if name == "docker" {
			return fakeDockerPS, nil
		}
		return exec(d, name, args...)
	}
	if s := c.collect(cfg, now); len(s.Containers) != 4 || s.Containers[0].Name != "chatwoot-rails-1" {
		t.Errorf("containers = %+v", s.Containers)
	}
}

func TestBridgeInterface(t *testing.T) {
	for name, want := range map[string]bool{
		"docker0": true, "br-3f2a9c1d": true, "veth12ab": true, "docker_gwbridge": true,
		"eth0": false, "ens18": false, "enp0s3": false, "bond0": false, "wg0": false,
	} {
		if bridgeInterface(name) != want {
			t.Errorf("bridgeInterface(%q) = %v", name, !want)
		}
	}
}
