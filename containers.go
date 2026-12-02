package main

import (
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// Container is a Docker container of the server, running or not: what runs
// there and which version, for the snapshot.
type Container struct {
	Name    string `json:"name"`
	Image   string `json:"image"`   // without the tag: chatwoot/chatwoot
	Version string `json:"version"` // the image tag, or its org.opencontainers.image.version label when the tag says nothing (latest)
	State   string `json:"state"`   // running, exited, restarting...
	Status  string `json:"status"`  // docker's own words: "Up 3 days", "Exited (0) 2 hours ago"
	Ports   string `json:"ports"`   // the published ports, as docker lists them: "0.0.0.0:3000->3000/tcp"
	Project string `json:"project"` // its docker compose project, "" when started on its own
}

const maxContainers = 500

// psLine is one line of `docker ps --format '{{json .}}'`.
type psLine struct {
	Names, Image, State, Status, Ports, Labels string
}

// containers lists every container of the server, sorted by name. nil when
// docker isn't there or doesn't answer: not an error, most servers have none.
func (c *collector) containers() []Container {
	out, err := c.exec(10*time.Second, "docker", "ps", "--all", "--no-trunc", "--format", "{{json .}}")
	if err != nil {
		return nil
	}
	return parseContainers(out)
}

func parseContainers(out string) []Container {
	var list []Container
	for _, line := range strings.Split(out, "\n") {
		var p psLine
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &p) != nil || p.Names == "" {
			continue
		}
		labels := parseLabels(p.Labels)
		image, tag := splitImage(p.Image)
		if v := labels["org.opencontainers.image.version"]; v != "" && (tag == "latest" || tag == "") {
			tag = v
		}
		name, _, _ := strings.Cut(p.Names, ",") // a linked container lists several
		list = append(list, Container{
			Name: truncate(name, 255), Image: truncate(image, 255), Version: truncate(tag, 100),
			State: truncate(p.State, 30), Status: truncate(p.Status, 100), Ports: truncate(p.Ports, 500),
			Project: truncate(labels["com.docker.compose.project"], 100),
		})
	}
	slices.SortFunc(list, func(a, b Container) int { return strings.Compare(a.Name, b.Name) })
	return list[:min(len(list), maxContainers)]
}

// splitImage splits "ghcr.io/org/app:1.2@sha256:..." into the image and its
// tag ("" without one). A registry port (localhost:5000/app) is not a tag.
func splitImage(ref string) (image, tag string) {
	ref, _, _ = strings.Cut(ref, "@")
	slash := strings.LastIndex(ref, "/")
	if i := strings.LastIndex(ref, ":"); i > slash {
		return ref[:i], ref[i+1:]
	}
	return ref, ""
}

// parseLabels reads docker's "k=v,k2=v2". ponytail: a comma inside a value
// splits it; the two labels read here (compose project, image version) never
// carry one.
func parseLabels(s string) map[string]string {
	m := map[string]string{}
	for _, kv := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[strings.TrimSpace(k)] = v
		}
	}
	return m
}
