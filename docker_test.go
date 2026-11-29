package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDocker makes the docker CLI this test binary, which prints stdout and
// records the arguments it got.
func fakeDocker(t *testing.T, stdout string) *[][]string {
	t.Helper()
	var calls [][]string
	var mu sync.Mutex
	old := dockerCommand
	dockerCommand = func(ctx context.Context, args ...string) *exec.Cmd {
		mu.Lock()
		calls = append(calls, args)
		mu.Unlock()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestDockerHelper")
		cmd.Env = append(os.Environ(), "SG_DOCKER_HELPER=1", "SG_DOCKER_OUT="+stdout)
		return cmd
	}
	t.Cleanup(func() { dockerCommand = old })
	return &calls
}

func TestDockerHelper(t *testing.T) {
	if os.Getenv("SG_DOCKER_HELPER") != "1" {
		return
	}
	fmt.Print(os.Getenv("SG_DOCKER_OUT"))
	os.Exit(0)
}

func TestDockerPicksContainersByNameGlobOrLabel(t *testing.T) {
	ps := "c3 app-web\nc1 traefik\nc2 app-worker,app-web/worker\nc4 postgres\n\n"

	byName, _ := newDockerSource([]string{"traefik", "app-*"}, "")
	if got := names(byName.pick(ps)); !slices.Equal(got, []string{"app-web", "app-worker", "traefik"}) {
		t.Errorf("by name = %q", got)
	}
	byLabel, _ := newDockerSource(nil, "com.example.scan=true") // docker filters by the label itself
	if got := names(byLabel.pick(ps)); len(got) != 4 {
		t.Errorf("by label = %q", got)
	}
	if d, _ := newDockerSource(nil, ""); d != nil {
		t.Error("no names and no label is no docker source")
	}
	if _, err := newDockerSource([]string{"app-["}, ""); err == nil {
		t.Error("a bad glob must be refused")
	}
}

func TestDockerListsWithTheLabelFilter(t *testing.T) {
	calls := fakeDocker(t, "abc123 traefik\n")
	d, _ := newDockerSource(nil, "com.example.scan=true")

	cs, err := d.containers(context.Background())
	if err != nil || len(cs) != 1 || cs[0] != (container{"abc123", "traefik"}) {
		t.Fatalf("containers = %v, %v", cs, err)
	}
	if got := strings.Join((*calls)[0], " "); got != "ps --no-trunc --format {{.ID}} {{.Names}} --filter label=com.example.scan=true" {
		t.Errorf("docker %s", got)
	}
	if got := attachedContainers(d); got != "(following traefik)" {
		t.Errorf("status = %q", got)
	}
}

func TestDockerRuleNeedsExactlyOneSource(t *testing.T) {
	base := RuleConfig{Name: "flood", Patterns: []string{`"<ip>".*404`}, Threshold: 30, Window: Duration(time.Minute), Ban: []Duration{Duration(time.Hour)}}

	ok := base
	ok.Docker = []string{"traefik"}
	if r, err := newRule(ok); err != nil || r.docker.String() != "docker traefik" {
		t.Fatalf("docker rule: %v", err)
	}
	label := base
	label.DockerLabel = "scan=true"
	if _, err := newRule(label); err != nil {
		t.Fatalf("docker_label rule: %v", err)
	}
	both := ok
	both.File = "/var/log/x.log"
	if _, err := newRule(both); err == nil {
		t.Error("file and docker together must be refused")
	}
}

// The containers running when it starts are followed from now; one a
// redeploy starts, from its first line; one whose follow broke off, from
// where it stopped. A stopped container is let go.
func TestDockerFollowsRedeploys(t *testing.T) {
	var mu sync.Mutex
	listed := [][]container{
		{{"id1", "app"}, {"id3", "traefik"}},
		{{"id2", "app"}, {"id3", "traefik"}}, // app redeployed
	}
	polls := 0
	list := func(context.Context) ([]container, error) {
		mu.Lock()
		defer mu.Unlock()
		cs := listed[min(polls, len(listed)-1)]
		polls++
		return cs, nil
	}

	type call struct{ id, since string }
	calls := make(chan call, 10)
	follows := map[string]int{}
	follow := func(ctx context.Context, c container, since string, out chan<- string) error {
		mu.Lock()
		follows[c.id]++
		n := follows[c.id]
		mu.Unlock()
		calls <- call{c.id, since}
		out <- c.name + " line"
		if c.id == "id1" || (c.id == "id3" && n == 1) {
			return nil // app stops (redeploy); traefik's follow breaks off once
		}
		<-ctx.Done()
		return ctx.Err()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan string, 10)
	go superviseDocker(ctx, &dockerSource{names: []string{"*"}}, list, follow, 20*time.Millisecond, out)

	got := map[string]string{}
	deadline := time.After(10 * time.Second)
	for len(got) < 3 || got["id3 again"] == "" {
		select {
		case c := <-calls:
			key := c.id
			if _, seen := got[key]; seen {
				key += " again"
			}
			got[key] = c.since
		case <-deadline:
			t.Fatalf("follows = %v", got)
		}
	}
	if got["id1"] != fromNow || got["id3"] != fromNow {
		t.Errorf("running at start: %v, want only new lines", got)
	}
	if got["id2"] != fromStart {
		t.Errorf("the redeployed container: since %q, want its whole log", got["id2"])
	}
	if _, err := time.Parse(time.RFC3339Nano, got["id3 again"]); err != nil {
		t.Errorf("a broken-off follow restarts where it stopped, got %q", got["id3 again"])
	}
	if _, again := got["id1 again"]; again {
		t.Error("a stopped container is never followed again")
	}
}

func names(cs []container) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.name
	}
	return out
}
