package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os/exec"
	"path"
	"slices"
	"strings"
	"time"
)

// dockerSource is a rule's containers: by name (globs: app-*) and/or by label
// (key=value, or key). Containers come and go with every redeploy, so the
// source is followed by name and label, never by id.
type dockerSource struct {
	names []string
	label string
}

func newDockerSource(names []string, label string) (*dockerSource, error) {
	if len(names) == 0 && label == "" {
		return nil, nil
	}
	for _, n := range names {
		if _, err := path.Match(n, ""); err != nil || n == "" {
			return nil, fmt.Errorf("docker: bad container name or glob %q", n)
		}
	}
	return &dockerSource{names: names, label: label}, nil
}

func (d *dockerSource) String() string {
	parts := slices.Clone(d.names)
	if d.label != "" {
		parts = append(parts, "label "+d.label)
	}
	return "docker " + strings.Join(parts, ",")
}

type container struct{ id, name string }

// dockerCommand runs the docker CLI. Shelling out keeps the binary static, as
// with journalctl. A variable so tests can stand in for it.
var dockerCommand = func(ctx context.Context, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "docker", args...)
}

// containers lists the running containers of the source.
func (d *dockerSource) containers(ctx context.Context) ([]container, error) {
	args := []string{"ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"}
	if d.label != "" {
		args = append(args, "--filter", "label="+d.label)
	}
	out, err := dockerCommand(ctx, args...).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("docker ps: %w", err)
	}
	return d.pick(string(out)), nil
}

// pick keeps the `docker ps` lines whose name matches one of the globs (every
// line when the source is a label only), sorted by name.
func (d *dockerSource) pick(ps string) []container {
	var out []container
	for _, line := range strings.Split(ps, "\n") {
		id, names, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(names, ",") // a linked container lists several
		if len(d.names) == 0 || slices.ContainsFunc(d.names, func(g string) bool { ok, _ := path.Match(g, name); return ok }) {
			out = append(out, container{id: id, name: name})
		}
	}
	slices.SortFunc(out, func(a, b container) int { return strings.Compare(a.name, b.name) })
	return out
}

// Where a follow starts: only new lines (the containers running when the agent
// starts), from where it stopped (a follow that broke off), or the container's
// whole log (one started since: a redeploy, its first lines included).
const (
	fromNow   = "now"
	fromStart = ""
)

// followContainer streams the container's stdout and stderr, until it stops.
func followContainer(ctx context.Context, c container, since string, out chan<- string) error {
	args := []string{"logs", "--follow"}
	switch since {
	case fromNow:
		args = append(args, "--tail=0")
	case fromStart:
	default:
		args = append(args, "--since="+since)
	}
	cmd := dockerCommand(ctx, append(args, c.id)...)
	return streamLines(ctx, cmd, out)
}

// streamLines runs cmd and sends its stdout and stderr, line by line.
func streamLines(ctx context.Context, cmd *exec.Cmd, out chan<- string) error {
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		pw.Close()
		done <- err
	}()
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		select {
		case out <- sc.Text():
		case <-ctx.Done():
		}
	}
	pr.Close() // a line over the buffer: unblock the writer
	return <-done
}

// dockerPoll is how often the containers are listed again: how soon the
// container of a redeploy is followed.
const dockerPoll = 10 * time.Second

func tailDocker(ctx context.Context, d *dockerSource, out chan<- string) {
	superviseDocker(ctx, d, d.containers, followContainer, dockerPoll, out)
}

// superviseDocker follows every container of the source, listing them again
// every poll and as soon as a follow ends (its container stopped: the new one
// of a redeploy shows up then). ponytail: polls `docker ps`; `docker events`
// if 10s to pick a new container up is ever too slow.
func superviseDocker(ctx context.Context, d fmt.Stringer, list func(context.Context) ([]container, error),
	follow func(context.Context, container, string, chan<- string) error, every time.Duration, out chan<- string) {
	type ended struct {
		c   container
		err error
	}
	running := map[string]context.CancelFunc{}
	stopped := map[string]time.Time{} // when the follow of a still-listed container ended
	done := make(chan ended)
	first, listErr, attached := true, "", ""
	tick := time.NewTicker(every)
	defer tick.Stop()
	defer func() {
		for _, cancel := range running {
			cancel()
		}
	}()

	for {
		cs, err := list(ctx)
		switch {
		case err != nil:
			if err.Error() != listErr { // once per new error, not every poll
				log.Printf("%s: %v (retrying every %s)", d, err, every)
			}
			listErr = err.Error()
		default:
			listErr = ""
			seen := map[string]bool{}
			var names []string
			for _, c := range cs {
				seen[c.id] = true
				names = append(names, c.name)
				if running[c.id] != nil {
					continue
				}
				since := fromStart
				if t, ok := stopped[c.id]; ok {
					since = t.UTC().Format(time.RFC3339Nano)
				} else if first {
					since = fromNow
				}
				cctx, cancel := context.WithCancel(ctx)
				running[c.id] = cancel
				go func() {
					err := follow(cctx, c, since, out)
					select {
					case done <- ended{c, err}:
					case <-ctx.Done():
					}
				}()
			}
			for id := range stopped {
				if !seen[id] {
					delete(stopped, id) // gone for good
				}
			}
			if now := strings.Join(names, ","); now != attached {
				if now == "" {
					log.Printf("%s: no running container matches (waiting for one)", d)
				} else {
					log.Printf("%s: following %s", d, now)
				}
				attached = now
			}
			first = false
		}

		select {
		case <-ctx.Done():
			return
		case e := <-done:
			running[e.c.id]()
			delete(running, e.c.id)
			stopped[e.c.id] = time.Now()
			if e.err != nil && ctx.Err() == nil {
				log.Printf("%s: docker logs %s ended: %v", d, e.c.name, e.err)
			}
			sleep(ctx, time.Second) // a follow that fails at once doesn't spin
		case <-tick.C:
		}
	}
}
