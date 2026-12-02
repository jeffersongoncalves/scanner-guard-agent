package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Updates the central app asks for in the pull ("update": {"version": "2.14.0"}).
// The central app only names a version: the agent downloads that release of
// its own repository from GitHub, checks it against the release's
// checksums.txt, refuses anything not newer than itself, and installs it the
// way it was installed (deb, rpm or install.sh's binary) from a transient
// systemd unit, outside this service's sandbox, which then restarts it.

const (
	updateReleases = "https://github.com/jeffersongoncalves/scanner-guard-agent/releases/download/"
	updateRetry    = time.Hour // between two tries of the same version
	maxUpdateFile  = 128 << 20 // a release archive
	maxChecksums   = 64 << 10  // checksums.txt
	updateTimeout  = 10 * time.Minute
)

const noSelfUpdate = "can't update itself: not run by systemd 232+ (no INVOCATION_ID); update with install.sh or the package"

var (
	releaseVersion = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`)
	safePath       = regexp.MustCompile(`^/[A-Za-z0-9/._-]+$`)
)

type AgentUpdate struct {
	Version string `json:"version"`
}

// updater does one update. Every outside effect is a field, for the tests.
type updater struct {
	base   string // where the releases are downloaded from
	client *http.Client
	dir    string // download folder, inside the service's state directory
	exe    string // the running binary
	arch   string
	method func(exe string) string               // "deb", "rpm" or "tar"
	run    func(script string, out string) error // runs script outside the sandbox, its output in out
}

func newUpdater(stateFile string) *updater {
	exe, _ := os.Executable()
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return &updater{
		base: updateReleases, client: newCentralClient(updateTimeout), dir: filepath.Join(filepath.Dir(stateFile), "update"),
		exe: exe, arch: runtime.GOARCH, method: installMethod, run: runOutsideSandbox,
	}
}

// startUpdate runs u in the background when it names a newer release than
// this one, auto_update is on, and that version wasn't tried in the last hour.
func (a *Agent) startUpdate(ctx context.Context, u *AgentUpdate, now time.Time) {
	if u == nil || !a.cfg.Central.autoUpdateOn() || !wantsUpdate(version, u.Version) {
		return
	}
	if os.Getenv("INVOCATION_ID") == "" {
		// Not the systemd service, or a systemd before 232 (no INVOCATION_ID,
		// no systemd-run --wait): nothing would install and restart it. Say so
		// in the panel instead of leaving the update pending without a reason.
		a.mu.Lock()
		a.updateErr = noSelfUpdate
		a.mu.Unlock()
		return
	}
	a.mu.Lock()
	if last, ok := a.updateTried[u.Version]; ok && now.Sub(last) < updateRetry || a.updating {
		a.mu.Unlock()
		return
	}
	a.updateTried[u.Version] = now
	a.updating = true
	a.mu.Unlock()

	go func() {
		log.Printf("update to %s asked by the central app", u.Version)
		err := a.updater.update(ctx, u.Version)
		a.mu.Lock()
		a.updating = false
		a.updateErr = ""
		if err != nil {
			a.updateErr = truncate(err.Error(), 2000)
		}
		a.mu.Unlock()
		if err != nil {
			log.Printf("update to %s: %v (tried again in %s)", u.Version, err, updateRetry)
		}
		// On success the transient unit restarts this service: nothing else to do.
	}()
}

// wantsUpdate: target is a release newer than current, and current is a
// release too (a dev build never replaces itself).
func wantsUpdate(current, target string) bool {
	return releaseVersion.MatchString(current) && releaseVersion.MatchString(target) && versionLess(current, target)
}

func (u *updater) update(ctx context.Context, v string) error {
	// It goes into the install script (and a sed expression): a plain path only.
	if !safePath.MatchString(u.exe) {
		return fmt.Errorf("can't update a binary at %q", u.exe)
	}
	method := u.method(u.exe)
	ext := map[string]string{"deb": "deb", "rpm": "rpm", "tar": "tar.gz"}[method]
	name := fmt.Sprintf("scanner-guard-agent_%s_linux_%s.%s", v, u.arch, ext)
	base := u.base + v + "/"

	sums, err := u.fetch(ctx, base+"checksums.txt", maxChecksums)
	if err != nil {
		return fmt.Errorf("checksums.txt: %w", err)
	}
	want := checksumOf(sums, name)
	if want == "" {
		return fmt.Errorf("%s is not in the release's checksums.txt", name)
	}

	if err := os.RemoveAll(u.dir); err != nil {
		return err
	}
	if err := os.MkdirAll(u.dir, 0o700); err != nil {
		return err
	}
	file := filepath.Join(u.dir, name)
	if err := u.download(ctx, base+name, file, want); err != nil {
		return err
	}

	var script string
	switch method {
	case "deb":
		// confold: an edited /etc/scanner-guard/agent.yaml is kept, never asked about.
		script = "dpkg -i --force-confold --force-confdef " + shellQuote(file)
	case "rpm":
		script = "rpm -U --replacepkgs " + shellQuote(file)
	default:
		bin, unit, err := extractRelease(file, u.dir)
		if err != nil {
			return err
		}
		// install.sh's layout: the binary where it runs from, and the unit it
		// wrote in /etc/systemd/system pointing to it (a packaged unit is the package's).
		// -p and the prefix cut, not -P/--value: systemd before 246 (Ubuntu 20.04,
		// CentOS 7) has neither -P nor, before 230, --value.
		script = "install -m 0755 " + shellQuote(bin) + " " + shellQuote(u.exe) +
			` && UNIT=$(systemctl show -p FragmentPath scanner-guard-agent.service | sed 's/^FragmentPath=//')` +
			` && case "$UNIT" in /etc/systemd/system/*) sed "s#/usr/bin/scanner-guard-agent#` + u.exe + `#" ` + shellQuote(unit) + ` > "$UNIT" ;; esac`
	}
	script += " && systemctl daemon-reload && systemctl restart scanner-guard-agent.service"

	log.Printf("update to %s: installing %s (%s)", v, name, method)
	out := filepath.Join(u.dir, "install.log")
	if err := u.run(script, out); err != nil {
		raw, _ := os.ReadFile(out)
		return fmt.Errorf("install: %v: %s", err, lastLines(strings.TrimSpace(string(raw)), 5))
	}
	return nil
}

func (u *updater) get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s answered %s", url, resp.Status)
	}
	return resp, nil
}

func (u *updater) fetch(ctx context.Context, url string, limit int64) (string, error) {
	resp, err := u.get(ctx, url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return string(raw), err
}

// download writes url to path, refusing it unless its SHA-256 is want.
func (u *updater) download(ctx context.Context, url, path, want string) error {
	resp, err := u.get(ctx, url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxUpdateFile+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch got := hex.EncodeToString(h.Sum(nil)); {
	case err != nil:
	case n > maxUpdateFile:
		err = fmt.Errorf("%s is over %d MB", filepath.Base(path), maxUpdateFile>>20)
	case got != want:
		err = fmt.Errorf("%s: checksum %s, the release says %s", filepath.Base(path), got, want)
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// checksumOf finds name's SHA-256 in a checksums.txt ("<hex>  <name>").
func checksumOf(sums, name string) string {
	sc := bufio.NewScanner(strings.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[1] == name && len(f[0]) == 64 {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

// extractRelease takes the binary and the systemd unit out of a release
// tar.gz into dir, and nothing else.
func extractRelease(archive, dir string) (bin, unit string, err error) {
	f, err := os.Open(archive)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", "", err
	}
	want := map[string]string{
		"scanner-guard-agent":                   filepath.Join(dir, "scanner-guard-agent.new"),
		"packaging/scanner-guard-agent.service": filepath.Join(dir, "scanner-guard-agent.service"),
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", err
		}
		dst, ok := want[strings.TrimPrefix(h.Name, "./")]
		if !ok || h.Typeflag != tar.TypeReg {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
		if err != nil {
			return "", "", err
		}
		_, err = io.Copy(out, io.LimitReader(tr, maxUpdateFile))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return "", "", err
		}
	}
	bin, unit = want["scanner-guard-agent"], want["packaging/scanner-guard-agent.service"]
	for _, p := range []string{bin, unit} {
		if _, err := os.Stat(p); err != nil {
			return "", "", fmt.Errorf("%s is missing from the release archive", filepath.Base(p))
		}
	}
	return bin, unit, nil
}

// installMethod tells how this binary was installed: by a package, or by
// install.sh (a plain binary).
func installMethod(exe string) string {
	if exec.Command("dpkg-query", "-S", exe).Run() == nil {
		return "deb"
	}
	if exec.Command("rpm", "-qf", exe).Run() == nil {
		return "rpm"
	}
	return "tar"
}

// runOutsideSandbox runs script in a transient unit, where the service's
// read-only /usr and /etc don't apply (as nginx -t does), waiting for it.
// The restart at its end stops this process; the unit carries on alone.
func runOutsideSandbox(script, out string) error {
	ctx, cancel := context.WithTimeout(context.Background(), updateTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "systemd-run", "--quiet", "--wait", "--collect", "--unit=scanner-guard-agent-update",
		"--description=scanner-guard-agent self-update", "/bin/sh", "-c", "("+script+") > "+shellQuote(out)+" 2>&1").Run()
}

// shellQuote quotes s for sh. Only paths the agent built go through it.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
