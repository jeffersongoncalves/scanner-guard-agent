package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWantsUpdate(t *testing.T) {
	for _, c := range []struct {
		current, target string
		want            bool
	}{
		{"2.13.0", "2.14.0", true},
		{"2.13.0", "2.13.10", true},
		{"2.9.0", "2.10.0", true},
		{"2.13.0", "2.13.0", false}, // the same
		{"2.13.0", "2.12.9", false}, // never a downgrade
		{"dev", "2.14.0", false},    // a dev build stays
		{"2.13.0", "2.14.0-rc1", false},
		{"2.13.0", "../../evil", false},
		{"2.13.0", "", false},
	} {
		if got := wantsUpdate(c.current, c.target); got != c.want {
			t.Errorf("wantsUpdate(%q, %q) = %v", c.current, c.target, got)
		}
	}
}

func TestChecksumOf(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	sums := sum + "  scanner-guard-agent_2.14.0_linux_amd64.deb\n" + strings.Repeat("cd", 32) + "  scanner-guard-agent_2.14.0_linux_amd64.deb.sig\n"
	if got := checksumOf(sums, "scanner-guard-agent_2.14.0_linux_amd64.deb"); got != sum {
		t.Errorf("checksumOf = %q", got)
	}
	if got := checksumOf(sums, "scanner-guard-agent_2.14.0_linux_arm64.deb"); got != "" {
		t.Errorf("checksumOf(missing) = %q", got)
	}
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// releaseServer serves a fake GitHub release of 2.14.0; tamper changes an
// archive after its checksum was taken.
func releaseServer(t *testing.T, assets map[string][]byte, tamper bool) *httptest.Server {
	var sums strings.Builder
	for name, body := range assets {
		h := sha256.Sum256(body)
		sums.WriteString(hex.EncodeToString(h[:]) + "  " + name + "\n")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/2.14.0/")
		if name == "checksums.txt" {
			w.Write([]byte(sums.String()))
			return
		}
		body, ok := assets[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if tamper {
			body = append([]byte("x"), body...)
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testUpdater(t *testing.T, srv *httptest.Server, method string) (*updater, *string) {
	script := new(string)
	return &updater{
		base: srv.URL + "/", client: srv.Client(), dir: filepath.Join(t.TempDir(), "update"),
		exe: "/usr/local/bin/scanner-guard-agent", arch: "amd64",
		method: func(string) string { return method },
		run: func(s, out string) error {
			*script = s
			return nil
		},
	}, script
}

func TestUpdateWithAPackage(t *testing.T) {
	srv := releaseServer(t, map[string][]byte{
		"scanner-guard-agent_2.14.0_linux_amd64.deb": []byte("deb package"),
		"scanner-guard-agent_2.14.0_linux_amd64.rpm": []byte("rpm package"),
	}, false)

	for method, want := range map[string]string{
		"deb": "dpkg -i --force-confold --force-confdef '",
		"rpm": "rpm -U --replacepkgs '",
	} {
		u, script := testUpdater(t, srv, method)
		if err := u.update(context.Background(), "2.14.0"); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		file := filepath.Join(u.dir, "scanner-guard-agent_2.14.0_linux_amd64."+method)
		if raw, _ := os.ReadFile(file); string(raw) != method+" package" {
			t.Errorf("%s: downloaded %q", method, raw)
		}
		if !strings.HasPrefix(*script, want+file+"'") || !strings.HasSuffix(*script, "&& systemctl daemon-reload && systemctl restart scanner-guard-agent.service") {
			t.Errorf("%s: script = %s", method, *script)
		}
	}
}

func TestUpdateWithInstallShBinary(t *testing.T) {
	srv := releaseServer(t, map[string][]byte{
		"scanner-guard-agent_2.14.0_linux_amd64.tar.gz": tarGz(t, map[string]string{
			"README.md":                             "readme",
			"scanner-guard-agent":                   "new binary",
			"packaging/scanner-guard-agent.service": "ExecStart=/usr/bin/scanner-guard-agent run",
		}),
	}, false)
	u, script := testUpdater(t, srv, "tar")

	if err := u.update(context.Background(), "2.14.0"); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(u.dir, "scanner-guard-agent.new")
	if raw, _ := os.ReadFile(bin); string(raw) != "new binary" {
		t.Errorf("binary = %q", raw)
	}
	if _, err := os.Stat(filepath.Join(u.dir, "README.md")); err == nil {
		t.Error("extracted a file it doesn't need")
	}
	for _, part := range []string{
		"install -m 0755 '" + bin + "' '/usr/local/bin/scanner-guard-agent'",
		// Old systemd (before 246) has no -P: the property is cut from -p's "FragmentPath=...".
		`UNIT=$(systemctl show -p FragmentPath scanner-guard-agent.service | sed 's/^FragmentPath=//')`,
		`/etc/systemd/system/*) sed "s#/usr/bin/scanner-guard-agent#/usr/local/bin/scanner-guard-agent#"`,
		"systemctl restart scanner-guard-agent.service",
	} {
		if !strings.Contains(*script, part) {
			t.Errorf("script misses %q:\n%s", part, *script)
		}
	}
}

func TestUpdateRefusesWhatDoesNotMatch(t *testing.T) {
	assets := map[string][]byte{"scanner-guard-agent_2.14.0_linux_amd64.deb": []byte("deb package")}

	// Changed after the checksum was taken: never run.
	u, script := testUpdater(t, releaseServer(t, assets, true), "deb")
	if err := u.update(context.Background(), "2.14.0"); err == nil || !strings.Contains(err.Error(), "checksum") || *script != "" {
		t.Errorf("tampered: err = %v, script %q", err, *script)
	}
	if entries, _ := os.ReadDir(u.dir); len(entries) != 0 {
		t.Errorf("left %d file(s) behind", len(entries))
	}

	// Not in checksums.txt (no rpm in this release).
	u, script = testUpdater(t, releaseServer(t, assets, false), "rpm")
	if err := u.update(context.Background(), "2.14.0"); err == nil || *script != "" {
		t.Errorf("missing asset: err = %v, script %q", err, *script)
	}

	// A binary path that can't go into the script.
	u, script = testUpdater(t, releaseServer(t, assets, false), "deb")
	u.exe = "/opt/it's here/scanner-guard-agent"
	if err := u.update(context.Background(), "2.14.0"); err == nil || *script != "" {
		t.Errorf("odd path: err = %v, script %q", err, *script)
	}
}

func TestStartUpdateOnlyWhenWanted(t *testing.T) {
	t.Setenv("INVOCATION_ID", "test")
	old := version
	version = "2.13.0"
	t.Cleanup(func() { version = old })

	runs := make(chan string, 4)
	srv := releaseServer(t, map[string][]byte{"scanner-guard-agent_2.14.0_linux_amd64.deb": []byte("deb")}, false)
	u, _ := testUpdater(t, srv, "deb")
	u.run = func(s, out string) error {
		runs <- s
		return nil
	}
	off := false
	a := &Agent{cfg: &Config{}, updater: u, updateTried: map[string]time.Time{}}
	now := time.Now()
	wait := func() bool {
		select {
		case <-runs:
			return true
		case <-time.After(2 * time.Second):
			return false
		}
	}

	a.startUpdate(context.Background(), &AgentUpdate{Version: "2.13.0"}, now)
	a.startUpdate(context.Background(), nil, now)
	a.cfg.Central.AutoUpdate = &off
	a.startUpdate(context.Background(), &AgentUpdate{Version: "2.14.0"}, now)
	select {
	case s := <-runs:
		t.Fatalf("updated when it shouldn't: %s", s)
	case <-time.After(100 * time.Millisecond):
	}

	a.cfg.Central.AutoUpdate = nil
	a.startUpdate(context.Background(), &AgentUpdate{Version: "2.14.0"}, now)
	if !wait() {
		t.Fatal("did not update to 2.14.0")
	}
	// Once an hour per version.
	time.Sleep(50 * time.Millisecond) // the goroutine clears updating
	a.startUpdate(context.Background(), &AgentUpdate{Version: "2.14.0"}, now.Add(30*time.Minute))
	if wait() {
		t.Fatal("tried again within the hour")
	}
	a.startUpdate(context.Background(), &AgentUpdate{Version: "2.14.0"}, now.Add(61*time.Minute))
	if !wait() {
		t.Fatal("did not try again after an hour")
	}
}

func TestStartUpdateSaysWhyWithoutSystemd(t *testing.T) {
	t.Setenv("INVOCATION_ID", "")
	old := version
	version = "2.13.0"
	t.Cleanup(func() { version = old })

	u := &updater{run: func(s, out string) error {
		t.Fatalf("ran an update without systemd: %s", s)
		return nil
	}}
	a := &Agent{cfg: &Config{}, updater: u, updateTried: map[string]time.Time{}}

	a.startUpdate(context.Background(), &AgentUpdate{Version: "2.13.0"}, time.Now())
	if a.updateErr != "" {
		t.Fatalf("update_error without a newer release: %q", a.updateErr)
	}
	a.startUpdate(context.Background(), &AgentUpdate{Version: "2.14.0"}, time.Now())
	if a.updateErr != noSelfUpdate {
		t.Fatalf("update_error = %q", a.updateErr)
	}
}

func TestStartUpdateReportsTheFailure(t *testing.T) {
	t.Setenv("INVOCATION_ID", "test")
	old := version
	version = "2.13.0"
	t.Cleanup(func() { version = old })

	srv := releaseServer(t, map[string][]byte{"scanner-guard-agent_2.14.0_linux_amd64.deb": []byte("deb")}, true)
	u, _ := testUpdater(t, srv, "deb")
	a := &Agent{cfg: &Config{}, updater: u, updateTried: map[string]time.Time{}}
	a.startUpdate(context.Background(), &AgentUpdate{Version: "2.14.0"}, time.Now())

	deadline := time.Now().Add(2 * time.Second)
	for {
		a.mu.Lock()
		msg, busy := a.updateErr, a.updating
		a.mu.Unlock()
		if !busy && msg != "" {
			if !strings.Contains(msg, "checksum") {
				t.Errorf("update_error = %q", msg)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no update_error")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPullDecodesTheUpdate(t *testing.T) {
	var dl Denylist
	if err := json.Unmarshal([]byte(`{"bans":[],"update":{"version":"2.14.0"}}`), &dl); err != nil || dl.Update == nil || dl.Update.Version != "2.14.0" {
		t.Errorf("update = %+v, %v", dl.Update, err)
	}
	dl = Denylist{}
	if err := json.Unmarshal([]byte(`{"bans":[]}`), &dl); err != nil || dl.Update != nil {
		t.Errorf("no update = %+v, %v", dl.Update, err)
	}
}
