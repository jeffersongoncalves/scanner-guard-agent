package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fakeListening = `LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1234,fd=6),("nginx",pid=1233,fd=6))
LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=1300,fd=6))
LISTEN 0 511 [::]:6379 [::]:* users:(("redis-server",pid=1300,fd=7))
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=900,fd=3))
LISTEN 0 80 127.0.0.1:3306 0.0.0.0:* users:(("mysqld",pid=1400,fd=20))
LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=500,fd=14))
LISTEN 0 511 *:9000 *:* users:(("php-fpm8.3",pid=1500,fd=8))
LISTEN 0 511 0.0.0.0:8080 0.0.0.0:*
`

const fakeEstablished = `0 0 10.0.0.10:51234 10.0.0.20:3306 users:(("php-fpm8.3",pid=1501,fd=9))
0 0 10.0.0.10:443 203.0.113.50:60000 users:(("nginx",pid=1235,fd=10))
0 0 10.0.0.10:40000 [::ffff:198.51.100.7]:443 users:(("php-fpm8.3",pid=1501,fd=11))
0 0 10.0.0.10:40001 198.51.100.7:443 users:(("php-fpm8.3",pid=1502,fd=11))
`

const fakeDF = `Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/sda1 100 90 10 90% /
/dev/sdb1 100 10 90 10% /data
`

// The secrets planted in the fake server: none may ever reach a snapshot.
var planted = []string{"hunter2-db", "planted-app-key", "planted-redis", "planted-aws", "planted-mail", "planted-token", "planted-cmd-token", "planted-pusher"}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func certPEM(t *testing.T, notAfter time.Time) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shop.test"}, NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// fakeServer lays out a Forge-like server: a Laravel site on PHP 8.3 with its
// .env full of secrets, a legacy PHP 5.6 site, Horizon under supervisor, a
// Redis with protected-mode off, a full disk and a certificate expiring soon.
func fakeServer(t *testing.T, now time.Time) (*collector, *Config) {
	dir := t.TempDir()
	shop := filepath.Join(dir, "shop")
	legacy := filepath.Join(dir, "legacy")

	write(t, filepath.Join(dir, "proc", "stat"), "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 2 3\n")
	write(t, filepath.Join(dir, "proc", "meminfo"), "MemTotal:        8000000 kB\nMemFree:  100 kB\nMemAvailable:    2000000 kB\n")
	write(t, filepath.Join(dir, "proc", "uptime"), "1036800.55 100.00\n")
	write(t, filepath.Join(dir, "proc", "1234", "cgroup"), "0::/system.slice/nginx.service\n")
	write(t, filepath.Join(dir, "proc", "1300", "cgroup"), "12:pids:/system.slice/redis-server.service\n1:name=systemd:/system.slice/redis-server.service\n")
	write(t, filepath.Join(dir, "proc", "1500", "cgroup"), "0::/system.slice/php8.3-fpm.service\n")
	write(t, filepath.Join(dir, "os-release"), "NAME=\"Ubuntu\"\nVERSION_ID=\"18.04\"\nID=ubuntu\nPRETTY_NAME=\"Ubuntu 18.04.6 LTS\"\n")

	write(t, filepath.Join(dir, "cert.pem"), certPEM(t, now.Add(2*24*time.Hour)))
	write(t, filepath.Join(dir, "nginx", "sites-enabled", "shop.test"), `server {
    listen 80;
    server_name shop.test www.shop.test;
    return 301 https://shop.test$request_uri;
}
server {
    listen 443 ssl http2;
    server_name shop.test www.shop.test;
    root `+filepath.Join(shop, "public")+`;
    ssl_certificate `+filepath.Join(dir, "cert.pem")+`;
    ssl_certificate_key /etc/nginx/ssl/shop.test/server.key;
    location ~ \.php$ {
        fastcgi_pass unix:/var/run/php/php8.3-fpm.sock;
    }
}
`)
	write(t, filepath.Join(dir, "nginx", "sites-enabled", "legacy.test"), `server {
    listen 80;
    server_name legacy.test;
    root `+legacy+`;
    location ~ \.php$ { fastcgi_pass unix:/var/run/php/php5.6-fpm.sock; }
}
`)
	write(t, filepath.Join(dir, "nginx", "sites-enabled", "api.shop.test"), `server {
    listen 80;
    server_name api.shop.test;
    location / { proxy_pass http://127.0.0.1:3000; }
}
server {
    listen 80;
    server_name www.shop.test old.shop.test *.shop.test;
    return 301 https://shop.test$request_uri;
}
`)
	write(t, filepath.Join(shop, "artisan"), "#!/usr/bin/env php\n")
	write(t, filepath.Join(shop, "public", "index.php"), "<?php\n")
	write(t, filepath.Join(legacy, "index.php"), "<?php\n")
	write(t, filepath.Join(shop, ".env"), `APP_NAME=Shop
APP_KEY=base64:planted-app-key
DB_CONNECTION=mysql
DB_HOST=10.0.0.20
DB_PORT=3306
DB_USERNAME=shop
DB_PASSWORD="hunter2-db"
REDIS_HOST=127.0.0.1
REDIS_PASSWORD=planted-redis
REDIS_PORT=6379 # local
QUEUE_CONNECTION=redis
AWS_SECRET_ACCESS_KEY=planted-aws
MAIL_PASSWORD=planted-mail
GITHUB_TOKEN=planted-token
PUSHER_APP_SECRET=planted-pusher
`)
	write(t, filepath.Join(dir, "supervisor", "conf.d", "daemon-1.conf"), `[program:daemon-1]
command=php `+filepath.Join(shop, "artisan")+` horizon --token=planted-cmd-token
user=forge
autostart=true
`)
	write(t, filepath.Join(dir, "redis", "redis.conf"), "bind 0.0.0.0\n# protected-mode yes\nprotected-mode no\n")

	c := &collector{
		exec: func(_ time.Duration, name string, args ...string) (string, error) {
			switch {
			case name == "ss" && slices.Contains(args, "established"):
				return fakeEstablished, nil
			case name == "ss":
				return fakeListening, nil
			case name == "df":
				return fakeDF, nil
			}
			return "", errNotInstalled
		},
		proc: filepath.Join(dir, "proc"), osRelease: filepath.Join(dir, "os-release"),
		nginxDir: filepath.Join(dir, "nginx"), apacheDir: filepath.Join(dir, "apache2"), supervisorDir: filepath.Join(dir, "supervisor"),
		redisConfs: filepath.Join(dir, "redis", "*.conf"),
		lookup:     func(string) ([]string, error) { return nil, errors.New("no dns in tests") },
		versions:   map[string]cachedVersion{},
	}
	cfg := &Config{Source: "app-01", Central: CentralConfig{SnapshotInterval: Duration(5 * time.Minute)}}
	return c, cfg
}

func TestSnapshotOfAFakeServer(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.FixedZone("BRT", -3*3600))
	c, cfg := fakeServer(t, now)
	s := c.collect(cfg, now)

	if s.Schema != "scanner-guard/snapshot@1" || s.Source != "app-01" || s.Interval != 300 || !s.CollectedAt.Equal(now) {
		t.Errorf("header = %q %q %d %v", s.Schema, s.Source, s.Interval, s.CollectedAt)
	}
	if s.Host.Role != "legacy" || s.Host.OS != "Ubuntu 18.04.6 LTS" || s.Host.MemGB != 7.63 {
		t.Errorf("host = %+v", s.Host)
	}
	if m := s.Metrics; *m.MemPct != 75 || *m.DiskPct != 90 || *m.UptimeDays != 12 || m.CPUPct != nil {
		t.Errorf("metrics = mem %v disk %v uptime %v cpu %v", *m.MemPct, *m.DiskPct, *m.UptimeDays, m.CPUPct)
	}

	var svcs []string
	for _, sv := range s.Services {
		svcs = append(svcs, sv.Name+" "+sv.Bind+" "+itoa(sv.Port)+" "+sv.Manager)
	}
	want := []string{
		"sshd 0.0.0.0 22 ", "systemd-resolve 127.0.0.53 53 ", "nginx 0.0.0.0 443 systemd", "mysqld 127.0.0.1 3306 ",
		"redis-server 0.0.0.0 6379 systemd", "redis-server :: 6379 systemd", "unknown 0.0.0.0 8080 ", "php-fpm8.3 0.0.0.0 9000 systemd",
	}
	if !slices.Equal(svcs, want) {
		t.Errorf("services =\n%q\nwant\n%q", svcs, want)
	}

	var systems []string
	for _, sy := range s.Systems {
		d := "-"
		if sy.Domain != nil {
			d = *sy.Domain
		}
		systems = append(systems, d+" "+filepath.Base(sy.Root)+" "+sy.Stack+" "+strings.Join(sy.Aliases, ","))
	}
	// The redirect of www.shop.test only adds names to shop.test; the proxy is a site of its own.
	if want := []string{
		"legacy.test legacy php (php5.6) ",
		"shop.test public laravel (php8.3) *.shop.test,old.shop.test,www.shop.test",
		"api.shop.test . proxy ",
		"- shop horizon ",
	}; !slices.Equal(systems, want) {
		t.Errorf("systems = %q, want %q", systems, want)
	}

	var deps []string
	for _, d := range s.Dependencies {
		deps = append(deps, d.From+" "+d.ToIP+":"+itoa(d.ToPort)+" "+d.Kind+" "+d.DetectedBy)
	}
	if want := []string{
		"shop.test 10.0.0.20:3306 mysql env",
		"shop.test 127.0.0.1:6379 redis env",
		"php-fpm8.3 198.51.100.7:443 http ss",
	}; !slices.Equal(deps, want) {
		t.Errorf("dependencies = %q, want %q", deps, want)
	}

	var ids []string
	for _, f := range s.Findings {
		ids = append(ids, f.Severity+" "+strings.ReplaceAll(f.ID, filepath.Dir(c.proc), "DIR"))
	}
	if want := []string{
		"critical public-bind:redis-server:6379",
		"critical redis-protected-mode:" + filepath.Join("DIR", "redis", "redis.conf"),
		"high disk:/",
		"high eol-os:ubuntu-18.04",
		"high eol-php:5.6",
		"high public-bind:php-fpm8.3:9000",
		"high public-bind:unknown:8080",
		"high tls-expiry:" + filepath.Join("DIR", "cert.pem"),
	}; !slices.Equal(ids, want) {
		t.Errorf("findings =\n%q\nwant\n%q", ids, want)
	}
}

// The certificate nginx serves wins over the ssl_certificate file of the site's
// lines: an expired file nginx no longer uses is no finding, and the other way round.
func TestCertificateNginxServesWins(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	c, cfg := fakeServer(t, now) // its cert.pem expires in 2 days: high
	var asked []string
	c.served = func(domain, port string) (time.Time, bool) {
		asked = append(asked, domain+":"+port)
		return now.Add(80 * 24 * time.Hour), true
	}
	for _, f := range c.collect(cfg, now).Findings {
		if strings.HasPrefix(f.ID, "tls-expiry:") {
			t.Errorf("finding %s from the file, nginx serves a valid one", f.ID)
		}
	}
	if !slices.Equal(asked, []string{"shop.test:443"}) {
		t.Errorf("asked nginx for %q, want the https block only", asked)
	}

	// nginx unreachable: the file still counts.
	c.served = func(string, string) (time.Time, bool) { return time.Time{}, false }
	if !slices.ContainsFunc(c.collect(cfg, now).Findings, func(f Finding) bool { return strings.HasPrefix(f.ID, "tls-expiry:") }) {
		t.Error("no finding from the file when nginx can't be asked")
	}
}

func TestSSLPort(t *testing.T) {
	for in, want := range map[string]string{"443 ssl http2": "443", "[::]:8443 ssl": "8443", "127.0.0.1:443 ssl": "443", "80": "", "443": "", "unix:/run/x.sock ssl": ""} {
		if got := sslPort([]string{in}); got != want {
			t.Errorf("sslPort(%q) = %q, want %q", in, got, want)
		}
	}
}

// The payload never carries a password, key or token: no JSON key names one,
// and none of the secrets planted in the fake server's .env and supervisor
// command shows up anywhere.
func TestSnapshotNeverCarriesSecrets(t *testing.T) {
	now := time.Now()
	c, cfg := fakeServer(t, now)
	raw, err := json.Marshal(c.collect(cfg, now))
	if err != nil {
		t.Fatal(err)
	}

	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				for _, bad := range []string{"PASSWORD", "SECRET", "KEY", "TOKEN"} {
					if strings.Contains(strings.ToUpper(k), bad) {
						t.Errorf("payload key %s.%s names a secret", path, k)
					}
				}
				walk(path+"."+k, child)
			}
		case []any:
			for _, child := range v {
				walk(path+"[]", child)
			}
		}
	}
	walk("$", doc)

	for _, p := range planted {
		if strings.Contains(string(raw), p) {
			t.Errorf("payload carries the planted secret %q", p)
		}
	}
	if !strings.Contains(string(raw), "10.0.0.20") {
		t.Error("the DB_HOST dependency is missing, the test proves nothing")
	}
}

func TestReadEnvHostsReadsOnlyHostsAndPorts(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	write(t, path, "export DB_HOST='db.internal'\nDB_PASSWORD=x\nDB_PORT=\nREDIS_HOST=\"10.0.0.5\" # cache\n")
	got := readEnvHosts(path)
	if len(got) != 3 || got["DB_HOST"] != "db.internal" || got["DB_PORT"] != "" || got["REDIS_HOST"] != "10.0.0.5" {
		t.Errorf("readEnvHosts = %q", got)
	}
}

func TestResolve(t *testing.T) {
	c := &collector{lookup: func(h string) ([]string, error) {
		if h == "db.internal" {
			return []string{"2001:db8::5", "10.0.0.5"}, nil
		}
		return nil, errors.New("nxdomain")
	}}
	for in, want := range map[string]string{
		"10.0.0.9": "10.0.0.9", "::ffff:10.0.0.9": "10.0.0.9", "db.internal": "10.0.0.5",
		"gone.internal": "", "": "", "${DB_HOST}": "",
	} {
		if got := c.resolve(in); got != want {
			t.Errorf("resolve(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0:80": "0.0.0.0 80", "[::]:443": ":: 443", "*:9000": "0.0.0.0 9000",
		"127.0.0.53%lo:53": "127.0.0.53 53", "[::ffff:10.0.0.5]:3306": "10.0.0.5 3306", "[fe80::1%eth0]:22": "fe80::1 22",
		"0.0.0.0:*": "", "garbage": "",
	} {
		host, port, ok := splitHostPort(in)
		got := ""
		if ok {
			got = host + " " + itoa(port)
		}
		if got != want {
			t.Errorf("splitHostPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCPUBetweenSnapshots(t *testing.T) {
	now := time.Now()
	c, cfg := fakeServer(t, now)
	c.collect(cfg, now)
	write(t, filepath.Join(c.proc, "stat"), "cpu  150 0 150 900 0 0 0 0 0 0\n") // +100 busy, +100 idle
	if got := c.collect(cfg, now).Metrics.CPUPct; got == nil || *got != 50 {
		t.Errorf("cpu_pct = %v, want 50", got)
	}
}

func TestParseVersion(t *testing.T) {
	for _, c := range []struct{ name, out, want string }{
		{"nginx", "nginx version: nginx/1.24.0 (Ubuntu)\n", "1.24.0"},
		{"php-fpm8.3", "PHP 8.3.6 (fpm-fcgi) (built: Apr 15 2024)\n", "8.3.6"},
		{"redis-server", "Redis server v=7.0.15 sha=00000000:0 malloc=jemalloc-5.3.0\n", "7.0.15"},
		{"mysqld", "/usr/sbin/mysqld  Ver 8.0.36-0ubuntu0.22.04.1 for Linux on x86_64 ((Ubuntu))\n", "8.0.36"},
		{"mysqld", "/usr/sbin/mysqld  Ver 5.7.42 for Linux on x86_64 (MySQL Community Server (GPL))\n", "5.7.42"},
		{"mariadbd", "/usr/sbin/mariadbd  Ver 10.11.6-MariaDB-0+deb12u1 for debian-linux-gnu\n", "10.11.6-MariaDB"},
		{"postgres", "postgres (PostgreSQL) 14.10 (Ubuntu 14.10-0ubuntu0.22.04.1)\n", "14.10"},
	} {
		got := ""
		for _, p := range versionPatterns {
			if p.name.MatchString(c.name) {
				got = parseVersion(p.out, c.out)
				break
			}
		}
		if got != c.want {
			t.Errorf("%s: version = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSendSnapshotRetriesThenGivesUp(t *testing.T) {
	snapshotFirstRetry, snapshotMaxRetry = 10*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { snapshotFirstRetry, snapshotMaxRetry = 5*time.Second, 2*time.Minute })

	var calls atomic.Int32
	status := []int{503, 502, 202}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1)) - 1
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/bans/snapshots" || !strings.Contains(string(body), `"schema":"scanner-guard/snapshot@1"`) || r.Header.Get("X-Signature") == "" {
			t.Errorf("unexpected request %s %s", r.URL.Path, body)
		}
		w.WriteHeader(status[min(n, len(status)-1)])
	}))
	defer srv.Close()

	a := &Agent{cfg: &Config{}, central: &Central{url: srv.URL + "/bans", source: "app-01", secret: "s", client: srv.Client()}}
	s := Snapshot{Schema: snapshotSchema}

	if err := a.sendSnapshot(context.Background(), s, time.Now().Add(time.Minute)); err != nil || calls.Load() != 3 {
		t.Errorf("err = %v after %d calls, want nil after 3", err, calls.Load())
	}

	// A 4xx is final; a 5xx past the next snapshot's time is dropped for it.
	status, _ = []int{422}, calls.Swap(0)
	if err := a.sendSnapshot(context.Background(), s, time.Now().Add(time.Minute)); err == nil || calls.Load() != 1 {
		t.Errorf("422: err = %v after %d calls", err, calls.Load())
	}
	status, _ = []int{503}, calls.Swap(0)
	if err := a.sendSnapshot(context.Background(), s, time.Now().Add(15*time.Millisecond)); err == nil || calls.Load() != 2 {
		t.Errorf("deadline: err = %v after %d calls, want 2", err, calls.Load())
	}
	status, _ = []int{404}, calls.Swap(0)
	if err := a.sendSnapshot(context.Background(), s, time.Now().Add(time.Minute)); !errors.Is(err, errNotFound) || calls.Load() != 1 {
		t.Errorf("404: err = %v after %d calls", err, calls.Load())
	}
}

func TestSnapshotConfig(t *testing.T) {
	load := func(extra string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "agent.yaml")
		write(t, f, extra+"\nrules: [{name: r, file: /var/log/x, patterns: ['<ip>'], threshold: 1, window: 1m, ban: [1h]}]\n")
		return loadConfig(f)
	}
	cfg, err := load("")
	if err != nil || time.Duration(cfg.Central.SnapshotInterval) != 5*time.Minute || !cfg.Central.snapshotsOn() || cfg.Role != "" {
		t.Errorf("defaults: %+v %v", cfg, err)
	}
	if cfg, err := load("role: db\ncentral: {snapshots: false, snapshot_interval: 2m}"); err != nil || cfg.Role != "db" || cfg.Central.snapshotsOn() || time.Duration(cfg.Central.SnapshotInterval) != 2*time.Minute {
		t.Errorf("set: %+v %v", cfg, err)
	}
	for _, bad := range []string{"central: {snapshot_interval: 10s}", "role: App Server"} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

var itoa = strconv.Itoa
