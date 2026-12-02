package main

import (
	"bufio"
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A snapshot is the whole state of the server, sent to <url>/snapshots every
// central.snapshot_interval (never a diff): the central app replaces what it
// knew of this server with it and draws the map of the fleet.
//
// Never in it: passwords, keys, tokens, or any .env value but the database
// and Redis host and port. Only the typed fields below are sent.

const snapshotSchema = "scanner-guard/snapshot@1"

type Snapshot struct {
	Schema       string          `json:"schema"`
	Source       string          `json:"source"`
	Agent        SnapshotAgent   `json:"agent"`
	Interval     int             `json:"interval"` // seconds until the next one
	CollectedAt  time.Time       `json:"collected_at"`
	Host         SnapshotHost    `json:"host"`
	Metrics      SnapshotMetrics `json:"metrics"`
	Services     []Service       `json:"services"`
	Systems      []System        `json:"systems"`
	Dependencies []Dependency    `json:"dependencies"`
	Findings     []Finding       `json:"findings"`
	// Always sent, [] without docker: the central tells an agent that has
	// none from an older one that doesn't send them.
	Containers []Container `json:"containers"`
}

type SnapshotAgent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type SnapshotHost struct {
	Hostname string   `json:"hostname"`
	IPs      []string `json:"ips"`
	Role     string   `json:"role"`
	OS       string   `json:"os"`
	CPUCores int      `json:"cpu_cores"`
	MemGB    float64  `json:"mem_gb"`
}

// nil: could not be read.
type SnapshotMetrics struct {
	CPUPct     *float64 `json:"cpu_pct"`
	MemPct     *float64 `json:"mem_pct"`
	DiskPct    *float64 `json:"disk_pct"` // of /
	UptimeDays *float64 `json:"uptime_days"`
}

// Service is a listening TCP socket and the process behind it.
type Service struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Bind     string `json:"bind"`
	Version  string `json:"version"`
	Manager  string `json:"manager"` // systemd, supervisor, docker, "" unknown
	// Bound to every address but only reachable from a closed list: "ufw:
	// 10.0.0.5". Empty: no firewall restricts it, as far as the agent can tell.
	Firewall string `json:"firewall,omitempty"`
}

// System is a site (a web server vhost) or a worker (a supervisor program).
type System struct {
	Domain *string `json:"domain"` // nil for a worker
	Root   string  `json:"root"`   // "" for a proxy or a redirect
	Stack  string  `json:"stack"`  // laravel (php8.3), wordpress, static, proxy, redirect, horizon...
	// The site's other names (server_name, ServerAlias), wildcards included,
	// sorted: www.shop.test, *.shop.test. Always sent, null when none: the
	// central tells an agent that has none from one that doesn't send them.
	Aliases []string `json:"aliases"`
}

type Dependency struct {
	From       string `json:"from"` // the site, or the process name
	ToIP       string `json:"to_ip"`
	ToPort     int    `json:"to_port"`
	Kind       string `json:"kind"`
	DetectedBy string `json:"detected_by"` // env or ss
}

type Finding struct {
	ID       string `json:"id"` // stable for the same problem on this server
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Evidence string `json:"evidence"`
}

// facts the finding rules need besides the snapshot itself.
type facts struct {
	disks       []disk
	osID, osVer string // os-release ID and VERSION_ID
	redisOpen   []string
	certs       []cert
}

type disk struct {
	mount string
	pct   float64
}

type cert struct {
	domain, path string
	notAfter     time.Time
}

// collector reads the server. Every path and command is a field so the tests
// can point it at a fake server.
type collector struct {
	exec          func(time.Duration, string, ...string) (string, error)
	proc          string
	osRelease     string
	nginxDir      string
	apacheDir     string
	supervisorDir string
	redisConfs    string // glob
	lookup        func(string) ([]string, error)
	// The expiry of the certificate nginx serves for a domain on a port, read
	// over TLS (servedExpiry); nil: only the ssl_certificate file.
	served func(domain, port string) (time.Time, bool)
	wait   time.Duration // between the two CPU readings of the first snapshot

	cpu      *cpuSample
	versions map[string]cachedVersion // by executable
}

type cpuSample struct{ idle, total float64 }

type cachedVersion struct {
	mod     time.Time
	version string
}

func newCollector() *collector {
	return &collector{
		exec: execOut, proc: "/proc", osRelease: "/etc/os-release", nginxDir: defaultNginxDir,
		apacheDir: "/etc/apache2", supervisorDir: "/etc/supervisor", redisConfs: "/etc/redis/*.conf",
		lookup: net.LookupHost, served: servedExpiry, wait: time.Second, versions: map[string]cachedVersion{},
	}
}

const (
	maxServices     = 1000
	maxSystems      = 1000
	maxDependencies = 2000
)

func (c *collector) collect(cfg *Config, now time.Time) Snapshot {
	hostname, _ := os.Hostname()
	s := Snapshot{
		Schema:      snapshotSchema,
		Source:      cfg.Source,
		Agent:       SnapshotAgent{Name: "scanner-guard-agent", Version: version},
		Interval:    int(time.Duration(cfg.Central.SnapshotInterval).Seconds()),
		CollectedAt: now.Truncate(time.Second),
		Host: SnapshotHost{
			Hostname: truncate(hostname, 255), IPs: hostAddresses(), OS: osName(c.osRelease),
			CPUCores: runtime.NumCPU(),
		},
	}
	var f facts
	f.osID, f.osVer = osRelease(c.osRelease)

	s.Metrics, s.Host.MemGB, f.disks = c.metrics()
	var listening map[int]bool
	s.Services, listening = c.services()
	c.firewalled(s.Services)
	s.Systems, f.certs = c.systems()
	s.Dependencies = c.dependencies(s.Systems, listening)
	s.Containers = c.containers()
	if slices.ContainsFunc(s.Services, func(sv Service) bool { return isRedis(sv.Name) }) {
		f.redisOpen = c.redisUnprotected()
	}

	s.Host.Role = cmp.Or(cfg.Role, guessRole(s.Services, s.Systems))
	s.Findings = findings(s, f, now)

	// Always JSON lists: the central app reads a missing or null one as an error.
	if s.Services == nil {
		s.Services = []Service{}
	}
	if s.Systems == nil {
		s.Systems = []System{}
	}
	if s.Dependencies == nil {
		s.Dependencies = []Dependency{}
	}
	if s.Findings == nil {
		s.Findings = []Finding{}
	}
	if s.Containers == nil {
		s.Containers = []Container{}
	}
	return s
}

// metrics: CPU since the last snapshot (over c.wait for the first), memory,
// the disk of / plus every real filesystem for the findings, uptime.
func (c *collector) metrics() (m SnapshotMetrics, memGB float64, disks []disk) {
	if cur, ok := c.readCPU(); ok {
		prev := c.cpu
		if prev == nil && c.wait > 0 {
			time.Sleep(c.wait)
			prev = &cur
			cur, ok = c.readCPU()
		}
		if ok && prev != nil && cur.total > prev.total {
			m.CPUPct = pct(1 - (cur.idle-prev.idle)/(cur.total-prev.total))
		}
		c.cpu = &cur
	}

	mem := readKV(filepath.Join(c.proc, "meminfo"))
	if total, avail := mem["MemTotal"], mem["MemAvailable"]; total > 0 {
		memGB = math.Round(total/1024/1024*100) / 100
		m.MemPct = pct(1 - avail/total)
	}

	if raw, err := os.ReadFile(filepath.Join(c.proc, "uptime")); err == nil {
		if f := strings.Fields(string(raw)); len(f) > 0 {
			if sec, err := strconv.ParseFloat(f[0], 64); err == nil {
				d := math.Round(sec/86400*10) / 10
				m.UptimeDays = &d
			}
		}
	}

	out, _ := c.exec(10*time.Second, "df", "-P", "-k", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay")
	disks = parseDF(out)
	for _, d := range disks {
		if d.mount == "/" {
			v := d.pct
			m.DiskPct = &v
		}
	}
	return m, memGB, disks
}

// pct turns a 0..1 ratio into a percentage with one decimal.
func pct(ratio float64) *float64 {
	v := math.Round(min(max(ratio, 0), 1)*1000) / 10
	return &v
}

func (c *collector) readCPU() (cpuSample, bool) {
	raw, err := os.ReadFile(filepath.Join(c.proc, "stat"))
	if err != nil {
		return cpuSample{}, false
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return cpuSample{}, false
	}
	var s cpuSample
	for i, v := range f[1:] {
		n, _ := strconv.ParseFloat(v, 64)
		s.total += n
		if i == 3 || i == 4 { // idle, iowait
			s.idle += n
		}
	}
	return s, true
}

// readKV reads "Name:   123 kB" lines (/proc/meminfo).
func readKV(path string) map[string]float64 {
	out := map[string]float64{}
	raw, _ := os.ReadFile(path)
	for line := range strings.Lines(string(raw)) {
		k, v, ok := strings.Cut(line, ":")
		if f := strings.Fields(v); ok && len(f) > 0 {
			n, err := strconv.ParseFloat(f[0], 64)
			if err == nil {
				out[k] = n
			}
		}
	}
	return out
}

// parseDF reads `df -P -k`: "Filesystem 1024-blocks Used Available Capacity Mounted on".
func parseDF(out string) []disk {
	var disks []disk
	for i, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 6 {
			continue
		}
		used, err := strconv.ParseFloat(strings.TrimSuffix(f[4], "%"), 64)
		if err != nil {
			continue
		}
		disks = append(disks, disk{mount: strings.Join(f[5:], " "), pct: used})
	}
	return disks
}

// osRelease returns ID and VERSION_ID ("ubuntu", "22.04").
func osRelease(path string) (id, ver string) {
	raw, _ := os.ReadFile(path)
	for line := range strings.Lines(string(raw)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			ver = v
		}
	}
	return id, ver
}

var ssProcess = regexp.MustCompile(`\(\("([^"]+)",pid=(\d+)`)

// services lists the listening TCP sockets (ss -tlnp), one per name, bind and
// port, and returns the listening ports too (to tell outgoing connections
// from incoming ones).
func (c *collector) services() ([]Service, map[int]bool) {
	out, _ := c.exec(10*time.Second, "ss", "-Htlnp")
	ports := map[int]bool{}
	seen := map[string]bool{}
	var svcs []Service
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		bind, port, ok := splitHostPort(f[3])
		if !ok {
			continue
		}
		ports[port] = true
		name, pid := "unknown", ""
		if m := ssProcess.FindStringSubmatch(line); m != nil {
			name, pid = m[1], m[2]
		}
		key := name + " " + bind + " " + strconv.Itoa(port)
		if seen[key] || len(svcs) >= maxServices {
			continue
		}
		seen[key] = true
		svc := Service{Name: truncate(name, 100), Protocol: "tcp", Port: port, Bind: bind}
		if pid != "" {
			svc.Manager = c.manager(pid)
			svc.Version = c.version(name, pid)
		}
		svcs = append(svcs, svc)
	}
	slices.SortFunc(svcs, func(a, b Service) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Bind, b.Bind))
	})
	return svcs, ports
}

// splitHostPort reads ss's address column: 0.0.0.0:80, [::]:80, *:80,
// 127.0.0.53%lo:53, [::ffff:10.0.0.5]:3306. "*" is every address: 0.0.0.0.
func splitHostPort(s string) (string, int, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	host := strings.Trim(s[:i], "[]")
	if host == "*" {
		return "0.0.0.0", port, true
	}
	host, _, _ = strings.Cut(host, "%")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", 0, false
	}
	return ip.Unmap().String(), port, true
}

// manager reads who started the process from its cgroup.
func (c *collector) manager(pid string) string {
	raw, _ := os.ReadFile(filepath.Join(c.proc, pid, "cgroup"))
	for line := range strings.Lines(string(raw)) {
		path := strings.TrimSpace(line[strings.LastIndexByte(line, ':')+1:])
		unit := filepath.Base(path)
		switch {
		case strings.Contains(path, "docker") || strings.Contains(path, "containerd") || strings.Contains(path, "libpod"):
			return "docker"
		case unit == "supervisor.service" || unit == "supervisord.service":
			return "supervisor"
		case strings.HasSuffix(unit, ".service") && strings.Contains(path, "system.slice"):
			return "systemd"
		case strings.Contains(path, "user.slice"):
			return "user"
		}
	}
	return ""
}

var versionPatterns = []struct {
	name *regexp.Regexp
	args []string
	out  *regexp.Regexp
}{
	{regexp.MustCompile(`^nginx`), []string{"-v"}, regexp.MustCompile(`nginx/(\S+)`)},
	{regexp.MustCompile(`^php`), []string{"-v"}, regexp.MustCompile(`PHP (\d+\.\d+\.\d+)`)},
	{regexp.MustCompile(`^redis-server`), []string{"-v"}, regexp.MustCompile(`v=(\S+)`)},
	{regexp.MustCompile(`^(mysqld|mariadbd)$`), []string{"--version"}, regexp.MustCompile(`Ver (\d+\.\d+\.\d+(-MariaDB)?)`)},
	{regexp.MustCompile(`^(postgres|postmaster)$`), []string{"--version"}, regexp.MustCompile(`(\d+(\.\d+)+)`)},
	{regexp.MustCompile(`^memcached$`), []string{"-V"}, regexp.MustCompile(`memcached (\S+)`)},
	{regexp.MustCompile(`^(apache2|httpd)$`), []string{"-v"}, regexp.MustCompile(`Apache/(\S+)`)},
	{regexp.MustCompile(`^(mongod|node)$`), []string{"--version"}, regexp.MustCompile(`v?(\d+\.\d+\.\d+)`)},
}

// version asks the process's own executable (/proc/PID/exe -v), once per
// executable and modification time: an upgrade replaces the file.
func (c *collector) version(name, pid string) string {
	exe, err := os.Readlink(filepath.Join(c.proc, pid, "exe"))
	if err != nil {
		return ""
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	fi, err := os.Stat(exe)
	if err != nil {
		return ""
	}
	if v, ok := c.versions[exe]; ok && v.mod.Equal(fi.ModTime()) {
		return v.version
	}
	v := ""
	for _, p := range versionPatterns {
		if p.name.MatchString(name) {
			out, _ := c.exec(5*time.Second, exe, p.args...)
			v = parseVersion(p.out, out)
			break
		}
	}
	c.versions[exe] = cachedVersion{fi.ModTime(), v}
	return v
}

func parseVersion(re *regexp.Regexp, out string) string {
	if m := re.FindStringSubmatch(out); m != nil {
		return truncate(m[1], 100)
	}
	return ""
}

var phpSocket = regexp.MustCompile(`php(\d+\.\d+)`)

// systems lists the sites (nginx and Apache vhosts) and the supervisor
// programs, with the TLS certificates the sites use.
func (c *collector) systems() ([]System, []cert) {
	var systems []System
	var certs []cert
	seen := map[string]int{}     // domain + root: the system, to merge the aliases of a second block
	byDomain := map[string]int{} // a site's first system, for the names of its redirects and proxies
	add := func(domain, root, stack string, aliases []string) {
		key := domain + "\x00" + root
		if i, ok := seen[key]; ok {
			systems[i].Aliases = mergeAliases(systems[i].Aliases, aliases)
			return
		}
		if len(systems) >= maxSystems || domain == "" && root == "" {
			return
		}
		seen[key] = len(systems)
		var d *string
		if domain != "" {
			d = &domain
			if _, ok := byDomain[domain]; !ok {
				byDomain[domain] = len(systems)
			}
		}
		systems = append(systems, System{Domain: d, Root: truncate(root, 500), Stack: truncate(stack, 100), Aliases: mergeAliases(nil, aliases)})
	}
	addCert := func(domain, path, port string) {
		if path == "" || slices.ContainsFunc(certs, func(c cert) bool { return c.path == path }) {
			return
		}
		at, ok := certExpiry(path)
		// What nginx actually serves wins: the file in the site's own lines may
		// not be the one in use (an include, a second ssl_certificate, an old file).
		if domain != "" && port != "" && c.served != nil {
			if live, served := c.served(domain, port); served {
				at, ok = live, true
			}
		}
		if ok {
			certs = append(certs, cert{domain: domain, path: path, notAfter: at})
		}
	}

	files, _ := loadSiteFiles(c.nginxDir)
	var rootless []*serverBlock
	for _, f := range files {
		for _, b := range f.blocks {
			domain := siteDomain(b.names)
			addCert(domain, b.cert, sslPort(b.listens))
			if b.root == "" {
				rootless = append(rootless, b) // a redirect or a proxy: after the sites
				continue
			}
			add(domain, b.root, stack(b.root, b.fastcgi), siteAliases(b.names, domain))
		}
	}

	// A redirect or proxy of a site listed above (shop.test on 80) only adds
	// its names; one of a domain of its own is a site of its own.
	for _, b := range rootless {
		domain := siteDomain(b.names)
		if domain == "" {
			continue
		}
		i, ok := byDomain[domain]
		if !ok { // www.shop.test redirecting to shop.test, already one of its names
			i = slices.IndexFunc(systems, func(s System) bool { return slices.Contains(s.Aliases, domain) })
			ok = i >= 0
		}
		if ok {
			systems[i].Aliases = mergeAliases(systems[i].Aliases, siteAliases(b.names, *systems[i].Domain))
			continue
		}
		s := "other"
		switch {
		case b.proxy != "":
			s = "proxy"
		case b.returns:
			s = "redirect"
		}
		add(domain, "", s, siteAliases(b.names, domain))
	}

	// ponytail: Apache vhosts without a DocumentRoot (proxies) still left out; add like nginx's when one shows up
	for _, v := range apacheVhosts(c.apacheDir) {
		addCert(v.domain, v.cert, "")
		if v.root != "" {
			add(v.domain, v.root, stack(v.root, v.handler), siteAliases(v.aliases, v.domain))
		}
	}

	for _, p := range supervisorPrograms(c.supervisorDir) {
		add("", p.root, p.stack, nil)
	}
	return systems, certs
}

// siteDomain is the first real server_name: not "_", a regex or a wildcard.
func siteDomain(names []string) string {
	for _, n := range names {
		if n != "_" && n != "" && !strings.HasPrefix(n, "~") && !strings.Contains(n, "*") {
			return truncate(n, 255)
		}
	}
	return ""
}

const maxAliases = 100

// siteAliases is every other name of a site: not its domain, "_" or a regex.
// Wildcards stay, they are names the site answers on.
func siteAliases(names []string, domain string) []string {
	var out []string
	for _, n := range names {
		if n != "_" && n != "" && n != domain && !strings.HasPrefix(n, "~") {
			out = append(out, truncate(n, 255))
		}
	}
	return out
}

// mergeAliases adds names to a site's aliases: unique, sorted, at most maxAliases.
func mergeAliases(have, names []string) []string {
	out := slices.Concat(have, names)
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), maxAliases)]
}

// stack guesses what runs in a site from its files and its PHP socket.
func stack(root, handler string) string {
	app := appDir(root)
	s := "static"
	switch {
	case fileExists(filepath.Join(app, "artisan")):
		s = "laravel"
	case fileExists(filepath.Join(root, "wp-config.php")) || fileExists(filepath.Join(root, "wp-load.php")):
		s = "wordpress"
	case fileExists(filepath.Join(root, "index.php")) || handler != "":
		s = "php"
	}
	if m := phpSocket.FindStringSubmatch(handler); m != nil {
		s += " (php" + m[1] + ")"
	}
	return s
}

// appDir is the application's folder: a Laravel public/ root's parent.
func appDir(root string) string {
	if filepath.Base(root) == "public" {
		return filepath.Dir(root)
	}
	return root
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

// sslPort is the port of the first "listen ... ssl" of a block ("443 ssl http2",
// "[::]:8443 ssl"), "" when it has none.
func sslPort(listens []string) string {
	for _, l := range listens {
		f := strings.Fields(l)
		if len(f) == 0 || !slices.Contains(f[1:], "ssl") {
			continue
		}
		port := f[0]
		if i := strings.LastIndexByte(port, ':'); i >= 0 {
			port = port[i+1:]
		}
		if _, err := strconv.Atoi(port); err == nil {
			return port
		}
	}
	return ""
}

// servedExpiry asks the local nginx for the certificate it serves for domain
// (SNI) on port, and returns when that one expires. Verification is off on
// purpose: an expired or self-signed certificate is exactly what it reads.
func servedExpiry(domain, port string) (time.Time, bool) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort("127.0.0.1", port),
		&tls.Config{ServerName: domain, InsecureSkipVerify: true}) //nolint:gosec // reads the expiry, trusts nothing
	if err != nil {
		return time.Time{}, false
	}
	defer conn.Close()
	if certs := conn.ConnectionState().PeerCertificates; len(certs) > 0 {
		return certs[0].NotAfter, true
	}
	return time.Time{}, false
}

func certExpiry(path string) (time.Time, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return time.Time{}, false
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, false
	}
	return crt.NotAfter, true
}

type vhost struct {
	domain, root, handler, cert string
	aliases                     []string // ServerAlias
}

// apacheVhosts reads the <VirtualHost> blocks of sites-enabled.
func apacheVhosts(dir string) []vhost {
	var out []vhost
	files, _ := filepath.Glob(filepath.Join(dir, "sites-enabled", "*"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var cur *vhost
		for line := range strings.Lines(string(raw)) {
			fields := strings.Fields(stripComment(line))
			if len(fields) == 0 {
				continue
			}
			arg := ""
			if len(fields) > 1 {
				arg = strings.Trim(strings.Join(fields[1:], " "), `"'`)
			}
			switch strings.ToLower(fields[0]) {
			case "<virtualhost":
				cur = &vhost{}
			case "</virtualhost>":
				if cur != nil {
					out = append(out, *cur)
				}
				cur = nil
			case "servername":
				if cur != nil {
					cur.domain = truncate(arg, 255)
				}
			case "serveralias":
				if cur != nil {
					cur.aliases = append(cur.aliases, fields[1:]...)
				}
			case "documentroot":
				if cur != nil {
					cur.root = arg
				}
			case "sslcertificatefile":
				if cur != nil {
					cur.cert = arg
				}
			case "sethandler", "proxypassmatch":
				if cur != nil && strings.Contains(arg, "php") && cur.handler == "" {
					cur.handler = arg
				}
			}
		}
	}
	return out
}

type program struct{ root, stack string }

// supervisorPrograms reads the [program:x] sections of supervisor's conf.d
// (Forge daemons, Horizon, queue workers): only their folder and what they run.
func supervisorPrograms(dir string) []program {
	var out []program
	files, _ := filepath.Glob(filepath.Join(dir, "conf.d", "*.conf"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var cur *program
		var command string
		flush := func() {
			if cur == nil {
				return
			}
			cur.stack = workerStack(command)
			if cur.root == "" {
				for _, t := range strings.Fields(command) {
					if filepath.Base(t) == "artisan" {
						cur.root = filepath.Dir(t)
					}
				}
			}
			out = append(out, *cur)
		}
		for line := range strings.Lines(string(raw)) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") {
				flush()
				cur, command = nil, ""
				if strings.HasPrefix(line, "[program:") {
					cur = &program{}
				}
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if cur == nil || !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "command":
				command = strings.TrimSpace(v)
			case "directory":
				cur.root = strings.TrimSpace(v)
			}
		}
		flush()
	}
	return out
}

// workerStack names a worker by its command, never sending the command (it may
// carry a token).
func workerStack(command string) string {
	switch {
	case strings.Contains(command, "horizon"):
		return "horizon"
	case strings.Contains(command, "queue:work") || strings.Contains(command, "queue:listen"):
		return "queue"
	case strings.Contains(command, "artisan"):
		return "artisan"
	case strings.Contains(command, "node") || strings.Contains(command, "npm") || strings.Contains(command, "pm2"):
		return "node"
	}
	return "worker"
}

// envKeys are the only .env keys ever read. Every other line of the file is
// skipped unread.
var envKeys = []string{"DB_HOST", "DB_PORT", "REDIS_HOST", "REDIS_PORT"}

// readEnvHosts returns the database and Redis host and port of a .env.
func readEnvHosts(path string) map[string]string {
	fh, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer fh.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		line := strings.TrimPrefix(strings.TrimSpace(sc.Text()), "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok || !slices.Contains(envKeys, strings.TrimSpace(k)) {
			continue
		}
		v, _, _ = strings.Cut(strings.TrimSpace(v), " #")
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out
}

// dependencies: from each system's .env (database and Redis), then the
// established outgoing connections (ss), one per destination and port.
func (c *collector) dependencies(systems []System, listening map[int]bool) []Dependency {
	var deps []Dependency
	seen := map[string]bool{}
	add := func(d Dependency) {
		key := d.ToIP + " " + strconv.Itoa(d.ToPort)
		if seen[key] || len(deps) >= maxDependencies {
			return
		}
		seen[key] = true
		deps = append(deps, d)
	}

	read := map[string]bool{}
	for _, s := range systems {
		env := filepath.Join(appDir(s.Root), ".env")
		if s.Root == "" || read[env] {
			continue
		}
		read[env] = true
		vals := readEnvHosts(env)
		from := s.Root
		if s.Domain != nil {
			from = *s.Domain
		}
		for _, p := range []struct{ host, port, def, kind string }{
			{"DB_HOST", "DB_PORT", "3306", "mysql"},
			{"REDIS_HOST", "REDIS_PORT", "6379", "redis"},
		} {
			ip := c.resolve(vals[p.host])
			port, err := strconv.Atoi(cmp.Or(vals[p.port], p.def))
			if ip == "" || err != nil || port < 1 || port > 65535 {
				continue
			}
			kind := p.kind
			if kind == "mysql" && port == 5432 {
				kind = "pgsql"
			}
			add(Dependency{From: truncate(from, 255), ToIP: ip, ToPort: port, Kind: kind, DetectedBy: "env"})
		}
	}

	out, _ := c.exec(10*time.Second, "ss", "-Htnp", "state", "established")
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		_, localPort, ok1 := splitHostPort(f[2])
		peer, peerPort, ok2 := splitHostPort(f[3])
		if !ok1 || !ok2 || listening[localPort] {
			continue // a client of this server, not a dependency
		}
		from := "unknown"
		if m := ssProcess.FindStringSubmatch(line); m != nil {
			from = m[1]
		}
		add(Dependency{From: truncate(from, 255), ToIP: peer, ToPort: peerPort, Kind: portKind(peerPort), DetectedBy: "ss"})
	}
	return deps
}

// resolve turns a .env host into an IP ("" when it can't): localhost and
// names through the resolver, the first IPv4 first.
func (c *collector) resolve(host string) string {
	if host == "" || strings.ContainsAny(host, "${} /") {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	addrs, err := c.lookup(host)
	if err != nil || len(addrs) == 0 {
		return ""
	}
	v6 := func(s string) int {
		if strings.Contains(s, ":") {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(addrs, func(a, b string) int { return v6(a) - v6(b) }) // IPv4 first
	if ip, err := netip.ParseAddr(addrs[0]); err == nil {
		return ip.Unmap().String()
	}
	return ""
}

func portKind(port int) string {
	switch port {
	case 3306:
		return "mysql"
	case 5432:
		return "pgsql"
	case 6379:
		return "redis"
	case 11211:
		return "memcached"
	case 27017:
		return "mongodb"
	case 9200:
		return "elasticsearch"
	case 80, 443, 8080, 8443:
		return "http"
	case 25, 465, 587:
		return "smtp"
	case 22:
		return "ssh"
	}
	return "tcp"
}

// redisUnprotected lists the Redis config files with protected-mode no.
func (c *collector) redisUnprotected() []string {
	var out []string
	files, _ := filepath.Glob(c.redisConfs)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(raw)) {
			if fields := strings.Fields(stripComment(line)); len(fields) == 2 && fields[0] == "protected-mode" && fields[1] == "no" {
				out = append(out, f)
			}
		}
	}
	return out
}

func isRedis(name string) bool { return strings.HasPrefix(name, "redis") }

// guessRole, when agent.yaml has no role: a server with sites is app (legacy
// when one runs PHP older than 7), one with only workers is worker, one with
// only a database is db.
func guessRole(svcs []Service, systems []System) string {
	sites, workers := false, false
	for _, s := range systems {
		if s.Domain == nil {
			workers = true
			continue
		}
		sites = true
		if m := phpSocket.FindStringSubmatch(s.Stack); m != nil && versionLess(m[1], "7.0") {
			return "legacy"
		}
	}
	switch {
	case sites:
		return "app"
	case workers:
		return "worker"
	case slices.ContainsFunc(svcs, func(s Service) bool { return isDatabase(s.Name) }):
		return "db"
	}
	return "app"
}

// snapshotCmd prints the snapshot this server would send, to check it.
func snapshotCmd(args []string) {
	fs := flag.NewFlagSet("snapshot", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "config file")
	_ = fs.Parse(args)

	cfg, err := loadConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	out, _ := json.MarshalIndent(newCollector().collect(cfg, time.Now()), "", "  ")
	os.Stdout.Write(append(out, '\n'))
}
