package systemupdates

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

var moduleID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
var requirement = regexp.MustCompile(`^\s*(>=|<=|>|<|=)?\s*(\d+)\.(\d+)\.(\d+)\s*$`)

type module struct {
	Title   string `json:"title"`
	Core    string `json:"core"`
	Enabled bool   `json:"enabled"`
	Service any    `json:"service"`
}

func (s *service) modules() (map[string]module, error) {
	v := map[string]module{}
	e := s.readPath("/var/lib/panasms-modules/registry.json", &v)
	return v, e
}
func (s *service) readPath(path string, v any) error {
	b, e := s.readFile(s.path(path), 16<<20)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func compatible(actual, required string) (bool, error) {
	parts := strings.Split(strings.Split(actual, "~")[0], ".")
	if len(parts) != 3 {
		return false, reject("Unsupported core version")
	}
	v := []int{}
	for _, part := range parts {
		x, e := strconv.Atoi(part)
		if e != nil {
			return false, e
		}
		v = append(v, x)
	}
	for _, part := range strings.Split(required, ",") {
		m := requirement.FindStringSubmatch(part)
		if m == nil {
			return false, reject("Unsupported module compatibility requirement")
		}
		other := []int{}
		for _, p := range m[2:] {
			n, e := strconv.Atoi(p)
			if e != nil {
				return false, e
			}
			other = append(other, n)
		}
		cmp := slices.Compare(v, other)
		ok := false
		switch m[1] {
		case ">=":
			ok = cmp >= 0
		case "<=":
			ok = cmp <= 0
		case ">":
			ok = cmp > 0
		case "<":
			ok = cmp < 0
		default:
			ok = cmp == 0
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}
func supportedOS(info, arch string) bool {
	values := map[string]string{}
	for _, line := range strings.Split(info, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			values[k] = strings.Trim(v, "\"")
		}
	}
	return ((values["ID"] == "debian" || values["ID"] == "raspbian") && values["VERSION_ID"] == "13" && (arch == "amd64" || arch == "arm64")) || (values["ID"] == "ubuntu" && values["VERSION_ID"] == "24.04" && arch == "amd64")
}
func (s *service) openDB(path string) (*sql.DB, error) {
	coreDB := path == "/var/lib/panasms/state.db"
	path = s.path(path)
	owner := s.owner
	if coreDB {
		dir := filepath.Dir(path)
		if e := s.parents(dir); e != nil {
			return nil, e
		}
		st, e := os.Lstat(dir)
		if e != nil {
			return nil, e
		}
		if !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return nil, reject("Untrusted update database directory")
		}
		owner = int(st.Sys().(*syscall.Stat_t).Uid)
		if owner != s.owner {
			account, e := user.Lookup("panasms")
			if e != nil {
				return nil, e
			}
			uid, e := strconv.Atoi(account.Uid)
			if e != nil || uid != owner {
				return nil, reject("Untrusted update database owner")
			}
		}
	} else if e := s.parents(path); e != nil {
		return nil, e
	}
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || int(st.Sys().(*syscall.Stat_t).Uid) != owner || st.Mode().Perm()&0022 != 0 {
		return nil, reject("Untrusted update database")
	}
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("mode", "ro")
	q.Set("_busy_timeout", "3000")
	u.RawQuery = q.Encode()
	return sql.Open("sqlite3", u.String())
}

func (s *service) preflight(ctx context.Context, version string, worker bool) error {
	return s.preflightPolicy(ctx, version, worker, false)
}
func (s *service) preflightPolicy(ctx context.Context, version string, worker, recovering bool) error {
	b, e := s.run(ctx, []string{"dpkg", "--audit"}, commandOptions{})
	if e != nil {
		return e
	}
	if strings.TrimSpace(string(b)) != "" && !recovering {
		return reject("Repair the interrupted Debian package operation before updating PaNasMs")
	}
	var fs unix.Statfs_t
	path := s.path(updateRoot)
	if _, e = os.Stat(path); os.IsNotExist(e) {
		path = filepath.Dir(path)
	}
	if e = unix.Statfs(path, &fs); e != nil {
		return e
	}
	if fs.Bavail*uint64(fs.Bsize) <= 1<<30 {
		return reject("At least 1 GiB of free space is required for update and rollback")
	}
	info, e := os.ReadFile(s.path("/etc/os-release"))
	if e != nil {
		return e
	}
	arch, e := s.run(ctx, []string{"dpkg", "--print-architecture"}, commandOptions{})
	if e != nil {
		return e
	}
	if !supportedOS(string(info), strings.TrimSpace(string(arch))) {
		return reject("Updates require Debian 13 / Raspberry Pi OS 13, or Ubuntu 24.04 LTS AMD64")
	}
	modules, e := s.modules()
	if e != nil {
		return e
	}
	bad := []string{}
	for id, m := range modules {
		required := m.Core
		if required == "" {
			required = ">=0.0.0"
		}
		ok, e := compatible(version, required)
		if e != nil {
			return e
		}
		if !ok {
			title := m.Title
			if title == "" {
				title = id
			}
			bad = append(bad, title)
		}
	}
	slices.Sort(bad)
	if len(bad) > 0 {
		return reject("Incompatible installed modules: " + strings.Join(bad, ", "))
	}
	for _, path := range []string{"/run/panasms-network/change.json", "/var/lib/panasms-agent/network-wifi/pending.json", "/var/lib/panasms-agent/network-sharing/pending.json"} {
		var pending struct {
			Status string `json:"status"`
		}
		if e = s.readPath(path, &pending); e != nil {
			return e
		}
		if pending.Status == "pending" || pending.Status == "applying" {
			return reject("Confirm or undo pending network changes before updating")
		}
	}
	var web struct {
		Phase string `json:"phase"`
	}
	if e = s.readPath("/var/lib/panasms-agent/web-access.json", &web); e != nil {
		return e
	}
	if web.Phase == "scheduled" || web.Phase == "applying" {
		return reject("Wait for the HTTP port change to finish")
	}
	db, e := s.openDB("/var/lib/panasms-agent/jobs.db")
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	defer db.Close()
	rows, e := db.QueryContext(ctx, "SELECT action,target FROM jobs WHERE status IN ('running','queued')")
	if e != nil {
		return e
	}
	defer rows.Close()
	jobs := []string{}
	for rows.Next() {
		var action, target string
		if e = rows.Scan(&action, &target); e != nil {
			return e
		}
		if worker || !strings.HasPrefix(action, "system.update.") {
			jobs = append(jobs, action+" ("+target+")")
		}
	}
	if e = rows.Err(); e != nil {
		return e
	}
	if len(jobs) > 0 {
		return reject("Wait for active operations: " + strings.Join(jobs, ", "))
	}
	return nil
}
func (s *service) active(ctx context.Context, unit string) (bool, error) {
	_, e := s.run(ctx, []string{"systemctl", "is-active", "--quiet", unit}, commandOptions{Timeout: 30 * time.Second})
	if exitCode(e, 3) || exitCode(e, 4) {
		return false, nil
	}
	return e == nil, e
}
func (s *service) moduleIdle(ctx context.Context, skipTerminal bool) error {
	modules, e := s.modules()
	if e != nil {
		return e
	}
	for id, m := range modules {
		if !m.Enabled || m.Service == nil || m.Service == false || m.Service == "" || (skipTerminal && id == "terminal") {
			continue
		}
		if !moduleID.MatchString(id) {
			return reject("Invalid installed module ID")
		}
		active, e := s.active(ctx, "panasms-module-"+id+".service")
		if e != nil {
			return e
		}
		if !active {
			continue
		}
		socket := s.path("/run/panasms-modules/" + id + ".sock")
		transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socket)
		}}
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, e := http.NewRequestWithContext(ctx, "GET", "http://localhost/health", nil)
		if e != nil {
			return e
		}
		r, e := client.Do(req)
		if e != nil {
			transport.CloseIdleConnections()
			return fmt.Errorf("Cannot check active tasks in module %s: %w", id, e)
		}
		raw, e := io.ReadAll(io.LimitReader(r.Body, 8193))
		r.Body.Close()
		transport.CloseIdleConnections()
		if e != nil {
			return e
		}
		if r.StatusCode != 200 || len(raw) > 8192 {
			return reject("Cannot check active tasks in module " + id)
		}
		var health struct {
			Version int  `json:"maintenanceVersion"`
			Active  *int `json:"active"`
		}
		if e = json.Unmarshal(raw, &health); e != nil {
			return e
		}
		if health.Version != 1 {
			return reject("Update module " + id + " to a maintenance-aware version before updating the system")
		}
		if health.Active == nil || *health.Active != 0 {
			return reject("Wait for active module tasks: " + id)
		}
	}
	return nil
}
func (s *service) maintenance(ctx context.Context, drain bool) (func(), error) {
	path := s.path("/run/lock/panasms-maintenance.lock")
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	st, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	if !st.Mode().IsRegular() || int(st.Sys().(*syscall.Stat_t).Uid) != s.owner {
		f.Close()
		return nil, reject("Untrusted maintenance lock")
	}
	attempts := 1
	if drain {
		attempts = 21
	}
	for i := 0; i < attempts; i++ {
		if e = ctx.Err(); e != nil {
			f.Close()
			return nil, e
		}
		e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if e == nil {
			old := s.env
			s.env = append(append([]string{}, old...), "PANASMS_MAINTENANCE=1")
			return func() { s.env = old; f.Close() }, nil
		}
		if e != unix.EWOULDBLOCK && e != unix.EAGAIN {
			f.Close()
			return nil, e
		}
		if i+1 < attempts {
			s.wait(100 * time.Millisecond)
		}
	}
	f.Close()
	return nil, reject("Active requests or tasks prevent maintenance; wait and retry")
}
func (s *service) services(ctx context.Context) ([]string, error) {
	units := []string{"panasms-core.service", "panasms-agent.service", "panasms-sharing.timer", "panasms-sharing.service", "panasms-oled.service", "smbd.service", "nfs-server.service"}
	b, e := s.run(ctx, []string{"systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "panasms-module-*.service"}, commandOptions{})
	if e != nil {
		return nil, e
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 {
			units = append(units, f[0])
		}
	}
	result := []string{}
	for _, unit := range units {
		active, e := s.active(ctx, unit)
		if e != nil {
			return nil, e
		}
		if active {
			result = append(result, unit)
		}
	}
	return result, nil
}
func (s *service) stop(ctx context.Context, units []string) error {
	if len(units) == 0 {
		return nil
	}
	_, e := s.run(ctx, append([]string{"systemctl", "stop"}, units...), commandOptions{Timeout: 90 * time.Second})
	return e
}
func (s *service) start(ctx context.Context, units []string, boot bool) error {
	if _, e := s.run(ctx, []string{"systemctl", "daemon-reload"}, commandOptions{Timeout: 30 * time.Second}); e != nil {
		return e
	}
	if len(units) == 0 {
		return nil
	}
	args := []string{"systemctl", "start"}
	if boot {
		args = append(args, "--no-block")
	}
	_, e := s.run(ctx, append(args, units...), commandOptions{Timeout: 90 * time.Second})
	return e
}
func (s *service) stopTerminals(ctx context.Context, units []string) error {
	if slices.Contains(units, "panasms-module-terminal.service") {
		return s.stop(ctx, []string{"panasms-module-terminal.service"})
	}
	return nil
}

var assetsPattern = regexp.MustCompile(`(?:src|href)="(/assets/[^"\r\n]+\.(?:js|css))"`)

func (s *service) healthy(ctx context.Context) error {
	port := "80"
	if raw, e := s.readFile(s.path("/etc/panasms/web.env"), 1<<20); e == nil {
		port = strings.TrimPrefix(strings.TrimSpace(string(raw)), "PANASMS_HTTP_PORT=")
	} else if !os.IsNotExist(e) {
		return e
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	scheme := "http"
	if _, e := os.Lstat(s.path("/etc/panasms/https.enabled")); e == nil {
		scheme = "https"
		raw, e := s.readFile(s.path("/etc/panasms/tls.crt"), 1<<20)
		if e != nil {
			return e
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return reject("Invalid local TLS certificate")
		}
		// The installed certificate is trusted explicitly; the loopback address need not be a SAN.
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
			intermediate := x509.NewCertPool()
			for _, cert := range cs.PeerCertificates[1:] {
				intermediate.AddCert(cert)
			}
			_, e := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediate})
			return e
		}}
	} else if !os.IsNotExist(e) {
		return e
	}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	base := scheme + "://127.0.0.1:" + port
	get := func(path string, limit int64) ([]byte, string, error) {
		req, e := http.NewRequestWithContext(ctx, "GET", base+path, nil)
		if e != nil {
			return nil, "", e
		}
		r, e := client.Do(req)
		if e != nil {
			return nil, "", e
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return nil, "", fmt.Errorf("HTTP %d", r.StatusCode)
		}
		b, e := io.ReadAll(io.LimitReader(r.Body, limit))
		return b, r.Header.Get("Content-Type"), e
	}
	for i := 0; i < 45; i++ {
		if e := ctx.Err(); e != nil {
			return e
		}
		good := func() bool {
			b, _, e := get("/api/v1/health", 65536)
			if e != nil {
				return false
			}
			var h struct {
				Status string `json:"status"`
			}
			if json.Unmarshal(b, &h) != nil || h.Status != "ok" {
				return false
			}
			html, _, e := get("/", 65536)
			if e != nil || !strings.Contains(string(html), "<html") {
				return false
			}
			assets := assetsPattern.FindAllSubmatch(html, -1)
			if len(assets) == 0 {
				return false
			}
			for _, asset := range assets {
				_, kind, e := get(string(asset[1]), 1)
				if e != nil || strings.Contains(kind, "text/html") {
					return false
				}
			}
			for _, unit := range []string{"panasms-core", "panasms-agent"} {
				active, e := s.active(ctx, unit)
				if e != nil || !active {
					return false
				}
			}
			for _, path := range []string{"/var/lib/panasms/state.db", "/var/lib/panasms-agent/jobs.db"} {
				db, e := s.openDB(path)
				if e != nil {
					return false
				}
				var result string
				e = db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&result)
				db.Close()
				if e != nil || result != "ok" {
					return false
				}
			}
			return true
		}()
		if good {
			return nil
		}
		s.wait(time.Second)
	}
	return reject("The updated panel did not pass its startup health check")
}
