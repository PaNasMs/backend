package systemupdates

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var packageFile = regexp.MustCompile(`^[A-Za-z0-9_.~+-]+\.deb$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func trustedURL(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return false
	}
	return strings.HasPrefix(raw, baseURL) || strings.HasPrefix(raw, "https://github.com/PaNasMs/updates/releases/download/")
}

type downloadConnection struct {
	net.Conn
	idle time.Duration
}

func (c downloadConnection) Read(p []byte) (int, error) {
	if e := c.SetReadDeadline(time.Now().Add(c.idle)); e != nil {
		return 0, e
	}
	return c.Conn.Read(p)
}
func (s *service) downloadURL(ctx context.Context, raw string, limit int64) ([]byte, error) {
	if !trustedURL(raw) {
		return nil, reject("Untrusted system update URL")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, e := (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, address)
		if e != nil {
			return nil, e
		}
		return downloadConnection{c, 60 * time.Second}, nil
	}
	transport.ResponseHeaderTimeout = 60 * time.Second
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || r.URL.User != nil || len(via) >= 10 {
			return reject("Insecure system update redirect")
		}
		return nil
	}}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if e != nil {
		return nil, e
	}
	response, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Update download returned HTTP %d", response.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, reject("System update download exceeds size limit")
	}
	return b, e
}
func (s *service) check(ctx context.Context) (catalog, error) {
	var data catalog
	if e := s.phase(ctx, "checking", ""); e != nil {
		return data, e
	}
	c, e := s.config()
	if e != nil {
		return data, e
	}
	feed := c.Channel
	if feed == "stable" {
		feed = "current/stable"
	}
	raw, e := s.fetch(ctx, baseURL+"channels/"+feed+".json", 2<<20)
	if e != nil {
		return data, e
	}
	sig, e := s.fetch(ctx, baseURL+"channels/"+feed+".json.asc", 16384)
	if e != nil {
		return data, e
	}
	folder, e := os.MkdirTemp(s.path(updateRoot), "verify-")
	if e != nil {
		return data, e
	}
	defer os.RemoveAll(folder)
	path := filepath.Join(folder, "catalog.json")
	if e = s.writeFile(path, raw, 0600); e != nil {
		return data, e
	}
	if e = s.writeFile(path+".asc", sig, 0600); e != nil {
		return data, e
	}
	if _, e = s.run(ctx, []string{"gpgv", "--keyring", s.path("/usr/share/keyrings/panasms-updates.gpg"), path + ".asc", path}, commandOptions{Timeout: 30 * time.Second}); e != nil {
		return data, e
	}
	if e = json.Unmarshal(raw, &data); e != nil {
		return data, e
	}
	if data.Schema != 1 || data.Channel != c.Channel {
		return data, reject("Unsupported update catalog")
	}
	expires, e := time.Parse(time.RFC3339Nano, data.ExpiresAt)
	if e != nil {
		return data, e
	}
	if !expires.After(s.now()) {
		return data, reject("Update catalog has expired; installation is blocked")
	}
	generated, e := time.Parse(time.RFC3339Nano, data.GeneratedAt)
	if e != nil {
		return data, e
	}
	var old catalog
	if e = s.read("catalog.json", &old); e != nil {
		return data, e
	}
	if old.Channel == data.Channel && old.GeneratedAt != "" {
		previous, e := time.Parse(time.RFC3339Nano, old.GeneratedAt)
		if e != nil {
			return data, e
		}
		if generated.Before(previous) {
			return data, reject("Update catalog is older than the previously verified catalog")
		}
	}
	version := ""
	if len(data.Releases) > 0 {
		var entry release
		if e = json.Unmarshal(data.Releases[0], &entry); e != nil {
			return data, e
		}
		if entry.Version == "" {
			return data, reject("Release version is missing")
		}
		if _, e = s.run(ctx, []string{"dpkg", "--validate-version", entry.Version}, commandOptions{}); e != nil {
			return data, e
		}
		version = entry.Version
	}
	// Keep signed release metadata intact for provenance and plan fingerprints.
	var document map[string]json.RawMessage
	if e = json.Unmarshal(raw, &document); e != nil {
		return data, e
	}
	data.CheckedAt = s.timestamp()
	document["checkedAt"], _ = json.Marshal(data.CheckedAt)
	if e = s.save("catalog.json", document); e != nil {
		return data, e
	}

	var current state
	if e = s.read("state.json", &current); e != nil {
		return data, e
	}
	if current.Operation != "check" {
		version = ""
	}
	return data, s.phase(ctx, "checking", version)
}
func (s *service) download(ctx context.Context, entry release) (map[string]string, error) {
	if e := s.phase(ctx, "downloading", entry.Version); e != nil {
		return nil, e
	}
	raw, e := s.run(ctx, []string{"dpkg", "--print-architecture"}, commandOptions{})
	if e != nil {
		return nil, e
	}
	arch := strings.TrimSpace(string(raw))
	if arch != "arm64" && arch != "amd64" {
		return nil, reject("Unsupported system architecture")
	}
	current, e := s.installed(ctx)
	if e != nil {
		return nil, e
	}
	items := entry.Packages[arch]
	seen := map[string]bool{}
	for _, p := range items {
		if seen[p.Name] {
			return nil, reject("Duplicate update package")
		}
		seen[p.Name] = true
		if (p.Name != core && p.Name != "panasms-cooling") || !packageFile.MatchString(p.File) || !digestPattern.MatchString(p.SHA256) || p.Size <= 0 || p.Size > 256<<20 {
			return nil, reject("Invalid update package")
		}
		if !trustedURL(p.URL) {
			return nil, reject("Untrusted system update URL")
		}
	}
	if !seen[core] {
		return nil, reject("Core package missing from release")
	}
	paths := map[string]string{}
	ordered := []string{}
	for _, p := range items {
		if _, ok := current[p.Name]; !ok {
			continue
		}
		path := s.path(filepath.Join(updateRoot, "downloads", p.File))
		raw, e := s.readFile(path, p.Size)
		if e != nil && !os.IsNotExist(e) {
			return nil, e
		}
		if os.IsNotExist(e) || hash(raw) != p.SHA256 {
			raw, e = s.fetch(ctx, p.URL, p.Size)
			if e != nil {
				return nil, e
			}
			if int64(len(raw)) != p.Size || hash(raw) != p.SHA256 {
				return nil, reject("System update checksum mismatch")
			}
			if e = s.writeFile(path, raw, 0600); e != nil {
				return nil, e
			}
		}
		for field, want := range map[string]string{"Package": p.Name, "Version": entry.Version} {
			v, e := s.run(ctx, []string{"dpkg-deb", "-f", path, field}, commandOptions{})
			if e != nil {
				return nil, e
			}
			if strings.TrimSpace(string(v)) != want {
				return nil, reject("Update package identity mismatch")
			}
		}
		v, e := s.run(ctx, []string{"dpkg-deb", "-f", path, "Architecture"}, commandOptions{})
		if e != nil {
			return nil, e
		}
		a := strings.TrimSpace(string(v))
		if a != arch && a != "all" {
			return nil, reject("Update package architecture mismatch")
		}
		paths[p.Name] = path
		ordered = append(ordered, path)
	}
	if _, ok := paths[core]; !ok {
		return nil, reject("The PaNasMs core package is not installed")
	}
	if e = s.save("downloaded.json", map[string]any{"version": entry.Version, "paths": ordered}); e != nil {
		return nil, e
	}
	return paths, nil
}
func (s *service) aptPlan(ctx context.Context, paths []string) error {
	b, e := s.run(ctx, append([]string{"apt-get", "--simulate", "--no-remove", "install"}, paths...), commandOptions{})
	if e != nil {
		return e
	}
	current, e := s.installed(ctx)
	if e != nil {
		return e
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Remv ") {
			return reject("The update would remove system packages")
		}
		if strings.HasPrefix(line, "Inst ") {
			parts := strings.Fields(line)
			if len(parts) < 2 {
				return reject("Invalid package simulation")
			}
			name := strings.Split(parts[1], ":")[0]
			if _, ok := current[name]; !ok {
				return reject("Update system dependencies separately before installing this PaNasMs version: " + name)
			}
		}
	}
	return nil
}
