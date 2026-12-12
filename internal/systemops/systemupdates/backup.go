package systemupdates

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var transactionID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var publisherKey = regexp.MustCompile(`^etc/panasms/module-keys/[a-zA-Z0-9_-]{1,64}\.pem$`)

const officialSources = `[{"id":"panasms-official","url":"https://panasms.github.io/module-registry/","signers":["panasms-local","panasms-ci"],"official":true}]`

func (s *service) mkdir(path string) error {
	if st, e := os.Lstat(path); e == nil {
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return reject("Untrusted update state directory")
		}
		return s.parents(filepath.Join(path, ".check"))
	} else if !os.IsNotExist(e) {
		return e
	}
	parent := filepath.Dir(path)
	if parent == path {
		return reject("Invalid update directory")
	}
	if e := s.mkdir(parent); e != nil {
		return e
	}
	if e := os.Mkdir(path, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	return s.parents(filepath.Join(path, ".check"))
}
func (s *service) openFile(path string) (*os.File, error) {
	if e := s.parents(path); e != nil {
		return nil, e
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	st, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	raw := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || raw.Nlink != 1 || int(raw.Uid) != s.owner || st.Mode().Perm()&0022 != 0 {
		f.Close()
		return nil, reject("Untrusted rollback archive")
	}
	return f, nil
}
func (s *service) fileHash(path string) (string, error) {
	f, e := s.openFile(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func archiveName(name string) string { return strings.TrimPrefix(name, "./") }
func (s *service) archive(folder string, visit func(*tar.Header, io.Reader) error) error {
	f, e := s.openFile(filepath.Join(folder, "data.tar"))
	if e != nil {
		return e
	}
	defer f.Close()
	r := tar.NewReader(f)
	for {
		h, e := r.Next()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		if e = visit(h, r); e != nil {
			return e
		}
	}
}
func sourceRows(raw []byte) (map[string]string, error) {
	if raw == nil {
		raw = []byte(officialSources)
	}
	var rows []map[string]any
	if e := json.Unmarshal(raw, &rows); e != nil {
		return nil, e
	}
	if rows == nil {
		return nil, reject("Invalid module repository configuration")
	}
	out := map[string]string{}
	for _, row := range rows {
		if row == nil {
			return nil, reject("Invalid module repository configuration")
		}
		b, e := json.Marshal(row)
		if e != nil {
			return nil, e
		}
		id, _ := row["id"].(string)
		if id == "" {
			id = "?"
		}
		out[string(b)] = id
	}
	return out, nil
}
func (s *service) trustKept(folder string) error {
	var g restoreGuard
	if e := s.readPath(sharingGuard, &g); e != nil {
		return e
	}
	if g.Phase == "restoring" {
		var b backupState
		var v state
		if e := s.read("backup.json", &b); e != nil {
			return e
		}
		if e := s.read("state.json", &v); e != nil {
			return e
		}
		if g.Schema == 1 && g.SourceHash == b.PairHash && g.Transaction == v.ID && b.Folder == folder {
			p, e := s.loadPair(b)
			if e != nil {
				return e
			}
			if !reflectPairSource(g, p) {
				return reject("Rollback evidence changed")
			}
			return nil
		}
	}
	if folder == "" {
		return reject("No complete rollback backup is available")
	}
	var sources []byte
	keys := map[string][]byte{}
	seen := map[string]bool{}
	e := s.archive(folder, func(h *tar.Header, r io.Reader) error {
		name := archiveName(h.Name)
		limit := int64(0)
		if name == "etc/panasms/module-sources.json" {
			limit = 1 << 20
		} else if publisherKey.MatchString(name) && !strings.HasPrefix(filepath.Base(name), "panasms-") {
			limit = 8192
		} else {
			return nil
		}
		if seen[name] || !h.FileInfo().Mode().IsRegular() || h.Size > limit {
			return reject("Invalid module trust in the rollback backup")
		}
		seen[name] = true
		b, e := io.ReadAll(r)
		if e != nil {
			return e
		}
		if name == "etc/panasms/module-sources.json" {
			sources = b
		} else {
			keys[filepath.Base(name)] = b
		}
		return nil
	})
	if e != nil {
		return e
	}
	current, e := s.readFile(s.path("/etc/panasms/module-sources.json"), 1<<20)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	present, e := sourceRows(current)
	if e != nil {
		return e
	}
	old, e := sourceRows(sources)
	if e != nil {
		return e
	}
	withdrawn := []string{}
	for row, id := range old {
		if _, ok := present[row]; !ok {
			withdrawn = append(withdrawn, "repository "+id)
		}
	}
	for name, value := range keys {
		live, e := s.readFile(s.path("/etc/panasms/module-keys/"+name), 8192)
		if e != nil || !bytes.Equal(live, value) {
			withdrawn = append(withdrawn, "publisher key "+name)
		}
	}
	slices.Sort(withdrawn)
	if len(withdrawn) > 0 {
		return reject("Module repository trust was withdrawn after the backup (" + strings.Join(withdrawn, ", ") + "); automatic rollback would restore it. Re-add the repository or use manual recovery.")
	}
	return nil
}
func reflectPairSource(g restoreGuard, p pairSnapshot) bool {
	a, _ := json.Marshal([]any{g.Source, g.SourceActivation})
	b, _ := json.Marshal([]any{p.Files, p.Activation})
	return bytes.Equal(a, b)
}
func (s *service) validateBackup(b backupState) error {
	root := s.path(updateRoot + "/backups")
	if !b.Complete || b.Folder == "" || filepath.Dir(b.Folder) != root || !transactionID.MatchString(filepath.Base(b.Folder)) || !digestPattern.MatchString(b.PairHash) || len(b.Packages) == 0 || len(b.Packages) > len(packages) {
		return reject("Invalid or incomplete rollback backup")
	}
	seen := map[string]bool{}
	for _, path := range b.Packages {
		if filepath.Dir(path) != b.Folder || !strings.HasSuffix(path, ".deb") || seen[path] {
			return reject("Invalid rollback package path")
		}
		seen[path] = true
	}
	return nil
}

// A retained package may depend on system packages removed since the update.
// Check before stopping services or writing a restore guard for a new rollback.
func (s *service) rollbackDependencies(ctx context.Context, b backupState) error {
	if err := s.validateBackup(b); err != nil {
		return err
	}
	allowed := make(map[string]string, len(b.Packages))
	for _, path := range b.Packages {
		raw, err := s.run(ctx, []string{"dpkg-deb", "-f", path, "Package"}, commandOptions{})
		if err != nil {
			return err
		}
		name := strings.TrimSpace(string(raw))
		if !slices.Contains(packages, name) || allowed[name] != "" {
			return reject("Invalid managed package in rollback backup")
		}
		allowed[name] = path
	}
	return s.aptPlan(ctx, b.Packages, allowed)
}

func (s *service) backup(ctx context.Context, units []string) error {
	unlock, e := s.sharingLocked(ctx)
	if e != nil {
		return e
	}
	defer unlock()
	if e = s.noSharingGuard(); e != nil {
		return e
	}
	if e = s.noSharingJournals(); e != nil {
		return e
	}
	files, e := s.capture(sharingFiles)
	if e != nil {
		return e
	}
	activation, e := s.capture(activationFiles)
	if e != nil {
		return e
	}
	if e = s.phase(ctx, "backing-up", ""); e != nil {
		return e
	}
	var v state
	if e = s.read("state.json", &v); e != nil {
		return e
	}
	if !transactionID.MatchString(v.ID) {
		return reject("Invalid update transaction")
	}
	folder := s.path(updateRoot + "/backups/" + v.ID)
	if e = s.mkdir(filepath.Dir(folder)); e != nil {
		return e
	}
	if e = os.Mkdir(folder, 0700); e != nil {
		return e
	}
	installed, e := s.installed(ctx)
	if e != nil {
		return e
	}
	if installed[core] == "" {
		return reject("Core package is not installed")
	}
	for _, name := range packages {
		if installed[name] == "" {
			continue
		}
		if _, e = s.run(ctx, []string{"dpkg-repack", name}, commandOptions{Dir: folder, Timeout: 180 * time.Second}); e != nil {
			return e
		}
	}
	items := []string{}
	for _, name := range []string{"etc/panasms", "var/lib/panasms", "var/lib/panasms-agent/jobs.db", "var/lib/panasms-agent/jobs.db-wal", "var/lib/panasms-agent/jobs.db-shm", "var/lib/panasms-modules/registry.json"} {
		if _, e := os.Lstat(s.path("/" + name)); e == nil {
			items = append(items, name)
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	if _, e = s.run(ctx, append([]string{"tar", "-cpf", filepath.Join(folder, "data.tar"), "-C", s.path("/")}, items...), commandOptions{Timeout: 180 * time.Second}); e != nil {
		return e
	}
	if e = os.Chmod(filepath.Join(folder, "data.tar"), 0600); e != nil {
		return e
	}
	paths, e := filepath.Glob(filepath.Join(folder, "*.deb"))
	if e != nil {
		return e
	}
	if len(paths) != len(installed) {
		return reject("Could not create complete rollback packages")
	}
	entries, e := os.ReadDir(folder)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		f, e := s.openFile(filepath.Join(folder, entry.Name()))
		if e != nil {
			return e
		}
		e = f.Sync()
		f.Close()
		if e != nil {
			return e
		}
	}
	if e = syncDir(folder); e != nil {
		return e
	}
	if e = syncDir(filepath.Dir(folder)); e != nil {
		return e
	}
	pairHash, e := s.savePair(folder, files, activation)
	if e != nil {
		return e
	}
	moduleHash, e := s.moduleHash()
	if e != nil {
		return e
	}
	return s.save("backup.json", backupState{folder, paths, installed[core], units, true, pairHash, moduleHash, v.Version})
}
func (s *service) restore(ctx context.Context, boot bool) ([]string, error) {
	var b backupState
	var v state
	if e := s.read("backup.json", &b); e != nil {
		return nil, e
	}
	if e := s.read("state.json", &v); e != nil {
		return nil, e
	}
	p, e := s.loadPair(b)
	if e != nil {
		return nil, e
	}
	units := b.Units
	if e = s.read("active-units.json", &units); e != nil {
		return nil, e
	}
	g, e := s.prepareRestore(ctx, b, p, v.ID, units)
	if e != nil {
		return nil, e
	}
	if e = s.phase(ctx, "rolling-back", ""); e != nil {
		return nil, e
	}
	running, e := s.services(ctx)
	if e != nil {
		return nil, e
	}
	if e = s.stop(ctx, running); e != nil {
		return nil, e
	}
	if g.Phase == "prepared" {
		for _, path := range b.Packages {
			if _, e = s.fileHash(path); e != nil {
				return nil, e
			}
		}
		if _, e = s.run(ctx, append([]string{"dpkg", "--force-confold", "-i"}, b.Packages...), commandOptions{Timeout: 900 * time.Second}); e != nil {
			return nil, e
		}
	}
	unlock, e := s.sharingLocked(ctx)
	if e != nil {
		return nil, e
	}
	e = func() error {
		defer unlock()
		if e := s.beginRestore(&g); e != nil {
			return e
		}
		if e := s.clearRestoreData(); e != nil {
			return e
		}
		if _, e := s.run(ctx, []string{"tar", "-xpf", filepath.Join(b.Folder, "data.tar"), "-C", s.path("/"), "--exclude=etc/panasms/sharing.json", "--exclude=./etc/panasms/sharing.json"}, commandOptions{Timeout: 180 * time.Second}); e != nil {
			return e
		}
		if e := s.restorePair(g); e != nil {
			return e
		}
		return s.finishRestore()
	}()
	if e != nil {
		return nil, e
	}
	display := s.path("/usr/lib/panasms/panasms-oled")
	if st, se := os.Stat(display); se == nil && st.Mode().IsRegular() {
		if _, e = s.run(ctx, []string{display, "restore"}, commandOptions{Timeout: 30 * time.Second}); e != nil {
			return nil, e
		}
	} else if se != nil && !os.IsNotExist(se) {
		return nil, se
	}
	if !boot {
		if e = s.start(ctx, g.ResumeUnits, false); e != nil {
			return nil, e
		}
		if e = s.healthy(ctx); e != nil {
			return nil, e
		}
		if slices.Contains(g.ResumeUnits, "panasms-cooling.service") {
			active, e := s.active(ctx, "panasms-cooling.service")
			if e != nil {
				return nil, e
			}
			if !active {
				return nil, reject("Independent cooling did not restart after rollback")
			}
		}
	}
	return g.ResumeUnits, nil
}
func (s *service) cleanup() error {
	var b backupState
	if e := s.read("backup.json", &b); e != nil {
		return e
	}
	root := s.path(updateRoot + "/backups")
	entries, e := os.ReadDir(root)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	type folder struct {
		path     string
		modified time.Time
	}
	folders := []folder{}
	for _, entry := range entries {
		if !entry.IsDir() || !transactionID.MatchString(entry.Name()) {
			continue
		}
		info, e := entry.Info()
		if e != nil {
			return e
		}
		folders = append(folders, folder{filepath.Join(root, entry.Name()), info.ModTime()})
	}
	slices.SortFunc(folders, func(a, b folder) int { return b.modified.Compare(a.modified) })
	for i, f := range folders {
		if i >= 2 && f.path != b.Folder {
			if e = os.RemoveAll(f.path); e != nil {
				return e
			}
		}
	}
	var downloaded struct {
		Paths []string `json:"paths"`
	}
	if e = s.read("downloaded.json", &downloaded); e != nil {
		return e
	}
	paths, e := filepath.Glob(s.path(updateRoot + "/downloads/*.deb"))
	if e != nil {
		return e
	}
	for _, path := range paths {
		if slices.Contains(downloaded.Paths, path) {
			continue
		}
		st, e := os.Lstat(path)
		if e != nil {
			return e
		}
		if st.Mode().IsRegular() {
			if e = os.Remove(path); e != nil {
				return e
			}
		}
	}
	return nil
}
func cleanupWarning(e error) {
	if e != nil {
		fmt.Fprintln(os.Stderr, "Update cache cleanup deferred:", e)
	}
}
