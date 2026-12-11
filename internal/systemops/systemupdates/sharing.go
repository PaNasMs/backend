package systemupdates

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const sharingGuard = "/var/lib/panasms-agent/sharing-restore.json"

var sharingFiles = []string{"/etc/panasms/sharing.json", "/etc/samba/panasms-shares.conf", "/etc/exports.d/panasms-shares.exports", "/etc/exports.d/panasms.exports"}
var activationFiles = []string{"/var/lib/panasms-installer/sharing-native-v1.json", "/var/lib/panasms-installer/sharing-activation-v1.json"}

type fileSnapshot struct {
	Exists bool   `json:"exists"`
	Data   []byte `json:"data"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

func (v fileSnapshot) MarshalJSON() ([]byte, error) {
	if !v.Exists {
		return []byte(`{"exists":false}`), nil
	}
	type entry fileSnapshot
	return json.Marshal(entry(v))
}
func (v *fileSnapshot) UnmarshalJSON(b []byte) error {
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(b, &fields); e != nil {
		return e
	}
	var exists *bool
	if e := json.Unmarshal(fields["exists"], &exists); e != nil {
		return e
	}
	if exists == nil {
		return reject("Invalid sharing snapshot")
	}
	if !*exists {
		if len(fields) != 1 {
			return reject("Invalid absent sharing snapshot")
		}
		*v = fileSnapshot{}
		return nil
	}
	if len(fields) != 5 {
		return reject("Invalid sharing snapshot")
	}
	for _, name := range []string{"data", "mode", "uid", "gid"} {
		if len(fields[name]) == 0 || bytes.Equal(fields[name], []byte("null")) {
			return reject("Invalid sharing snapshot")
		}
	}
	type entry fileSnapshot
	var x entry
	if e := json.Unmarshal(b, &x); e != nil {
		return e
	}
	if x.Mode > 0777 || x.Mode&0022 != 0 {
		return reject("Invalid sharing snapshot mode")
	}
	*v = fileSnapshot(x)
	return nil
}

type fileSet map[string]fileSnapshot
type pairSnapshot struct {
	Schema      int     `json:"schema"`
	ArchiveHash string  `json:"archiveHash"`
	Files       fileSet `json:"files"`
	Activation  fileSet `json:"activation"`
}
type restoreGuard struct {
	Schema            int      `json:"schema"`
	Transaction       string   `json:"transaction"`
	Phase             string   `json:"phase"`
	SourceHash        string   `json:"sourceHash"`
	Source            fileSet  `json:"source"`
	Witness           fileSet  `json:"witness"`
	ResumeUnits       []string `json:"resumeUnits"`
	SourceActivation  fileSet  `json:"sourceActivation"`
	WitnessActivation fileSet  `json:"witnessActivation"`
}

func (s *service) snapshot(path string) (fileSnapshot, error) {
	raw, e := s.readFile(s.path(path), 16<<20)
	if os.IsNotExist(e) {
		if _, le := os.Lstat(s.path(path)); le == nil {
			return fileSnapshot{}, reject("Refusing dangling sharing symbolic link")
		}
		return fileSnapshot{}, nil
	}
	if e != nil {
		return fileSnapshot{}, e
	}
	st, e := os.Lstat(s.path(path))
	if e != nil {
		return fileSnapshot{}, e
	}
	stat := st.Sys().(*syscall.Stat_t)
	return fileSnapshot{true, raw, uint32(st.Mode().Perm()), stat.Uid, stat.Gid}, nil
}
func (s *service) capture(paths []string) (fileSet, error) {
	v := fileSet{}
	for _, p := range paths {
		x, e := s.snapshot(p)
		if e != nil {
			return nil, e
		}
		v[p] = x
	}
	return v, nil
}
func (s *service) validateSet(v fileSet, paths []string) error {
	if len(v) != len(paths) {
		return reject("Invalid paired sharing snapshot paths")
	}
	for _, p := range paths {
		x, ok := v[p]
		if !ok || (x.Exists && (int(x.UID) != s.owner || x.Mode > 0777 || x.Mode&0022 != 0)) {
			return reject("Invalid paired sharing snapshot")
		}
	}
	return nil
}
func (s *service) noSharingJournals() error {
	for _, p := range []string{"/var/lib/panasms-agent/sharing-transaction.json", "/var/lib/panasms-agent/sharing-legacy-nfs-transaction.json"} {
		if _, e := os.Lstat(s.path(p)); !os.IsNotExist(e) {
			if e != nil {
				return e
			}
			return reject("Recover the pending sharing transaction before package changes")
		}
	}
	return nil
}
func (s *service) noSharingGuard() error {
	if _, e := os.Lstat(s.path(sharingGuard)); !os.IsNotExist(e) {
		if e != nil {
			return e
		}
		return reject("Sharing rollback is incomplete; recover the system update before resuming services")
	}
	return nil
}
func (s *service) sharingLocked(ctx context.Context) (func(), error) {
	var locks []*os.File
	unlock := func() {
		for i := len(locks) - 1; i >= 0; i-- {
			locks[i].Close()
		}
	}
	for _, dir := range []string{"/var/lib/panasms-agent", "/run/panasms-agent"} {
		path := s.path(dir)
		if e := s.mkdir(path); e != nil {
			unlock()
			return nil, e
		}
		f, e := s.sharingFileLock(ctx, filepath.Join(path, "sharing.lock"))
		if e != nil {
			unlock()
			return nil, e
		}
		locks = append(locks, f)
	}
	return unlock, nil
}
func (s *service) saveGuard(g restoreGuard) error {
	b, e := json.Marshal(g)
	if e != nil {
		return e
	}
	return s.writeFile(s.path(sharingGuard), b, 0600)
}
func (s *service) retryTransaction(pairHash string) (string, error) {
	var g restoreGuard
	if e := s.readPath(sharingGuard, &g); e != nil {
		return "", e
	}
	if g.Schema == 0 {
		return "", nil
	}
	if g.Schema != 1 || g.SourceHash != pairHash || !transactionID.MatchString(g.Transaction) {
		return "", reject("Another sharing rollback requires recovery")
	}
	return g.Transaction, nil
}
func (s *service) savePair(folder string, files, activation fileSet) (string, error) {
	current, e := s.capture(sharingFiles)
	if e != nil {
		return "", e
	}
	liveActivation, e := s.capture(activationFiles)
	if e != nil {
		return "", e
	}
	if !reflect.DeepEqual(files, current) || !reflect.DeepEqual(activation, liveActivation) {
		return "", reject("Sharing changed while the rollback archive was created")
	}
	count := 0
	e = s.archive(folder, func(h *tar.Header, r io.Reader) error {
		if archiveName(h.Name) != "etc/panasms/sharing.json" {
			return nil
		}
		count++
		entry := files[sharingFiles[0]]
		if !h.FileInfo().Mode().IsRegular() || h.Size > 16<<20 {
			return reject("Invalid archived sharing state")
		}
		b, e := io.ReadAll(r)
		if e != nil {
			return e
		}
		if !entry.Exists || !bytes.Equal(b, entry.Data) {
			return reject("Sharing JSON changed while the rollback archive was created")
		}
		return nil
	})
	if e != nil {
		return "", e
	}
	want := 0
	if files[sharingFiles[0]].Exists {
		want = 1
	}
	if count != want {
		return "", reject("Sharing JSON does not match the rollback archive")
	}
	digest, e := s.fileHash(filepath.Join(folder, "data.tar"))
	if e != nil {
		return "", e
	}
	raw, e := json.Marshal(pairSnapshot{1, digest, files, activation})
	if e != nil {
		return "", e
	}
	if e = s.writeFile(filepath.Join(folder, "sharing-pair.json"), raw, 0600); e != nil {
		return "", e
	}
	return hash(raw), nil
}
func (s *service) loadPair(b backupState) (pairSnapshot, error) {
	var p pairSnapshot
	if e := s.validateBackup(b); e != nil {
		return p, e
	}
	raw, e := s.readFile(filepath.Join(b.Folder, "sharing-pair.json"), 16<<20)
	if e != nil {
		return p, e
	}
	if hash(raw) != b.PairHash {
		return p, reject("Sharing rollback snapshot changed")
	}
	if e = json.Unmarshal(raw, &p); e != nil {
		return p, e
	}
	digest, e := s.fileHash(filepath.Join(b.Folder, "data.tar"))
	if e != nil {
		return p, e
	}
	if p.Schema != 1 || p.ArchiveHash != digest {
		return p, reject("Sharing snapshot and rollback archive do not match")
	}
	if e = s.validateSet(p.Files, sharingFiles); e != nil {
		return p, e
	}
	return p, s.validateSet(p.Activation, activationFiles)
}
func converted(files fileSet) fileSet {
	out := fileSet{}
	for name, x := range files {
		if name == sharingFiles[1] && x.Exists {
			x.Data = bytes.ReplaceAll(x.Data, []byte("root preexec = /usr/lib/panasms/panasms-system-helper sharing check "), []byte("root preexec = /usr/bin/python3 /usr/lib/panasms/management/sharing.py --check "))
		}
		out[name] = x
	}
	return out
}
func (s *service) prepareRestore(ctx context.Context, b backupState, p pairSnapshot, transaction string, units []string) (restoreGuard, error) {
	var g restoreGuard
	if e := s.readPath(sharingGuard, &g); e != nil {
		return g, e
	}
	if g.Schema != 0 {
		if g.Schema != 1 || g.Transaction != transaction || g.SourceHash != b.PairHash || !reflect.DeepEqual(g.Source, p.Files) || !reflect.DeepEqual(g.SourceActivation, p.Activation) || (g.Phase != "prepared" && g.Phase != "restoring") || g.ResumeUnits == nil {
			return g, reject("Another sharing rollback requires recovery")
		}
		if e := s.validateSet(g.Witness, sharingFiles); e != nil {
			return g, e
		}
		return g, s.validateSet(g.WitnessActivation, activationFiles)
	}
	unlock, e := s.sharingLocked(ctx)
	if e != nil {
		return g, e
	}
	current, e := s.capture(sharingFiles)
	if e == nil {
		e = s.noSharingJournals()
	}
	activation, ae := s.capture(activationFiles)
	unlock()
	if e != nil {
		return g, e
	}
	if ae != nil {
		return g, ae
	}
	if !reflect.DeepEqual(current, p.Files) || !reflect.DeepEqual(activation, p.Activation) {
		input, _ := json.Marshal(map[string]any{"schema": 1, "source": p.Files})
		raw, e := s.run(ctx, []string{s.path("/usr/lib/panasms/panasms-system-helper"), "sharing", "rollback-check", "--source"}, commandOptions{Input: input, Timeout: 60 * time.Second})
		if e != nil {
			return g, e
		}
		var witness struct {
			Schema int     `json:"schema"`
			Files  fileSet `json:"files"`
			Absent bool    `json:"journalsAbsent"`
		}
		if e = json.Unmarshal(raw, &witness); e != nil {
			return g, e
		}
		if witness.Schema != 1 || !witness.Absent || !reflect.DeepEqual(witness.Files, current) {
			return g, reject("Sharing changed during rollback validation")
		}
	}
	unlock, e = s.sharingLocked(ctx)
	if e != nil {
		return g, e
	}
	defer unlock()
	if e = s.noSharingGuard(); e != nil {
		return g, e
	}
	if e = s.noSharingJournals(); e != nil {
		return g, e
	}
	live, e := s.capture(sharingFiles)
	if e != nil {
		return g, e
	}
	liveActivation, e := s.capture(activationFiles)
	if e != nil {
		return g, e
	}
	if !reflect.DeepEqual(live, current) || !reflect.DeepEqual(liveActivation, activation) {
		return g, reject("Sharing changed before rollback preparation")
	}
	if units == nil {
		units = []string{}
	}
	g = restoreGuard{1, transaction, "prepared", b.PairHash, p.Files, current, units, p.Activation, activation}
	return g, s.saveGuard(g)
}
func allowedPair(current, expected, original, source fileSet, retry bool) bool {
	for name, w := range expected {
		c, ok := current[name]
		if !ok || (!reflect.DeepEqual(c, w) && !reflect.DeepEqual(c, original[name]) && (!retry || !reflect.DeepEqual(c, source[name]))) {
			return false
		}
	}
	return len(current) == len(expected)
}
func (s *service) validateRestore(g restoreGuard, retry bool) error {
	if e := s.noSharingJournals(); e != nil {
		return e
	}
	a, e := s.capture(activationFiles)
	if e != nil {
		return e
	}
	f, e := s.capture(sharingFiles)
	if e != nil {
		return e
	}
	if !allowedPair(a, g.WitnessActivation, g.WitnessActivation, g.SourceActivation, retry) || !allowedPair(f, converted(g.Witness), g.Witness, g.Source, retry) {
		return reject("Sharing changed after rollback preparation; current files were preserved")
	}
	return nil
}
func (s *service) beginRestore(g *restoreGuard) error {
	if e := s.validateRestore(*g, g.Phase == "restoring"); e != nil {
		return e
	}
	if g.Phase == "prepared" {
		g.Phase = "restoring"
		return s.saveGuard(*g)
	}
	return nil
}
func (s *service) restoreSnapshot(path string, x fileSnapshot) error {
	path = s.path(path)
	if !x.Exists {
		if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
			return e
		}
		if _, e := os.Stat(filepath.Dir(path)); os.IsNotExist(e) {
			return nil
		}
		return syncDir(filepath.Dir(path))
	}
	return s.writeOwned(path, x.Data, os.FileMode(x.Mode), int(x.UID), int(x.GID))
}
func (s *service) restorePair(g restoreGuard) error {
	if e := s.validateRestore(g, true); e != nil {
		return e
	}
	for _, pair := range []struct {
		paths                     []string
		witness, original, source fileSet
	}{{sharingFiles, converted(g.Witness), g.Witness, g.Source}, {activationFiles, g.WitnessActivation, g.WitnessActivation, g.SourceActivation}} {
		for _, path := range pair.paths {
			live, e := s.snapshot(path)
			if e != nil {
				return e
			}
			if !reflect.DeepEqual(live, pair.witness[path]) && !reflect.DeepEqual(live, pair.original[path]) && !reflect.DeepEqual(live, pair.source[path]) {
				return reject("Sharing changed before restoring a publication; current file was preserved")
			}
			if e = s.restoreSnapshot(path, pair.source[path]); e != nil {
				return e
			}
		}
		live, e := s.capture(pair.paths)
		if e != nil {
			return e
		}
		if !reflect.DeepEqual(live, pair.source) {
			return reject("Sharing rollback verification failed")
		}
	}
	return nil
}
func (s *service) finishRestore() error {
	e := os.Remove(s.path(sharingGuard))
	if e != nil {
		return e
	}
	return syncDir(filepath.Dir(s.path(sharingGuard)))
}
func (s *service) clearRestoreData() error {
	dir := s.path("/etc/panasms")
	if e := s.parents(filepath.Join(dir, "sharing.json")); e != nil {
		return e
	}
	entries, e := os.ReadDir(dir)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	for _, entry := range entries {
		if entry.Name() != "sharing.json" {
			if e = os.RemoveAll(filepath.Join(dir, entry.Name())); e != nil {
				return e
			}
		}
	}
	data := s.path("/var/lib/panasms")
	if st, e := os.Lstat(data); e == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return reject("Refusing rollback through a symbolic link")
		}
		if e = os.RemoveAll(data); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if e = os.Remove(s.path("/var/lib/panasms-agent/jobs.db" + suffix)); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	return nil
}

func (s *service) sharingFileLock(ctx context.Context, path string) (*os.File, error) {
	if e := s.parents(path); e != nil {
		return nil, e
	}
	fd, e := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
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
		return nil, reject("Untrusted sharing lock")
	}
	for {
		if e = ctx.Err(); e != nil {
			f.Close()
			return nil, e
		}
		e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if e == nil {
			return f, nil
		}
		if e != unix.EWOULDBLOCK && e != unix.EAGAIN {
			f.Close()
			return nil, e
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}
