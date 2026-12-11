package systemupdates

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"panasms.local/backend/internal/systemops"
	"panasms.local/backend/internal/systemops/storagebase"
)

const updateRoot = "/var/lib/panasms-updates"
const configPath = "/etc/panasms/updates.json"
const core = "panasms-prototype"
const runtimeVersion = "go-v1"
const baseURL = "https://panasms.github.io/updates/"
const binaryPath = "/usr/lib/panasms/panasms-updater"

var packages = []string{core, "panasms-cooling"}
var activePhases = map[string]bool{"queued": true, "checking": true, "downloading": true, "preparing": true, "backing-up": true, "installing": true, "verifying": true, "rolling-back": true}

type settings struct {
	Channel string `json:"channel"`
	Mode    string `json:"mode"`
	Hour    int    `json:"hour"`
}
type state struct {
	ID                  string          `json:"id,omitempty"`
	Operation           string          `json:"operation,omitempty"`
	Phase               string          `json:"phase,omitempty"`
	StartedAt           string          `json:"startedAt,omitempty"`
	FinishedAt          string          `json:"finishedAt,omitempty"`
	Version             string          `json:"version,omitempty"`
	Error               string          `json:"error"`
	Runtime             string          `json:"runtime,omitempty"`
	Worker              string          `json:"worker,omitempty"`
	Approved            json.RawMessage `json:"approved,omitempty"`
	Retry               bool            `json:"retry,omitempty"`
	ApprovalInvalidated bool            `json:"approvalInvalidated,omitempty"`
}
type packageEntry struct {
	Name   string `json:"name"`
	File   string `json:"file"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	URL    string `json:"url"`
}
type release struct {
	Version            string                    `json:"version"`
	Packages           map[string][]packageEntry `json:"packages"`
	RollbackCompatible bool                      `json:"rollbackCompatible"`
	RequiresReboot     bool                      `json:"requiresReboot"`
}
type catalog struct {
	Schema      int               `json:"schemaVersion"`
	Channel     string            `json:"channel"`
	GeneratedAt string            `json:"generatedAt"`
	ExpiresAt   string            `json:"expiresAt"`
	CheckedAt   string            `json:"checkedAt,omitempty"`
	Releases    []json.RawMessage `json:"releases"`
}
type backupState struct {
	Folder     string   `json:"folder"`
	Packages   []string `json:"packages"`
	Version    string   `json:"version"`
	Units      []string `json:"units"`
	Complete   bool     `json:"complete"`
	PairHash   string   `json:"sharingPairHash"`
	ModuleHash string   `json:"moduleHash"`
	ToVersion  string   `json:"toVersion"`
}
type commandOptions struct {
	Dir      string
	Input    []byte
	Timeout  time.Duration
	Accepted []int
}
type service struct {
	prefix    string
	owner     int
	now       func() time.Time
	run       func(context.Context, []string, commandOptions) ([]byte, error)
	fetch     func(context.Context, string, int64) ([]byte, error)
	env       []string
	wait      func(time.Duration)
	freeSpace func(string) (uint64, error)
}

func defaults() *service {
	s := &service{owner: 0, now: time.Now, wait: time.Sleep}
	s.run = s.command
	s.fetch = s.downloadURL
	s.freeSpace = func(path string) (uint64, error) {
		var fs unix.Statfs_t
		e := unix.Statfs(path, &fs)
		return fs.Bavail * uint64(fs.Bsize), e
	}
	return s
}
func (s *service) path(p string) string {
	if s.prefix == "" {
		return p
	}
	return filepath.Join(s.prefix, p)
}
func reject(message string) error { return &systemops.Rejected{Message: message} }
func (s *service) command(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c := exec.CommandContext(ctx, args[0], args[1:]...)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = time.Second
	c.Dir = o.Dir
	c.Stdin = strings.NewReader(string(o.Input))
	c.Env = append(append(os.Environ(), "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"), s.env...)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err == nil {
		return out, nil
	}
	if e, ok := err.(*exec.ExitError); ok {
		for _, code := range o.Accepted {
			if e.ExitCode() == code {
				return out, nil
			}
		}
	}
	out = append(out, stderr.Bytes()...)
	if len(out) > 3000 {
		out = out[len(out)-3000:]
	}
	return nil, fmt.Errorf("%s: %s: %w", filepath.Base(args[0]), strings.TrimSpace(string(out)), err)
}
func (s *service) parents(path string) error {
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil {
			return e
		}
		raw := st.Sys().(*syscall.Stat_t)
		sticky := raw.Uid == 0 && st.Mode()&os.ModeSticky != 0
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || (int(raw.Uid) != s.owner && raw.Uid != 0) || (st.Mode().Perm()&0022 != 0 && !sticky) {
			return reject("Untrusted update state directory: " + p)
		}
		if p == "/" || p == s.prefix {
			return nil
		}
	}
}
func (s *service) readFile(path string, limit int64) ([]byte, error) {
	if e := s.parents(path); e != nil {
		return nil, e
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	raw := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || raw.Nlink != 1 || int(raw.Uid) != s.owner || st.Mode().Perm()&0022 != 0 {
		return nil, reject("Untrusted update state file")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, reject("Update state exceeds size limit")
	}
	return b, e
}
func (s *service) read(name string, v any) error {
	b, e := s.readFile(s.path(filepath.Join(updateRoot, name)), 16<<20)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	return systemops.Decode(b, v)
}
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func (s *service) writeFile(path string, b []byte, mode os.FileMode) error {
	return s.writeOwned(path, b, mode, -1, -1)
}
func (s *service) writeOwned(path string, b []byte, mode os.FileMode, uid, gid int) error {
	if e := s.mkdir(filepath.Dir(path)); e != nil {
		return e
	}
	if e := s.parents(path); e != nil {
		return e
	}
	if st, e := os.Lstat(path); e == nil {
		if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
			return reject("Refusing update state through a symbolic link")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".update-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if uid >= 0 || gid >= 0 {
		if e = f.Chown(uid, gid); e != nil {
			f.Close()
			return e
		}
	}
	if e = f.Chmod(mode); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return syncDir(filepath.Dir(path))
}
func (s *service) save(name string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return s.writeFile(s.path(filepath.Join(updateRoot, name)), b, 0600)
}
func (s *service) config() (settings, error) {
	c := settings{"stable", "notify", 3}
	b, e := s.readFile(s.path(configPath), 1<<20)
	if os.IsNotExist(e) {
		return c, nil
	}
	if e != nil {
		return c, e
	}
	if e = json.Unmarshal(b, &c); e != nil {
		return c, e
	}
	return c, validateSettings(c)
}
func validateSettings(c settings) error {
	if c.Channel != "stable" && c.Channel != "testing" {
		return reject("Choose stable or testing")
	}
	if c.Mode != "notify" && c.Mode != "download" && c.Mode != "auto" {
		return reject("Invalid update mode")
	}
	if c.Hour < 0 || c.Hour > 23 {
		return reject("Choose an update hour from 0 to 23")
	}
	return nil
}
func decodeSettings(p map[string]any) (settings, error) {
	b, e := json.Marshal(p)
	if e != nil {
		return settings{}, e
	}
	var c struct {
		Channel string `json:"channel"`
		Mode    string `json:"mode"`
		Hour    *int   `json:"hour"`
	}
	if e = json.Unmarshal(b, &c); e != nil || c.Hour == nil {
		return settings{}, reject("Choose an update hour from 0 to 23")
	}
	v := settings{c.Channel, c.Mode, *c.Hour}
	return v, validateSettings(v)
}
func (s *service) locked(ctx context.Context) (*os.File, error) {
	root := s.path(updateRoot)
	if e := s.mkdir(root); e != nil {
		return nil, e
	}
	return storagebase.Lock(ctx, root, "lock", s.owner)
}
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func nonce() (string, error) {
	b := make([]byte, 16)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}
func (s *service) timestamp() string { return s.now().UTC().Format(time.RFC3339Nano) }
func normalized(v any) (any, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return nil, e
	}
	var x any
	e = systemops.Decode(b, &x)
	return x, e
}
