package systemupdates

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const runnerPath = updateRoot + "/worker/runner"
const ownerPath = updateRoot + "/worker/native-owner"

func (s *service) stage() (string, error) {
	raw, e := s.readFile(s.path(binaryPath), 128<<20)
	if e != nil {
		return "", e
	}
	digest := hash(raw)
	path := s.path(updateRoot + "/worker/native/" + digest + "/panasms-updater")
	if before, e := s.readFile(path, 128<<20); e == nil {
		if hash(before) != digest {
			return "", reject("Staged native updater changed")
		}
	} else if os.IsNotExist(e) {
		if e = s.writeFile(path, raw, 0700); e != nil {
			return "", e
		}
	} else {
		return "", e
	}
	return digest, nil
}
func (s *service) normalizeLegacyModes() error {
	if e := s.mkdir(s.path(updateRoot)); e != nil {
		return e
	}
	root, e := os.Stat(s.path(updateRoot))
	if e != nil {
		return e
	}
	if root.Mode().Perm()&0077 != 0 {
		return reject("Legacy updater root is not private")
	}
	for _, entry := range []struct {
		name      string
		directory bool
		mode      uint32
	}{{"worker", true, 0700}, {"lock", false, 0600}} {
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		if entry.directory {
			flags |= unix.O_DIRECTORY
		}
		fd, e := unix.Open(s.path(updateRoot+"/"+entry.name), flags, 0)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), entry.name)
		e = func() error {
			defer f.Close()
			st, e := f.Stat()
			if e != nil {
				return e
			}
			raw := st.Sys().(*syscall.Stat_t)
			if int(raw.Uid) != s.owner || (!entry.directory && (!st.Mode().IsRegular() || raw.Nlink != 1)) {
				return reject("Untrusted legacy updater state")
			}
			// The private root excludes other users; preserve the inode held by the old worker.
			return f.Chmod(os.FileMode(entry.mode))
		}()
		if e != nil {
			return e
		}
	}
	return nil
}
func (s *service) bootstrap() error {
	if e := s.normalizeLegacyModes(); e != nil {
		return e
	}
	digest, e := s.stage()
	if e != nil {
		return e
	}
	raw, e := s.readFile(s.path(updateRoot+"/worker/native/"+digest+"/panasms-updater"), 128<<20)
	if e != nil {
		return e
	}
	if e = s.writeFile(s.path(runnerPath), raw, 0700); e != nil {
		return e
	}
	// Persistent drop-ins keep recovery runnable when an older package restores its Python unit files.
	for _, unit := range []string{"panasms-update.service", "panasms-update-recover.service"} {
		mode := "work"
		extra := "ExecStopPost=\nExecStopPost=/usr/bin/env PANASMS_UPDATE_RUNTIME=1 " + runnerPath + " recover\n"
		if unit == "panasms-update-recover.service" {
			mode = "recover"
			extra = ""
		}
		body := "[Unit]\nConditionPathExists=\n[Service]\nExecStart=\nExecStart=" + runnerPath + " " + mode + "\n" + extra
		if e = s.writeFile(s.path("/etc/systemd/system/"+unit+".d/panasms-updater.conf"), []byte(body), 0644); e != nil {
			return e
		}
	}
	return s.writeFile(s.path(ownerPath), []byte(runtimeVersion+"\n"), 0600)
}
func (s *service) dispatch(mode string) ([]string, error) {
	var v state
	if e := s.read("state.json", &v); e != nil {
		return nil, e
	}
	if !activePhases[v.Phase] && v.Phase != "recovery-required" {
		if mode == "retry-rollback" {
			return nil, reject("No failed rollback requires an explicit retry")
		}
		return nil, nil
	}
	if v.Runtime == "" {
		// Only a journal without a native owner may retain the pre-migration Python worker.
		path := s.path(updateRoot + "/worker/system_updates.py")
		for _, name := range []string{"system_updates.py", "common.py", "sharing_compat.py"} {
			if _, e := s.readFile(filepath.Join(filepath.Dir(path), name), 4<<20); e != nil {
				return nil, e
			}
		}
		if mode == "work" && v.Phase == "recovery-required" && v.Retry {
			mode = "retry-rollback"
		}
		return []string{"/usr/bin/python3", path, mode}, nil
	}
	if v.Runtime != runtimeVersion || !digestPattern.MatchString(v.Worker) || !transactionID.MatchString(v.ID) {
		return nil, reject("Unsupported update transaction owner")
	}
	path := s.path(updateRoot + "/worker/native/" + v.Worker + "/panasms-updater")
	digest, e := s.fileHash(path)
	if e != nil {
		return nil, e
	}
	if digest != v.Worker {
		return nil, reject("Staged native updater changed")
	}
	return []string{path, "native-" + mode}, nil
}

// Package units may start after unpack but before postinst installs the persistent runner.
func (s *service) packageDispatch(mode string) ([]string, error) {
	runner := s.path(runnerPath)
	if _, err := os.Lstat(runner); err == nil {
		file, err := s.openFile(runner)
		if err != nil {
			return nil, err
		}
		if err = file.Close(); err != nil {
			return nil, err
		}
		return []string{runner, mode}, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if _, err := os.Lstat(s.path(ownerPath)); err == nil {
		return nil, reject("The persistent native updater is missing")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	var v state
	if err := s.read("state.json", &v); err != nil {
		return nil, err
	}
	if !activePhases[v.Phase] && v.Phase != "recovery-required" {
		return nil, nil
	}
	if v.Runtime != "" || v.Worker != "" {
		return nil, reject("The persistent native updater is missing")
	}
	if err := s.normalizeLegacyModes(); err != nil {
		return nil, err
	}
	return s.dispatch(mode)
}

func Run(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 {
		return reject("System updates require root")
	}
	if len(args) != 1 {
		return reject("Choose bootstrap, work, recover, retry-rollback or tick")
	}
	s := defaults()
	mode := args[0]
	switch mode {
	case "bootstrap":
		return s.bootstrap()
	case "tick":
		return s.tick(ctx)
	case "package-work", "package-recover", "work", "recover", "retry-rollback":
		var argv []string
		var e error
		if original, ok := strings.CutPrefix(mode, "package-"); ok {
			argv, e = s.packageDispatch(original)
		} else {
			argv, e = s.dispatch(mode)
		}
		if e != nil {
			return e
		}
		if len(argv) == 0 {
			return nil
		}
		return syscall.Exec(argv[0], argv, os.Environ())
	case "native-work", "native-recover", "native-retry-rollback":
		var v state
		if e := s.read("state.json", &v); e != nil {
			return e
		}
		if v.Runtime != runtimeVersion || !digestPattern.MatchString(v.Worker) {
			return reject("The journal is owned by a different updater")
		}
		executable, e := os.Executable()
		if e != nil {
			return e
		}
		digest, e := s.fileHash(executable)
		if e != nil {
			return e
		}
		if digest != v.Worker {
			return reject("The updater does not match the transaction owner")
		}
		if mode == "native-work" {
			return s.work(ctx)
		}
		return s.recover(ctx, os.Getenv("PANASMS_UPDATE_RUNTIME") != "1" && mode != "native-retry-rollback", mode == "native-retry-rollback")
	default:
		return fmt.Errorf("unknown updater mode: %s", strings.TrimSpace(mode))
	}
}
