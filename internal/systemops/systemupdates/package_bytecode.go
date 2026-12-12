package systemupdates

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
	"panasms.local/backend/internal/systemops"
)

// GO15 installed management/*.py and a separate profile-keys.py under the
// library root. dpkg removes those sources on upgrade but does not own caches.
var retiredManagementModules = strings.Fields(`
	account_dependencies account_policy account_sessions account_ssh accounts
	common disk_sleep filesystem_health folder_locations homes host job_control
	job_recovery main module_catalog module_manager module_sources network
	network_dependencies network_mounts network_sharing sharing sharing_compat
	smart_schedule storage storage_luks storage_reshape storage_snapshots
	system_updates web_access wifi`)

var retiredCacheName = regexp.MustCompile(`^([a-z_-]+)\.cpython-3[0-9]{1,2}t?(\.opt-[12])?\.pyc$`)

// Only traverse trusted directories, pinned to their parent and filesystem.
// An unmanaged entry occupying one of these paths is not a package failure.
func (s *service) bytecodeDir(parent int, name string, resolve uint64) (*os.File, error) {
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: resolve | unix.RESOLVE_NO_SYMLINKS,
	})
	if err == unix.ENOENT || err == unix.ENOTDIR || err == unix.ELOOP || err == unix.EXDEV {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if int(stat.Uid) != s.owner || stat.Mode&0022 != 0 {
		unix.Close(fd)
		return nil, nil
	}
	return os.NewFile(uintptr(fd), name), nil
}

func removeEmptyBytecodeDir(parent *os.File, name string) error {
	err := unix.Unlinkat(int(parent.Fd()), name, unix.AT_REMOVEDIR)
	if err == unix.ENOENT || err == unix.ENOTEMPTY || err == unix.EEXIST || err == unix.EBUSY {
		return nil
	}
	return err
}

const belowLibrary = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV

func (s *service) cleanBytecodeCache(source *os.File, stems []string) error {
	dir, err := s.bytecodeDir(int(source.Fd()), "__pycache__", belowLibrary)
	if err != nil || dir == nil {
		return err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		match := retiredCacheName.FindStringSubmatch(name)
		if match == nil || !slices.Contains(stems, match[1]) {
			continue
		}
		var stat unix.Stat_t
		err := unix.Fstatat(int(source.Fd()), match[1]+".py", &stat, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			continue
		}
		if err != unix.ENOENT {
			return err
		}
		err = unix.Fstatat(int(dir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if err == unix.ENOENT {
			continue
		}
		if err != nil {
			return err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || int(stat.Uid) != s.owner || stat.Nlink != 1 || stat.Mode&0022 != 0 {
			continue
		}
		if err = unix.Unlinkat(int(dir.Fd()), name, 0); err != nil && err != unix.ENOENT && err != unix.EBUSY {
			return err
		}
	}
	return removeEmptyBytecodeDir(source, "__pycache__")
}

func (s *service) cleanRetiredBytecode(purge bool) error {
	if err := s.parents(s.path("/usr/lib/panasms")); err != nil {
		var untrusted *systemops.Rejected
		if os.IsNotExist(err) || errors.As(err, &untrusted) {
			return nil
		}
		return err
	}
	lib, err := s.bytecodeDir(unix.AT_FDCWD, s.path("/usr/lib"), 0)
	if err != nil || lib == nil {
		return err
	}
	defer lib.Close()
	root, err := s.bytecodeDir(int(lib.Fd()), "panasms", belowLibrary)
	if err != nil || root == nil {
		return err
	}
	defer root.Close()
	if err := s.cleanBytecodeCache(root, []string{"profile-keys"}); err != nil {
		return err
	}
	management, err := s.bytecodeDir(int(root.Fd()), "management", belowLibrary)
	if err != nil {
		return err
	}
	if management != nil {
		defer management.Close()
		if err := s.cleanBytecodeCache(management, retiredManagementModules); err != nil {
			return err
		}
		if err := removeEmptyBytecodeDir(root, "management"); err != nil {
			return err
		}
	}
	if purge {
		return removeEmptyBytecodeDir(lib, "panasms")
	}
	return nil
}
