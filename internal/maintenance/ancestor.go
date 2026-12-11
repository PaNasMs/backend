package maintenance

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func HoldsExclusiveAncestor(file *os.File, owner uint32) (bool, error) {
	var info unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &info); err != nil {
		return false, err
	}
	ancestors := map[int]bool{}
	pid := os.Getppid()
	for pid > 1 && !ancestors[pid] && len(ancestors) < 128 {
		path := filepath.Join("/proc", strconv.Itoa(pid))
		entry, err := os.Stat(path)
		if err != nil {
			return false, err
		}
		stat, ok := entry.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != owner {
			break
		}
		ancestors[pid] = true
		raw, err := os.ReadFile(filepath.Join(path, "stat"))
		if err != nil {
			return false, err
		}
		n := strings.LastIndex(string(raw), ") ")
		if n < 0 {
			return false, errors.New("Cannot verify inherited system maintenance")
		}
		tail := string(raw)[n+2:]
		fields := strings.Fields(tail)
		if len(fields) < 2 {
			return false, errors.New("Cannot verify inherited system maintenance")
		}
		pid, err = strconv.Atoi(fields[1])
		if err != nil {
			return false, err
		}
	}
	raw, err := os.ReadFile("/proc/locks")
	if err != nil {
		return false, err
	}
	for _, row := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(row)
		if len(fields) < 6 || fields[1] != "FLOCK" || fields[2] != "ADVISORY" || fields[3] != "WRITE" {
			continue
		}
		pid, err := strconv.Atoi(fields[4])
		if err != nil || !ancestors[pid] {
			continue
		}
		device := strings.Split(fields[5], ":")
		if len(device) != 3 {
			continue
		}
		major, e1 := strconv.ParseUint(device[0], 16, 32)
		minor, e2 := strconv.ParseUint(device[1], 16, 32)
		inode, e3 := strconv.ParseUint(device[2], 10, 64)
		if e1 == nil && e2 == nil && e3 == nil && major == uint64(unix.Major(info.Dev)) && minor == uint64(unix.Minor(info.Dev)) && inode == info.Ino {
			return true, nil
		}
	}
	return false, nil
}
