package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

var errRetained = errors.New("Unmanaged files remain")
var storageTools = strings.Fields("mdadm parted e2fsprogs dosfstools ntfs-3g exfatprogs xfsprogs btrfs-progs cryptsetup-bin cifs-utils nfs-common nfs-kernel-server samba samba-common-bin smbclient smartmontools hdparm rsync acl network-manager")

func stream(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func lookup(database string) (string, error) {
	out, err := exec.Command("getent", database, "panasms").Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 2 {
		return "", nil
	}
	return strings.TrimSpace(string(out)), err
}

func uninstall(args []string) error {
	mode := "--plan"
	if len(args) == 1 {
		mode = args[0]
	} else if len(args) > 1 {
		return errors.New("use --plan, --remove or --purge")
	}
	if !slices.Contains([]string{"--plan", "--remove", "--purge"}, mode) {
		return errors.New("use --plan, --remove or --purge")
	}
	fmt.Println("PaNasMs services, binaries and UI will be removed. Module services stop and shared folders are unpublished. Linux accounts, user data, RAID, mounts, encryption keys and the independent cooling service are retained.")
	fmt.Println("Storage and sharing tools to retain:", strings.Join(storageTools, ", "))
	fmt.Println("Purge removes managed panel settings, TLS credentials, job/state databases, uploaded archives, module binaries and registry. Per-user cloud data, stored authorization keys and unmanaged files remain.")
	if mode == "--plan" {
		_ = stream("dpkg-query", "-L", "panasms-prototype")
		return nil
	}
	if os.Geteuid() != 0 {
		return errors.New("Run as root")
	}
	for _, path := range []string{"/etc/panasms", "/var/lib/panasms", "/var/lib/panasms-installer", "/var/lib/panasms-agent"} {
		st, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("Refusing operation through symlink: %s", path)
		}
	}
	marker, err := os.Lstat("/var/lib/panasms-installer/created-user")
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	account, err := lookup("passwd")
	if err != nil {
		return err
	}
	var uid string
	if account != "" {
		fields := strings.Split(account, ":")
		if len(fields) != 7 || fields[0] != "panasms" || fields[4] != "PaNasMs prototype service" || fields[5] != "/nonexistent" || fields[2] == "0" {
			return errors.New("Service account identity differs from installer record; inspect manually")
		}
		uid = fields[2]
	}
	auto, err := exec.Command("apt-mark", append([]string{"showauto"}, storageTools...)...).Output()
	if err != nil {
		return err
	}
	tools := strings.Fields(string(auto))
	if len(tools) > 0 {
		if err := stream("apt-mark", append([]string{"manual"}, tools...)...); err != nil {
			return err
		}
	}
	if err := stream("apt-get", "-y", mode[2:], "panasms-prototype"); err != nil {
		return err
	}
	if mode == "--remove" {
		fmt.Println("Panel configuration, databases and the module registry are kept for a later reinstall. To purge them later, run sudo apt-get purge panasms-prototype.")
		return nil
	}
	for _, dir := range []string{"/etc/panasms", "/var/lib/panasms", "/var/lib/panasms-agent"} {
		_, err := os.Lstat(dir)
		if err == nil {
			return fmt.Errorf("%w: %s", errRetained, dir)
		}
		if !os.IsNotExist(err) {
			return err
		}
	}
	if account != "" && marker != nil && marker.Mode().IsRegular() {
		out, err := exec.Command("findmnt", "--json", "--list", "--output", "TARGET,FSTYPE").Output()
		if err != nil {
			return err
		}
		var mounted struct {
			Filesystems []struct{ Target, Fstype string }
		}
		if err = json.Unmarshal(out, &mounted); err != nil {
			return err
		}
		if len(mounted.Filesystems) == 0 {
			return errors.New("No mounts reported; service account retained")
		}
		allowed := strings.Fields("ext2 ext3 ext4 btrfs xfs zfs f2fs tmpfs overlay")
		for _, m := range mounted.Filesystems {
			if !slices.Contains(allowed, m.Fstype) || strings.HasPrefix(m.Target, "/proc") || strings.HasPrefix(m.Target, "/sys") || strings.HasPrefix(m.Target, "/dev") {
				continue
			}
			out, err := exec.Command("find", m.Target, "-xdev", "-uid", uid, "-print", "-quit").Output()
			if err != nil {
				return fmt.Errorf("Could not verify ownership; service account retained: %w", err)
			}
			if len(out) > 0 {
				return fmt.Errorf("%w: service account owns %s", errRetained, strings.TrimSpace(string(out)))
			}
		}
		if err := stream("userdel", "panasms"); err != nil {
			return err
		}
		group, err := lookup("group")
		if err != nil {
			return err
		}
		if group != "" {
			if err := stream("groupdel", "panasms"); err != nil {
				return err
			}
		}
	}
	if err := cleanInstaller("/var/lib/panasms-installer"); err != nil {
		return err
	}
	fmt.Println("PaNasMs purge complete. System journal entries remain under the OS retention policy.")
	return nil
}

func cleanInstaller(installer string) error {
	for _, name := range []string{"created-user", "generated-files", "hardware.json"} {
		path := filepath.Join(installer, name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", errRetained, path)
		}
		if err := syscall.Unlink(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	err := syscall.Rmdir(installer)
	if os.IsNotExist(err) {
		return nil
	}
	if errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.ENOTDIR) {
		return fmt.Errorf("%w: %s", errRetained, installer)
	}
	return err
}
