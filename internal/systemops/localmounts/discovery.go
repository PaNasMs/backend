package localmounts

import (
	"context"
	"encoding/json"
	"os"
	"panasms.local/backend/internal/systemops"
	"panasms.local/backend/internal/systemops/storagebase"
	"panasms.local/backend/internal/systemops/storagequery"
	"path/filepath"
	"regexp"
)

var discoveryName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func InspectAdded(ctx context.Context, name string) error {
	if !discoveryName.MatchString(name) {
		return reject("Invalid device")
	}
	target := "/dev/" + name
	domain, err := storagebase.DomainLock(ctx)
	if err != nil {
		return err
	}
	defer domain.Close()
	lock, err := storagebase.DeviceLock(ctx, target)
	if err != nil {
		return err
	}
	defer lock.Close()
	s := defaultService()
	pf, err := s.load(ctx)
	if err != nil {
		return err
	}
	fs, eligible, err := discoveryTarget(pf, target)
	if err != nil || !eligible {
		return err
	}
	identity, err := pf.Identity(target)
	if err != nil {
		return err
	}
	if err = storagebase.CheckPendingRoots("filesystem-health", target, identity); err != nil {
		return err
	}
	var device storagequery.DeviceIdentity
	for _, d := range identity.Devices {
		if d.Path == target {
			device = d
		}
	}
	pin, err := storagebase.PinDevice(device)
	if err != nil {
		return err
	}
	defer pin.Close()
	const root = "/run/panasms-filesystems"
	if cachedDiscovery(root, device) {
		return nil
	}
	if err = saveHealthStatus(root, 0, device, "checking", "", false); err != nil {
		return err
	}
	if err = domain.Close(); err != nil {
		return err
	}
	supported := s.checkAvailable(fs)
	clean, reason := false, "Check utility is not installed: "+fs
	if supported {
		clean, reason = s.checkFilesystem(ctx, pin.Path(), fs, false, nil)
	}
	// Never attach an old result to a replacement device with the same kernel name.
	if err = pin.Verify(); err != nil {
		return err
	}
	status := "unavailable"
	if supported {
		status = "errors"
	}
	if clean {
		status = "clean"
	}
	if err = saveHealthStatus(root, 0, device, status, reason, s.repairAvailable(fs)); err != nil {
		return err
	}
	_, err = s.run(ctx, []string{"udevadm", "trigger", "--action=change", "/sys/class/block/" + name}, systemops.CommandOptions{})
	return err
}

func cachedDiscovery(root string, device storagequery.DeviceIdentity) bool {
	raw, err := os.ReadFile(filepath.Join(root, filepath.Base(device.Path)+".json"))
	if err != nil {
		return false
	}
	var state healthState
	if json.Unmarshal(raw, &state) != nil || state.Identity != device.DiskSequence+":"+device.DeviceNumber {
		return false
	}
	return state.Status == "clean" || state.Status == "errors" || state.Status == "unavailable"
}

func discoveryTarget(pf *storagequery.Preflight, target string) (string, bool, error) {
	row := pf.Inventory.Rows[target]
	if row == nil {
		return "", false, reject("Device disconnected")
	}
	parent := pf.Inventory.Rows[text(row, "parent")]
	transport := text(row, "tran")
	if transport == "" {
		transport = text(parent, "tran")
	}
	fs := text(row, "fstype")
	if transport != "usb" || checkers[fs] == "" && fs != "ntfs" && fs != "ntfs3" {
		return "", false, nil
	}
	if err := pf.Protected(target, false); err != nil {
		return "", false, err
	}
	for _, path := range pf.Inventory.Descendants(target) {
		if points, ok := pf.Inventory.Rows[path]["mountpoints"].([]any); ok {
			for _, point := range points {
				if point != nil && point != "" {
					return "", false, nil
				}
			}
		}
	}
	if err := pf.Unused(target, false); err != nil {
		return "", false, err
	}
	return fs, true, nil
}
