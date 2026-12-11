package localmounts

import (
	"encoding/json"
	"os"
	"panasms.local/backend/internal/systemops/storagequery"
	"path/filepath"
	"testing"
)

func TestDiscoveryOnlyChecksUnusedUSBFilesystems(t *testing.T) {
	for _, kind := range []string{"usb", "mounted", "protected", "holder", "nonusb", "unsupported", "gone"} {
		t.Run(kind, func(t *testing.T) {
			row := map[string]any{"path": "/dev/sda1", "kname": "sda1", "type": "part", "fstype": "vfat", "parent": "/dev/sda", "mountpoints": []any{}}
			parent := map[string]any{"tran": "usb", "path": "/dev/sda", "kname": "sda", "type": "disk"}
			inv := &storagequery.Inventory{Rows: map[string]map[string]any{"/dev/sda1": row, "/dev/sda": parent}, Parents: map[string]map[string]bool{"/dev/sda1": {"/dev/sda": true}}}
			pf := &storagequery.Preflight{Inventory: inv, System: map[string]bool{}, Carriers: map[string]bool{}, Holders: func(string) ([]string, error) {
				if kind == "holder" {
					return []string{"md0"}, nil
				}
				return nil, nil
			}}
			switch kind {
			case "mounted":
				row["mountpoints"] = []any{"/mnt/usb"}
			case "protected":
				pf.System["/dev/sda1"] = true
			case "nonusb":
				parent["tran"] = "sata"
			case "unsupported":
				row["fstype"] = "btrfs"
			case "gone":
				delete(inv.Rows, "/dev/sda1")
			}
			_, eligible, err := discoveryTarget(pf, "/dev/sda1")
			if eligible != (kind == "usb") || (err != nil) != (kind == "protected" || kind == "holder" || kind == "gone") {
				t.Fatalf("eligible %v err %v", eligible, err)
			}
		})
	}
}
func TestDiscoveryCacheAcceptsOldIdentityAndRetriesInterruptedCheck(t *testing.T) {
	root := t.TempDir()
	d := storagequery.DeviceIdentity{Path: "/dev/sda1", DeviceNumber: "8:1", DiskSequence: "41"}
	for _, status := range []string{"clean", "errors", "unavailable", "checking"} {
		raw, _ := json.Marshal(healthState{Identity: "41:8:1", Status: status})
		if err := os.WriteFile(filepath.Join(root, "sda1.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if cachedDiscovery(root, d) != (status != "checking") {
			t.Fatal(status)
		}
		replaced := d
		replaced.DiskSequence = "42"
		if cachedDiscovery(root, replaced) {
			t.Fatal("accepted old result for replacement disk")
		}
	}
}
