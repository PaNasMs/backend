package systemupdates

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"panasms.local/backend/internal/systemops/folders"
)

// dpkg can invoke postrm purge days after removing the installed binaries. All
// checks are read-only and finish before the shell removes even the first file.
func (s *service) checkRemovalTransactions() error {
	if err := s.noSharingGuard(); err != nil {
		return err
	}
	if err := s.noSharingJournals(); err != nil {
		return err
	}
	for _, path := range []string{"/var/lib/panasms-agent/home-move.json", "/var/lib/panasms-agent/smart/pending.json", "/var/lib/panasms-modules/.transaction", "/etc/panasms/module-sources.pending.json"} {
		if _, err := os.Lstat(s.path(path)); err == nil {
			return fmt.Errorf("recover pending transaction before purge: %s", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	for _, check := range []struct {
		path, field string
		complete    []string
	}{
		{updateRoot + "/state.json", "phase", []string{"checked", "downloaded", "complete", "failed", "rolled-back"}},
		{"/var/lib/panasms-agent/web-access.json", "phase", []string{"ready", "failed"}},
		{"/run/panasms-network/change.json", "status", []string{"confirmed", "rolled-back"}},
		{"/var/lib/panasms-agent/network-wifi/pending.json", "status", []string{"confirmed", "rolled-back"}},
		{"/var/lib/panasms-agent/network-native/pending.json", "status", []string{"confirmed", "rolled-back"}},
		{"/var/lib/panasms-agent/network-sharing/pending.json", "status", []string{"confirmed", "rolled-back"}},
	} {
		item, err := s.snapshot(check.path)
		if err != nil {
			return err
		}
		if !item.Exists {
			continue
		}
		var fields map[string]json.RawMessage
		var value string
		if json.Unmarshal(item.Data, &fields) != nil || json.Unmarshal(fields[check.field], &value) != nil || !slices.Contains(check.complete, value) {
			return fmt.Errorf("recover incomplete transaction before purge: %s", check.path)
		}
	}
	return nil
}

func (s *service) checkPurge(version string) error {
	if err := s.checkPurgeMounts(); err != nil {
		return err
	}
	if err := s.checkRemovalTransactions(); err != nil {
		return err
	}
	entries, err := os.ReadDir(s.path(installerRoot))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	hasSetup := false
	for _, entry := range entries {
		path := installerRoot + "/" + entry.Name()
		switch path {
		case installerRoot + "/smb.conf.before-sharing", installerRoot + "/created-user", installerRoot + "/generated-files", installerRoot + "/hardware.json", compatMarker, activationFiles[0]:
		default:
			return fmt.Errorf("resolve retained installer evidence before purge: %s", path)
		}
		item, err := s.snapshot(path)
		if err != nil {
			return err
		}
		if !item.Exists {
			return fmt.Errorf("installer evidence changed during purge: %s", path)
		}
		if entry.Name() == "smb.conf.before-sharing" {
			// prerm restores the Samba administrator's original file only when
			// PaNasMs still owns the live configuration. Preserve a unique copy.
			live, err := s.snapshot("/etc/samba/smb.conf")
			if err != nil {
				return err
			}
			if !live.Exists || !bytes.Equal(live.Data, item.Data) {
				return reject("Preserve and reconcile the original Samba configuration before purge")
			}
		}
		if entry.Name() == "created-user" {
			if len(item.Data) != 0 {
				return reject("Invalid installer account record")
			}
		} else {
			hasSetup = true
		}
	}
	for _, path := range sharingFiles {
		if _, err := os.Lstat(s.path(path)); err == nil {
			hasSetup = true
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if !hasSetup {
		return nil
	}
	marker, err := s.verifyMarker(version, true)
	if err != nil {
		return err
	}
	if !marker.Native {
		return reject("Recover incomplete sharing setup before purge")
	}
	item, err := s.snapshot(activationFiles[0])
	if err != nil {
		return err
	}
	var receipt activationReceipt
	if !item.Exists || item.Mode != 0600 || decodePackageMetadata(item.Data, &receipt) != nil || receipt.Schema != 1 || receipt.Version != version || !transactionID.MatchString(receipt.Nonce) || !validActivationSource(receipt.Source) {
		return fmt.Errorf("recover invalid sharing activation before purge: %s", filepath.Base(activationFiles[0]))
	}
	return nil
}

// List only registered module payloads. Extra top-level entries and publisher
// hold receipts stay in place, including after a partially completed purge.
func (s *service) purgeModuleIDs() ([]string, error) {
	registry, err := s.modules()
	if err != nil {
		return nil, err
	}
	ids := slices.Sorted(maps.Keys(registry))
	for _, id := range ids {
		if !moduleID.MatchString(id) {
			return nil, reject("Invalid module identifier in registry")
		}
	}
	return ids, nil
}

func (s *service) checkPurgeMounts() error {
	rows, err := folders.ReadMounts()
	if err != nil {
		return err
	}
	for _, root := range []string{updateRoot, "/var/lib/panasms-agent/module-uploads", "/var/lib/panasms-modules"} {
		path := s.path(root)
		for _, row := range rows {
			if row.Target == path || strings.HasPrefix(row.Target, path+"/") {
				return fmt.Errorf("unmount %s before purge", row.Target)
			}
		}
	}
	return nil
}
