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

const purgeProgressPath = installerRoot + "/purge-in-progress-v1.json"

type purgeProgress struct {
	Schema  int               `json:"schema"`
	Version string            `json:"version"`
	Files   map[string]string `json:"files"`
}

// Record fingerprints, including ownership and mode, for the validated setup.
// Missing entries can only disappear during cleanup; new or altered entries
// must be reconciled before resuming the purge.
func (s *service) purgeEvidence() (map[string]string, error) {
	paths := []string{compatMarker, activationFiles[0], installerRoot + "/smb.conf.before-sharing", installerRoot + "/generated-files", installerRoot + "/hardware.json", installerRoot + "/created-user", "/var/lib/panasms-modules/registry.json"}
	files := make(map[string]string, len(paths)+len(sharingFiles))
	for _, path := range append(paths, sharingFiles...) {
		item, err := s.snapshot(path)
		if err != nil {
			return nil, err
		}
		files[path] = ""
		if item.Exists {
			raw, err := json.Marshal(item)
			if err != nil {
				return nil, err
			}
			files[path] = hash(raw)
		}
	}
	return files, nil
}

func (s *service) readPurgeProgress(version string) (*purgeProgress, error) {
	item, err := s.snapshot(purgeProgressPath)
	if err != nil || !item.Exists {
		return nil, err
	}
	var record purgeProgress
	if item.Mode != 0600 || decodePackageMetadata(item.Data, &record) != nil || record.Schema != 1 || record.Version != version || !digestPattern.MatchString(record.Files[compatMarker]) || !digestPattern.MatchString(record.Files[activationFiles[0]]) {
		return nil, reject("Invalid or unrelated purge progress record")
	}
	return &record, nil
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
		case purgeProgressPath:
			continue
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
	record, err := s.readPurgeProgress(version)
	if err != nil {
		return err
	}
	if record != nil {
		current, err := s.purgeEvidence()
		if err != nil {
			return err
		}
		if len(record.Files) != len(current) {
			return reject("Invalid purge progress evidence")
		}
		for path, now := range current {
			was, ok := record.Files[path]
			if !ok || was != "" && !digestPattern.MatchString(was) || now != "" && now != was {
				return fmt.Errorf("evidence changed during purge: %s", path)
			}
		}
		return nil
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
	files, err := s.purgeEvidence()
	if err != nil {
		return err
	}
	return s.putJSON(purgeProgressPath, purgeProgress{1, version, files})
}

func (s *service) finishPurge(version string) error {
	record, err := s.readPurgeProgress(version)
	if err != nil || record == nil {
		return err
	}
	if err := s.checkPurge(version); err != nil {
		return err
	}
	for _, path := range []string{compatMarker, activationFiles[0], installerRoot + "/smb.conf.before-sharing", installerRoot + "/generated-files", installerRoot + "/hardware.json", sharingFiles[0], "/var/lib/panasms-modules/registry.json"} {
		if _, err := os.Lstat(s.path(path)); err == nil {
			return fmt.Errorf("purge has not removed %s", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	// Flush removal of the evidence before dropping the retry authorization,
	// including when /etc/panasms and the modules directory were removed.
	for _, path := range []string{"/etc/panasms", "/etc", "/var/lib/panasms-modules", "/var/lib", installerRoot} {
		if err := syncDir(s.path(path)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return s.removeRecord(purgeProgressPath)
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
