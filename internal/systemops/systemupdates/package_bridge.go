package systemupdates

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

// Old package preinst invokes this fixed pathname through its interpreter before
// dpkg can unpack its code. Delegate only the two pre-unpack operations it needs.
const downgradeBridge = "import os, sys\nif len(sys.argv) != 3 or sys.argv[1] not in ('prepare-activation', 'rollback-install'):\n    raise SystemExit('Unsupported package transition')\nos.execv('/usr/lib/panasms/panasms-package-hook', ['panasms-package-hook', *sys.argv[1:]])\n"

func (s *service) addDowngradeBridge(ctx context.Context, target string) error {
	if e := s.requireMaintenance(); e != nil {
		return e
	}
	ver, e := s.pkgVersion(ctx, false)
	if e != nil {
		return e
	}
	older, e := s.greater(ctx, ver, target)
	if e != nil || !older {
		return e
	}
	// Only the configured native package may publish the bridge.
	if _, e = s.verifyMarker(ver, false); e != nil {
		// A rollback may be restoring a version whose postinst never completed.
		if _, re := s.rollbackInstall(ctx, target, ver); re != nil {
			return e
		}
	}
	return s.stageDowngradeBridge()
}

func (s *service) stageDowngradeBridge() error {
	st, e := s.snapshot(legacyHelper)
	if e != nil {
		return e
	}
	if st.Exists {
		if string(st.Data) == downgradeBridge {
			return nil
		}
		return reject("Existing sharing compatibility entry point requires recovery")
	}
	// The package's historical library directory is traversable by its users.
	dir := filepath.Dir(s.path(legacyHelper))
	if err := s.parents(dir); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0755); err != nil && !os.IsExist(err) {
		return err
	}
	return s.writeFile(s.path(legacyHelper), []byte(downgradeBridge), 0644)
}
func (s *service) clearDowngradeBridge() error {
	st, e := s.snapshot(legacyHelper)
	if e != nil || !st.Exists {
		return e
	}
	if string(st.Data) != downgradeBridge {
		return reject("Unrecognized sharing compatibility entry point")
	}
	if e = s.removeRecord(legacyHelper); e != nil {
		return e
	}
	// Other operator or transitional files may still own this directory.
	_ = os.Remove(s.path("/usr/lib/panasms/management"))
	return nil
}

// StageUnpackedRollback is called only after the installed sharing helper has
// validated the retained updater's rollback-check --source request.
func StageUnpackedRollback(ctx context.Context) error {
	return defaults().stageUnpackedRollback(ctx)
}

func (s *service) stageUnpackedRollback(ctx context.Context) error {
	id := os.Getenv("PANASMS_UPDATE_TRANSACTION")
	if id == "" {
		return nil
	}
	raw, err := s.run(ctx, []string{"dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", core}, commandOptions{})
	if err != nil {
		return err
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return reject("Invalid package status during rollback")
	}
	if fields[0] != "unpacked" {
		return nil
	} // Configured packages run prerm.
	if err := s.requireMaintenance(); err != nil {
		return err
	}
	var b backupState
	var v state
	if err := s.read("backup.json", &b); err != nil {
		return err
	}
	if err := s.read("state.json", &v); err != nil {
		return err
	}
	if !transactionID.MatchString(id) || v.ID != id || !slices.Contains([]string{"installing", "verifying", "rolling-back", "recovery-required"}, v.Phase) || !b.Complete || b.Version == "" || b.ToVersion != fields[1] {
		return reject("Unpacked package does not match the retained rollback")
	}
	m, err := s.verifyMarker(b.Version, true)
	if err != nil {
		return err
	}
	if _, legacy := m.Files[legacyHelper]; !legacy {
		return nil
	}
	prior, ok, err := s.transitionRecord()
	if err != nil {
		return err
	}
	if !ok || prior.Source != b.Version || prior.Target != b.ToVersion {
		return reject("Invalid unpacked sharing package transition")
	}
	pair, err := s.loadPair(b)
	if err != nil {
		return err
	}
	ticket, err := s.snapshot(activationFiles[1])
	if err != nil {
		return err
	}
	var t activationTicket
	if !ticket.Exists || ticket.Mode != 0600 || decodePackageMetadata(ticket.Data, &t) != nil || t.Schema != 1 || !transactionID.MatchString(t.Nonce) || t.Target != b.ToVersion || t.Source.Version != b.Version || !validActivationSource(t.Source) || !reflect.DeepEqual(t.Files, pair.Files) || reflect.DeepEqual(ticket, pair.Activation[activationFiles[1]]) {
		return reject("Unpacked package activation does not match the retained rollback")
	}
	// A fresh activation ticket differs from the paired backup. Both GO15
	// workers therefore call this witness before preparing their first guard.
	// Publishing the bridge here also covers a retry which reuses that guard.
	return s.stageDowngradeBridge()
}

func (s *service) finishRollbackPreinst(ctx context.Context, target string) error {
	g, err := s.rollbackInstall(ctx, target, "")
	if err != nil {
		return err
	}
	prior, ok, err := s.transitionRecord()
	if err != nil || !ok {
		return err
	}
	var b backupState
	if err := s.read("backup.json", &b); err != nil {
		return err
	}
	if prior.Source == b.ToVersion && prior.Target == target {
		return nil
	}
	if prior.Source != target || prior.Target != b.ToVersion {
		return reject("Unrelated sharing package transition during rollback")
	}
	// dpkg skips the unpacked candidate's prerm. Reverse its forward record
	// before the previous postinst consumes it and resumes the rollback.
	active := slices.Contains(g.ResumeUnits, "panasms-sharing.timer")
	return s.putJSON(packageState, transition{1, b.ToVersion, target, &active})
}
