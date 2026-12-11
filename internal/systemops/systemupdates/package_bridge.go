package systemupdates

import (
	"context"
	"os"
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
