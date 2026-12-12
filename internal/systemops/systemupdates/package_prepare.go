package systemupdates

import (
	"context"
	"encoding/json"
	"os"
	"panasms.local/backend/internal/maintenance"
	"panasms.local/backend/internal/systemops/modulelifecycle"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

func (s *service) requireMaintenance() error {
	if os.Getenv("PANASMS_MAINTENANCE") != "1" {
		return reject("Package change requires exclusive maintenance")
	}
	fd, e := s.openFile(s.path("/run/lock/panasms-maintenance.lock"))
	if e != nil {
		return e
	}
	defer fd.Close()
	ok, e := maintenance.HoldsExclusiveAncestor(fd, uint32(s.owner))
	if e != nil {
		return e
	}
	if !ok {
		return reject("Package change requires exclusive maintenance")
	}
	return nil
}
func (s *service) prepareHook(ctx context.Context, mode, old, target string) error {
	if mode != "install" && mode != "upgrade" {
		return nil
	}
	if _, err := os.Lstat(s.path(purgeProgressPath)); err == nil {
		return reject("Complete the interrupted package purge before installation")
	} else if !os.IsNotExist(err) {
		return err
	}
	if mode == "upgrade" || old != "" {
		if e := s.requireMaintenance(); e != nil {
			return e
		}
	}
	if _, e := s.run(ctx, []string{"dpkg", "--validate-version", target}, commandOptions{}); e != nil {
		return e
	}
	if e := s.noSharingJournals(); e != nil {
		return e
	}
	if e := modulelifecycle.CheckNativeModules(); e != nil {
		return e
	}
	if e := s.mkdir(s.path(installerRoot)); e != nil {
		return e
	}
	if e := s.clearFinishedLegacyTransition(ctx, old); e != nil {
		return e
	}
	if mode == "install" {
		if e := s.writeFile(s.path(installMarker), []byte("install\n"), 0600); e != nil {
			return e
		}
	} else {
		if e := s.removeRecord(installMarker); e != nil {
			return e
		}
		if _, e := os.Lstat(s.path(sharingGuard)); e == nil {
			_, e = s.rollbackInstall(ctx, target, "")
			return e
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	if e := s.noSharingGuard(); e != nil {
		return e
	}
	if mode == "upgrade" {
		return s.prepareUpgrade(ctx, target)
	}
	if old != "" {
		return s.prepareReinstall(ctx, target, old)
	}
	return s.prepareFresh(target)
}
func (s *service) clearFinishedLegacyTransition(ctx context.Context, old string) error {
	record, ok, e := s.transitionRecord()
	if e != nil || !ok {
		return e
	}
	for _, p := range []string{hookPath, legacyHelper} {
		if _, e = os.Lstat(s.path(p)); e == nil {
			return nil
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	raw, e := s.run(ctx, []string{"dpkg-query", "-L", core}, commandOptions{})
	if e != nil {
		return e
	}
	if slices.Contains(strings.Fields(string(raw)), legacyHelper) || slices.Contains(strings.Fields(string(raw)), hookPath) {
		return reject("Repair the installed sharing compatibility helper before package changes")
	}
	raw, e = s.run(ctx, []string{"dpkg-query", "-W", "-f=${Version}", core}, commandOptions{})
	if e != nil {
		return e
	}
	if old == "" || strings.TrimSpace(string(raw)) != old || record.Target != old {
		return reject("The sharing package transition requires recovery before replacement")
	}
	if e = s.noSharingGuard(); e != nil {
		return e
	}
	return s.removeRecord(packageState)
}
func (s *service) prepareFresh(target string) error {
	entries, e := os.ReadDir(s.path(installerRoot))
	if e != nil {
		return e
	}
	for _, en := range entries {
		if en.Name() == "created-user" {
			record, err := s.snapshot(installerRoot + "/created-user")
			if err != nil {
				return err
			}
			if !record.Exists || len(record.Data) != 0 {
				return reject("Invalid installer service account record")
			}
			continue
		}
		if en.Name() != filepath.Base(installMarker) && en.Name() != filepath.Base(activationFiles[1]) {
			return reject("Previous setup records remain after package removal")
		}
	}
	files, e := s.capture(sharingFiles)
	if e != nil {
		return e
	}
	for _, f := range files {
		if f.Exists {
			return reject("Install the compatibility update before continuing")
		}
	}
	ticket := activationTicket{Schema: 1, Target: target, Source: activationSource{Fresh: true}, Files: files}
	exists, e := s.snapshot(activationFiles[1])
	if e != nil {
		return e
	}
	if exists.Exists {
		var previous activationTicket
		if e = decodePackageMetadata(exists.Data, &previous); e != nil {
			return e
		}
		ticket.Nonce = previous.Nonce
		if exists.Mode != 0600 || !transactionID.MatchString(previous.Nonce) || !reflect.DeepEqual(ticket, previous) {
			return reject("Sharing setup is incomplete")
		}
		return nil
	}
	ticket.Nonce, e = nonce()
	if e != nil {
		return e
	}
	return s.putJSON(activationFiles[1], ticket)
}
func (s *service) prepareUpgrade(ctx context.Context, target string) error {
	current, e := s.pkgVersion(ctx, false)
	if e != nil {
		return e
	}
	m, e := s.verifyMarker(current, false)
	if e != nil {
		return e
	}
	receipt, e := s.snapshot(activationFiles[0])
	if e != nil {
		return e
	}
	var r activationReceipt
	if receipt.Exists {
		if e = json.Unmarshal(receipt.Data, &r); e != nil {
			return e
		}
		if r.Schema != 1 || r.Version == "" {
			return reject("Invalid native sharing receipt")
		}
	}
	native := receipt.Exists && r.Version == current
	if m.Native && !native {
		return reject("Native sharing requires recovery before another package transition")
	}
	source := activationSource{Schema: 1, Version: current, Paired: 1, Native: native}
	var previous json.RawMessage
	var witness struct {
		Schema         int
		Files          fileSet
		JournalsAbsent bool
	}
	if native {
		old, e := s.snapshot(activationFiles[1])
		if e != nil {
			return e
		}
		if old.Exists {
			var t activationTicket
			if e = json.Unmarshal(old.Data, &t); e != nil {
				return e
			}
			if t.Schema != 1 || t.Target != current || t.Nonce != r.Nonce {
				return reject("Native source activation is incomplete")
			}
			t.Previous = nil
			previous, e = json.Marshal(t)
			if e != nil {
				return e
			}
		}
		raw, e := s.run(ctx, []string{s.path("/usr/lib/panasms/panasms-system-helper"), "sharing", "rollback-check"}, commandOptions{})
		if e != nil {
			return e
		}
		if e = json.Unmarshal(raw, &witness); e != nil {
			return e
		}
		if witness.Schema != 1 || !witness.JournalsAbsent {
			return reject("Unsupported native sharing witness")
		}
		if e = s.validateSet(witness.Files, sharingFiles); e != nil {
			return e
		}
	}
	unlock, e := s.sharingLocked(ctx)
	if e != nil {
		return e
	}
	defer unlock()
	if e = s.noSharingGuard(); e != nil {
		return e
	}
	if e = s.noSharingJournals(); e != nil {
		return e
	}
	files, e := s.capture(sharingFiles)
	if e != nil {
		return e
	}
	if native && !reflect.DeepEqual(files, witness.Files) {
		return reject("Sharing changed during native transition preparation")
	}
	id, e := nonce()
	if e != nil {
		return e
	}
	return s.putJSON(activationFiles[1], activationTicket{Schema: 1, Target: target, Nonce: id, Source: source, Files: files, Previous: previous})
}
func (s *service) prepareReinstall(ctx context.Context, target, old string) error {
	raw, e := s.run(ctx, []string{"dpkg-query", "-W", "-f=${db:Status-Status} ${Version} ${Config-Version}", core}, commandOptions{})
	if e != nil {
		return e
	}
	if !slices.Equal(strings.Fields(string(raw)), []string{"half-installed", old, old}) {
		return reject("Install the compatibility update before continuing")
	}
	unlock, e := s.sharingLocked(ctx)
	if e != nil {
		return e
	}
	defer unlock()
	m, e := s.verifyMarker(old, true)
	if e != nil {
		return e
	}
	if e = s.noSharingGuard(); e != nil {
		return e
	}
	if e = s.noSharingJournals(); e != nil {
		return e
	}
	var st state
	if e = s.read("state.json", &st); e != nil {
		return e
	}
	if !slices.Contains([]string{"", "checked", "downloaded", "complete", "failed", "rolled-back"}, st.Phase) {
		return reject("Complete the system update before reinstalling sharing")
	}
	files, e := s.capture(sharingFiles)
	if e != nil {
		return e
	}
	activation, e := s.capture(activationFiles)
	if e != nil {
		return e
	}
	if !files[sharingFiles[0]].Exists || activation[activationFiles[1]].Exists {
		return reject("Sharing setup is incomplete")
	}
	r := activation[activationFiles[0]]
	var receipt activationReceipt
	if r.Exists {
		if e = decodePackageMetadata(r.Data, &receipt); e != nil {
			return e
		}
		if r.Mode != 0600 || receipt.Schema != 1 || !transactionID.MatchString(receipt.Nonce) || receipt.Version == "" || !validActivationSource(receipt.Source) {
			return reject("Invalid native sharing receipt")
		}
	}
	if m.Native != (r.Exists && receipt.Version == old) {
		return reject("Native sharing requires recovery before another package transition")
	}
	id, e := nonce()
	if e != nil {
		return e
	}
	return s.putJSON(activationFiles[1], activationTicket{Schema: 1, Target: target, Nonce: id, Source: activationSource{Schema: 1, Version: old, Paired: 1, Native: m.Native, Reinstall: true}, Files: files, Activation: activation})
}
