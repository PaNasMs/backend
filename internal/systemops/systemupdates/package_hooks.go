package systemupdates

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"panasms.local/backend/internal/systemops/modulelifecycle"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

const hookPath = "/usr/lib/panasms/panasms-package-hook"
const installerRoot = "/var/lib/panasms-installer"
const compatMarker = installerRoot + "/sharing-compat-v1.json"
const installMarker = installerRoot + "/sharing-package-install"
const packageState = installerRoot + "/sharing-package-state.json"
const legacyHelper = "/usr/lib/panasms/management/sharing_compat.py"

var unitEvidence = []string{"/usr/lib/systemd/system/panasms-agent.service", "/usr/lib/systemd/system/panasms-sharing.service", "/usr/lib/systemd/system/smbd.service.d/panasms-sharing-restore.conf", "/usr/lib/systemd/system/nfs-server.service.d/panasms-sharing-restore.conf", "/var/lib/dpkg/info/panasms-prototype.preinst", "/var/lib/dpkg/info/panasms-prototype.postinst", "/var/lib/dpkg/info/panasms-prototype.prerm"}

func evidencePaths(native bool) []string {
	paths := slices.Clone(unitEvidence)
	if native {
		return append(paths, hookPath, "/usr/lib/panasms/panasms-system-helper", binaryPath)
	}
	return append(paths, legacyHelper, "/usr/lib/panasms/management/system_updates.py", "/usr/lib/panasms/management/sharing.py", "/usr/lib/panasms/management/host.py")
}

type packageMarker struct {
	Schema  int               `json:"schema"`
	Version string            `json:"packageVersion"`
	Files   map[string]string `json:"files"`
	Native  bool              `json:"native,omitempty"`
}
type transition struct {
	Schema int    `json:"schema"`
	Source string `json:"sourceVersion"`
	Target string `json:"targetVersion"`
	Active *bool  `json:"timerActive"`
}
type activationSource struct {
	Fresh     bool   `json:"fresh,omitempty"`
	Schema    int    `json:"schema,omitempty"`
	Version   string `json:"packageVersion,omitempty"`
	Paired    int    `json:"pairedRestore,omitempty"`
	Native    bool   `json:"native,omitempty"`
	Reinstall bool   `json:"reinstall,omitempty"`
}
type activationTicket struct {
	Schema     int              `json:"schema"`
	Target     string           `json:"targetVersion"`
	Nonce      string           `json:"nonce"`
	Source     activationSource `json:"source"`
	Files      fileSet          `json:"files"`
	Previous   json.RawMessage  `json:"previous,omitempty"`
	Activation fileSet          `json:"sourceActivation,omitempty"`
}
type activationReceipt struct {
	Schema  int              `json:"schema"`
	Version string           `json:"packageVersion"`
	Nonce   string           `json:"nonce"`
	Source  activationSource `json:"source"`
}

func validActivationSource(src activationSource) bool {
	if src.Fresh {
		return src == (activationSource{Fresh: true})
	}
	return src.Schema == 1 && src.Version != "" && src.Paired == 1
}
func decodePackageMetadata(raw []byte, target any) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if fields == nil {
		return reject("Invalid package metadata")
	}
	for _, v := range fields {
		if string(v) == "null" {
			return reject("Invalid null package metadata value")
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}
func (s *service) putJSON(path string, v any) error {
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return s.writeFile(s.path(path), raw, 0600)
}
func (s *service) removeRecord(path string) error {
	p := s.path(path)
	if e := s.parents(p); e != nil {
		return e
	}
	if e := os.Remove(p); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	return syncDir(filepath.Dir(p))
}
func (s *service) pkgVersion(ctx context.Context, configuring bool) (string, error) {
	raw, e := s.run(ctx, []string{"dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", core}, commandOptions{})
	if e != nil {
		return "", e
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 2 && (fields[0] == "installed" || configuring && (fields[0] == "unpacked" || fields[0] == "half-configured") || !configuring && os.Getenv("PANASMS_MAINTENANCE") == "1" && (fields[0] == "half-installed" || fields[0] == "half-configured")) {
		return fields[1], nil
	}
	return "", reject("The sharing compatibility preparation package is not configured")
}
func (s *service) attest(native bool) (map[string]string, error) {
	files := map[string]string{}
	for _, p := range evidencePaths(native) {
		h, e := s.fileHash(s.path(p))
		if e != nil {
			return nil, e
		}
		files[p] = h
	}
	return files, nil
}
func (s *service) verifyMarker(version string, removed bool) (packageMarker, error) {
	var m packageMarker
	item, e := s.snapshot(compatMarker)
	if e != nil {
		return m, e
	}
	if !item.Exists || item.Mode != 0600 {
		return m, reject("Sharing compatibility preparation is not verified")
	}
	if e = decodePackageMetadata(item.Data, &m); e != nil {
		return m, e
	}
	_, native := m.Files[hookPath]
	paths := evidencePaths(native)
	if m.Schema != 1 || native && !m.Native || m.Version != version || len(m.Files) != len(paths) {
		return m, reject("Sharing compatibility preparation is not verified")
	}
	for _, p := range paths {
		if !digestPattern.MatchString(m.Files[p]) {
			return m, reject("Invalid sharing compatibility file digest")
		}
	}
	if !removed {
		files, e := s.attest(native)
		if e != nil {
			return m, e
		}
		if !reflect.DeepEqual(files, m.Files) {
			return m, reject("Sharing compatibility preparation changed")
		}
	}
	return m, nil
}
func (s *service) configureHook(ctx context.Context) error {
	if e := s.noSharingJournals(); e != nil {
		return e
	}
	ver, e := s.pkgVersion(ctx, true)
	if e != nil {
		return e
	}
	files, e := s.attest(true)
	if e != nil {
		return e
	}
	if e = s.cleanRetiredBytecode(false); e != nil {
		return e
	}
	if e = s.putJSON(compatMarker, packageMarker{1, ver, files, true}); e != nil {
		return e
	}
	mode, e := s.snapshot(installMarker)
	if e != nil {
		return e
	}
	if mode.Exists {
		if string(mode.Data) != "install\n" {
			return reject("Invalid sharing install marker")
		}
		return s.removeRecord(installMarker)
	}
	return nil
}
func (s *service) rollbackInstall(ctx context.Context, target, source string) (restoreGuard, error) {
	var g restoreGuard
	var b backupState
	var v state
	if e := s.readPath(sharingGuard, &g); e != nil {
		return g, e
	}
	if e := s.read("backup.json", &b); e != nil {
		return g, e
	}
	if e := s.read("state.json", &v); e != nil {
		return g, e
	}
	if g.Schema != 1 || g.Phase != "prepared" || !transactionID.MatchString(g.Transaction) || g.Transaction != os.Getenv("PANASMS_UPDATE_TRANSACTION") || g.Transaction != v.ID || v.Phase != "rolling-back" || !b.Complete || b.Version != target || (source != "" && b.ToVersion != source) || b.PairHash != g.SourceHash || g.ResumeUnits == nil {
		return g, reject("The reverse package transition is not bound to the active rollback")
	}
	p, e := s.loadPair(b)
	if e != nil {
		return g, e
	}
	if !reflectPairSource(g, p) {
		return g, reject("Mismatched sharing rollback evidence")
	}
	if e = s.validateSet(g.Witness, sharingFiles); e != nil {
		return g, e
	}
	if e = s.validateSet(g.WitnessActivation, activationFiles); e != nil {
		return g, e
	}
	unlock, e := s.sharingLocked(ctx)
	if e != nil {
		return g, e
	}
	defer unlock()
	return g, s.validateRestore(g, false)
}
func (s *service) transitionRecord() (transition, bool, error) {
	var v transition
	st, e := s.snapshot(packageState)
	if e != nil || !st.Exists {
		return v, false, e
	}
	if e = json.Unmarshal(st.Data, &v); e != nil {
		return v, false, e
	}
	if v.Schema != 1 || v.Source == "" || v.Target == "" || v.Active == nil {
		return v, false, reject("Invalid sharing package service state")
	}
	return v, true, nil
}
func (s *service) stopForPackage(ctx context.Context, target string) error {
	source, e := s.pkgVersion(ctx, false)
	if e != nil {
		return e
	}
	prev, exists, e := s.transitionRecord()
	if e != nil {
		return e
	}
	var active bool
	if exists {
		if prev.Source == source && prev.Target == target {
			return nil
		}
		if prev.Source != target || prev.Target != source {
			return reject("Another sharing package transition requires recovery")
		}
		g, e := s.rollbackInstall(ctx, target, source)
		if e != nil {
			return e
		}
		active = slices.Contains(g.ResumeUnits, "panasms-sharing.timer")
	} else {
		active, e = s.active(ctx, "panasms-sharing.timer")
		if e != nil {
			return e
		}
	}
	return s.putJSON(packageState, transition{1, source, target, &active})
}
func (s *service) resumePackage(ctx context.Context, abort bool) error {
	prev, exists, e := s.transitionRecord()
	if e != nil || !exists {
		return e
	}
	ver, e := s.pkgVersion(ctx, true)
	if e != nil {
		return e
	}
	want := prev.Target
	if abort {
		want = prev.Source
	}
	if want != ver {
		return nil
	}
	if *prev.Active && os.Getenv("PANASMS_UPDATE_TRANSACTION") == "" {
		_, e = os.Lstat(s.path(sharingGuard))
		if os.IsNotExist(e) {
			_, e = s.run(ctx, []string{"systemctl", "start", "panasms-sharing.timer"}, commandOptions{})
		}
		if e != nil {
			return e
		}
	}
	return s.removeRecord(packageState)
}
func (s *service) removalCheck(ctx context.Context) error {
	var st state
	if e := s.read("state.json", &st); e != nil {
		return e
	}
	if (activePhases[st.Phase] || st.Phase == "recovery-required") && (st.ID == "" || st.ID != os.Getenv("PANASMS_UPDATE_TRANSACTION")) {
		return reject("A PaNasMs update transaction is active")
	}
	var web struct{ Phase string }
	if e := s.readPath("/var/lib/panasms-agent/web-access.json", &web); e != nil {
		return e
	}
	if web.Phase == "scheduled" || web.Phase == "applying" {
		return reject("Wait for the HTTP port change to finish before package changes")
	}
	db, e := s.openDB("/var/lib/panasms-agent/jobs.db")
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	defer db.Close()
	var count int
	if e = db.QueryRowContext(ctx, "SELECT count(*) FROM jobs WHERE status IN ('queued','running')").Scan(&count); e != nil {
		return e
	}
	if count != 0 {
		return reject("PaNasMs has active operations. Wait for completion or cancel queued tasks before package changes.")
	}
	return nil
}
func PackageHook(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 {
		return reject("Package operations require root")
	}
	s := defaults()
	if len(args) == 1 {
		switch args[0] {
		case "resume-check":
			return s.noSharingGuard()
		case "migrate-module-units":
			return modulelifecycle.MigrateNativeUnits()
		case "clear-bridge":
			return s.clearDowngradeBridge()
		case "remove-transactions":
			return s.checkRemovalTransactions()
		case "removal-check":
			return s.removalCheck(ctx)
		case "configure":
			return s.configureHook(ctx)
		case "package-resume", "package-abort":
			return s.resumePackage(ctx, args[0] == "package-abort")
		case "capabilities":
			version, err := s.pkgVersion(ctx, false)
			if err != nil {
				return err
			}
			if _, err = s.verifyMarker(version, false); err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(activationSource{Schema: 1, Version: version, Paired: 1})
		case "target-capabilities":
			v, e := s.pkgVersion(ctx, true)
			if e != nil {
				return e
			}
			if _, e = s.attest(true); e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(activationSource{Schema: 1, Version: v, Paired: 1})
		}
	}
	if len(args) == 2 {
		switch args[0] {
		case "purge-finish":
			if err := s.cleanRetiredBytecode(true); err != nil {
				return err
			}
			return s.finishPurge(args[1])
		case "purge-check":
			ids, err := s.purgeModuleIDs()
			if err != nil {
				return err
			}
			if err := s.checkPurge(args[1]); err != nil {
				return err
			}
			_, err = fmt.Fprintln(os.Stdout, strings.Join(ids, " "))
			return err
		case "downgrade-bridge":
			return s.addDowngradeBridge(ctx, args[1])
		case "prepare-activation":
			return s.prepareHook(ctx, "upgrade", "", args[1])
		case "rollback-install":
			return s.finishRollbackPreinst(ctx, args[1])
		case "package-stop":
			return s.stopForPackage(ctx, args[1])
		}
	}
	if len(args) == 4 && args[0] == "prepare" {
		return s.prepareHook(ctx, args[1], args[2], args[3])
	}
	return fmt.Errorf("unknown package operation")
}
