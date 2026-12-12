package systemupdates

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUnpackedGO15Rollback(t *testing.T) {
	const old = "0.2.39"
	const candidate = "0.2.40"
	ctx := context.Background()
	if prefix := os.Getenv("PANASMS_TEST_UNPACKED_ROOT"); prefix != "" {
		s := defaults()
		s.prefix, s.owner = prefix, os.Geteuid()
		s.run = func(_ context.Context, args []string, _ commandOptions) ([]byte, error) {
			if args[0] != "dpkg-query" {
				t.Fatalf("unexpected command: %v", args)
			}
			return []byte("unpacked " + candidate), nil
		}
		if err := s.stageUnpackedRollback(ctx); err != nil {
			t.Fatal(err)
		}
		return
	}
	s := fixture(t)
	id := strings.Repeat("a", 32)
	t.Setenv("PANASMS_UPDATE_TRANSACTION", id)
	t.Setenv("PANASMS_MAINTENANCE", "1")
	put(t, s, hookPath, []byte("unpacked executable"))
	put(t, s, sharingFiles[0], []byte(`{"shares":[]}`))
	files, err := s.capture(sharingFiles)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := s.capture(activationFiles)
	if err != nil {
		t.Fatal(err)
	}
	folder := s.path(updateRoot + "/backups/" + id)
	makeArchive(t, s, folder, map[string][]byte{"etc/panasms/sharing.json": files[sharingFiles[0]].Data})
	digest, err := s.savePair(folder, files, activation)
	if err != nil {
		t.Fatal(err)
	}
	b := backupState{Folder: folder, Complete: true, PairHash: digest, Packages: []string{filepath.Join(folder, "core.deb")}, Version: old, ToVersion: candidate}
	save(t, s, "backup.json", b)
	save(t, s, "state.json", state{ID: id, Phase: "installing"})
	marker := packageMarker{Schema: 1, Version: old, Native: true, Files: map[string]string{}}
	for _, path := range evidencePaths(false) {
		marker.Files[path] = strings.Repeat("a", 64)
	}
	if err := s.putJSON(compatMarker, marker); err != nil {
		t.Fatal(err)
	}
	active := true
	if err := s.putJSON(packageState, transition{1, old, candidate, &active}); err != nil {
		t.Fatal(err)
	}
	ticket := activationTicket{Schema: 1, Target: candidate, Nonce: strings.Repeat("f", 32), Source: activationSource{Schema: 1, Version: old, Paired: 1, Native: true}, Files: files}
	if err := s.putJSON(activationFiles[1], ticket); err != nil {
		t.Fatal(err)
	}
	run := func(ok bool) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestUnpackedGO15Rollback$")
		cmd.Env = append(os.Environ(), "PANASMS_TEST_UNPACKED_ROOT="+s.prefix)
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok {
			t.Fatalf("stage unpacked rollback: %v: %s", err, out)
		}
	}
	// A forged environment cannot impersonate the retained updater's lock.
	put(t, s, "/run/lock/panasms-maintenance.lock", nil)
	run(false)
	lock, err := s.openFile(s.path("/run/lock/panasms-maintenance.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PANASMS_UPDATE_TRANSACTION", strings.Repeat("b", 32))
	run(false)
	if _, err := os.Lstat(s.path(legacyHelper)); !os.IsNotExist(err) {
		t.Fatal("unbound caller staged bridge")
	}
	t.Setenv("PANASMS_UPDATE_TRANSACTION", id)
	run(true)
	run(true) // crash after bridge publication but before guard preparation
	item, err := s.snapshot(legacyHelper)
	if err != nil || string(item.Data) != downgradeBridge {
		t.Fatal("bridge not staged", err)
	}
	current, err := s.capture(activationFiles)
	if err != nil {
		t.Fatal(err)
	}
	g := restoreGuard{1, id, "prepared", digest, files, files, []string{"panasms-sharing.timer"}, activation, current}
	if err := s.saveGuard(g); err != nil {
		t.Fatal(err)
	}
	save(t, s, "state.json", state{ID: id, Phase: "rolling-back"})
	for i := 0; i < 2; i++ {
		if err := s.finishRollbackPreinst(ctx, old); err != nil {
			t.Fatal(err)
		}
		record, ok, err := s.transitionRecord()
		if err != nil || !ok || record.Source != candidate || record.Target != old || !*record.Active {
			t.Fatal("lost reverse package transition", record, err)
		}
	}
	if err := s.putJSON(packageState, transition{1, "unrelated", old, &active}); err != nil {
		t.Fatal(err)
	}
	if err := s.finishRollbackPreinst(ctx, old); err == nil {
		t.Fatal("accepted unrelated transition source")
	}
}
