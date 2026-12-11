package systemupdates

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func retryFixture(t *testing.T) *service {
	t.Helper()
	s := fixture(t)
	put(t, s, binaryPath, []byte("original worker"))
	digest, e := s.stage()
	if e != nil {
		t.Fatal(e)
	}
	save(t, s, "state.json", state{ID: strings.Repeat("d", 32), Runtime: runtimeVersion, Worker: digest, Phase: "recovery-required", Operation: "install", Error: "original failure"})
	save(t, s, "active-units.json", []string{"panasms-core.service"})
	return s
}
func TestFailedRetryLaunchKeepsRecoveryRequired(t *testing.T) {
	s := retryFixture(t)
	before := readState(t, s)
	base := s.run
	s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
		if args[0] == "systemctl" {
			return nil, errors.New("launch failed")
		}
		return base(ctx, args, o)
	}
	if e := s.queue(context.Background(), "system.update.rollback", "0.2.39"); e == nil {
		t.Fatal("launch failure lost")
	}
	after := readState(t, s)
	if after.Phase != "recovery-required" || after.ID != before.ID || after.Worker != before.Worker || !strings.Contains(after.Error, "launch failed") {
		t.Fatal(after)
	}
	var units []string
	s.read("active-units.json", &units)
	if !reflect.DeepEqual(units, []string{"panasms-core.service"}) {
		t.Fatal(units)
	}
	if _, e := s.plan(context.Background(), "system.update.check", map[string]any{}); e == nil {
		t.Fatal("unresolved recovery allowed a new check")
	}
}
func TestRetryPreflightFailureNeverResumesServices(t *testing.T) {
	s := retryFixture(t)
	v := readState(t, s)
	v.Phase = "queued"
	v.Operation = "rollback"
	v.Retry = true
	save(t, s, "state.json", v)
	s.freeSpace = func(string) (uint64, error) { return 0, nil }
	if e := s.work(context.Background()); e == nil {
		t.Fatal("preflight should fail")
	}
	if readState(t, s).Phase != "recovery-required" {
		t.Fatal(readState(t, s))
	}
	var units []string
	s.read("active-units.json", &units)
	if len(units) != 1 {
		t.Fatal("resume list lost")
	}
}
func TestInterruptedQueuedRetryNeverResumesServices(t *testing.T) {
	for _, boot := range []bool{false, true} {
		s := retryFixture(t)
		v := readState(t, s)
		v.Phase = "queued"
		v.Operation = "rollback"
		v.Retry = true
		save(t, s, "state.json", v)
		if e := s.recover(context.Background(), boot, false); e != nil {
			t.Fatal(e)
		}
		if readState(t, s).Phase != "recovery-required" {
			t.Fatal(readState(t, s))
		}
		var units []string
		s.read("active-units.json", &units)
		if len(units) != 1 {
			t.Fatal("resume list lost")
		}
	}
}
func TestCommittedRollbackSurvivesPublicationFailure(t *testing.T) {
	s := fixture(t)
	save(t, s, "state.json", state{Runtime: runtimeVersion, Phase: "rolling-back"})
	save(t, s, "backup.json", backupState{Complete: true})
	s.run = func(context.Context, []string, commandOptions) ([]byte, error) {
		return nil, errors.New("package query temporarily unavailable")
	}
	e := s.finish(context.Background(), "rolled-back", nil)
	var committed *finalizedError
	if !errors.As(e, &committed) {
		t.Fatalf("outcome not distinguished: %v", e)
	}
	if readState(t, s).Phase != "rolled-back" {
		t.Fatal(readState(t, s))
	}
	var b backupState
	s.read("backup.json", &b)
	if b.Complete {
		t.Fatal("backup not consumed")
	}
}
func TestMalformedSignedCandidateKeepsUsableCache(t *testing.T) {
	s := fixture(t)
	c := catalogFixture(t, s)
	before, e := s.readFile(s.path(updateRoot+"/catalog.json"), 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	c.Releases = []json.RawMessage{json.RawMessage(`{"version":"0.2.40","packages":[]}`)}
	raw, _ := json.Marshal(c)
	s.fetch = func(_ context.Context, url string, _ int64) ([]byte, error) {
		if strings.HasSuffix(url, ".asc") {
			return []byte("signature"), nil
		}
		return raw, nil
	}
	base := s.run
	s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
		if args[0] == "gpgv" {
			return nil, nil
		}
		return base(ctx, args, o)
	}
	if _, e = s.check(context.Background()); e == nil {
		t.Fatal("malformed candidate accepted")
	}
	after, e := s.readFile(s.path(updateRoot+"/catalog.json"), 1<<20)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("usable cache replaced", e)
	}
	if _, e = s.plan(context.Background(), "system.update.check", map[string]any{}); e == nil {
		t.Fatal("running fixture should remain busy")
	}
	save(t, s, "state.json", state{Phase: "failed"})
	if _, e = s.plan(context.Background(), "system.update.check", map[string]any{}); e != nil {
		t.Fatal("corrected feed cannot be checked", e)
	}
}
func TestInvalidatedApprovalDoesNotBlockReplacementRelease(t *testing.T) {
	s := fixture(t)
	c := catalogFixture(t, s)
	c.Releases = []json.RawMessage{json.RawMessage(strings.TrimSuffix(string(testRelease()), "}") + `,"run":"replacement"}`)}
	raw, _ := json.Marshal(c)
	s.fetch = func(_ context.Context, url string, _ int64) ([]byte, error) {
		if strings.HasSuffix(url, ".asc") {
			return []byte("signature"), nil
		}
		return raw, nil
	}
	base := s.run
	s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
		if args[0] == "gpgv" || args[0] == "systemctl" {
			return nil, nil
		}
		return base(ctx, args, o)
	}
	save(t, s, "state.json", state{ID: strings.Repeat("e", 32), Runtime: runtimeVersion, Operation: "install", Phase: "queued", Version: "0.2.40", Approved: testRelease()})
	if e := s.work(context.Background()); e == nil {
		t.Fatal("changed approval accepted")
	}
	v := readState(t, s)
	if v.Phase != "failed" || !v.ApprovalInvalidated || v.Version != "0.2.40" {
		t.Fatal(v)
	}
	put(t, s, binaryPath, []byte("worker"))
	put(t, s, configPath, []byte(`{"channel":"stable","mode":"download","hour":3}`))
	if e := s.tick(context.Background()); e != nil {
		t.Fatal(e)
	}
	v = readState(t, s)
	if v.Phase != "queued" || v.Operation != "download" || !sameRelease(v.Approved, c.Releases[0]) {
		t.Fatal("replacement release incorrectly suppressed", v)
	}
}
func TestFreeSpaceBoundaryIsDeterministic(t *testing.T) {
	for _, space := range []uint64{1 << 30, (1 << 30) + 1} {
		s := fixture(t)
		put(t, s, "/etc/os-release", []byte("ID=debian\nVERSION_ID=13\n"))
		s.freeSpace = func(string) (uint64, error) { return space, nil }
		e := s.preflight(context.Background(), "0.2.40", true)
		if (e != nil) != (space == 1<<30) {
			t.Fatalf("space=%d err=%v", space, e)
		}
	}
}
func TestCommandDeadlineBoundsDescendantPipes(t *testing.T) {
	s := fixture(t)
	start := time.Now()
	_, e := s.command(context.Background(), []string{"sh", "-c", "sleep 10 & wait"}, commandOptions{Timeout: 50 * time.Millisecond})
	if e == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("deadline not enforced: %s %v", time.Since(start), e)
	}
}
func TestSnapshotOwnershipPublishedAtomically(t *testing.T) {
	s := fixture(t)
	path := sharingFiles[1]
	put(t, s, path, []byte("witness"))
	group := os.Getgid()
	if os.Geteuid() == 0 {
		group = 1234
	}
	source := fileSnapshot{Exists: true, Data: []byte("source"), Mode: 0640, UID: uint32(os.Getuid()), GID: uint32(group)}
	if e := s.restoreSnapshot(path, source); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(s.path(path))
	if e != nil {
		t.Fatal(e)
	}
	if st.Mode().Perm() != 0640 || st.Sys().(*syscall.Stat_t).Gid != uint32(group) {
		t.Fatal("source ownership not restored")
	}
	if os.Geteuid() != 0 {
		source.UID++
		source.Data = []byte("unpublishable")
		if e = s.restoreSnapshot(path, source); e == nil {
			t.Fatal("ownership change unexpectedly permitted")
		}
		raw, e := s.readFile(s.path(path), 1024)
		if e != nil || string(raw) != "source" {
			t.Fatal("incomplete source published", string(raw), e)
		}
	}
}

func TestBootstrapNormalizesLegacyModesWithoutReplacingInodes(t *testing.T) {
	s := fixture(t)
	put(t, s, binaryPath, []byte("native worker"))
	put(t, s, updateRoot+"/worker/system_updates.py", []byte("retained owner"))
	put(t, s, updateRoot+"/lock", nil)
	worker := s.path(updateRoot + "/worker")
	lock := s.path(updateRoot + "/lock")
	if e := os.Chmod(worker, 0770); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(lock, 0660); e != nil {
		t.Fatal(e)
	}
	before, _ := os.Stat(lock)
	if e := s.bootstrap(); e != nil {
		t.Fatal(e)
	}
	after, _ := os.Stat(lock)
	directory, _ := os.Stat(worker)
	if !os.SameFile(before, after) || after.Mode().Perm() != 0600 || directory.Mode().Perm() != 0700 {
		t.Fatal("legacy lock replaced or modes unsafe")
	}
	f, e := s.locked(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	raw, e := os.ReadFile(worker + "/system_updates.py")
	if e != nil || string(raw) != "retained owner" {
		t.Fatal("legacy owner changed", e)
	}
}
func TestCommandKeepsDiagnosticsOutOfParsedOutput(t *testing.T) {
	s := fixture(t)
	out, e := s.command(context.Background(), []string{"sh", "-c", "printf '{\"ok\":true}'; printf 'diagnostic' >&2"}, commandOptions{})
	if e != nil || string(out) != `{"ok":true}` {
		t.Fatal(string(out), e)
	}
	_, e = s.command(context.Background(), []string{"sh", "-c", "printf 'failure detail' >&2; exit 1"}, commandOptions{})
	if e == nil || !strings.Contains(e.Error(), "failure detail") {
		t.Fatal(e)
	}
}
func TestDownloadDeadlineAllowsProgressButRejectsStall(t *testing.T) {
	reader, writer := net.Pipe()
	defer reader.Close()
	defer writer.Close()
	connection := downloadConnection{reader, 200 * time.Millisecond}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 4; i++ {
			time.Sleep(80 * time.Millisecond)
			if _, e := writer.Write([]byte("x")); e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	started := time.Now()
	for i := 0; i < 4; i++ {
		if _, e := connection.Read(make([]byte, 1)); e != nil {
			t.Fatal(e)
		}
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if time.Since(started) < connection.idle {
		t.Fatal("fixture did not exceed total timeout")
	}
	if _, e := connection.Read(make([]byte, 1)); e == nil {
		t.Fatal("stalled read was not bounded")
	}
}
