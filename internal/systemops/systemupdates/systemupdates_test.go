package systemupdates

import (
	"archive/tar"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func fixture(t *testing.T) *service {
	t.Helper()
	s := defaults()
	s.prefix = t.TempDir()
	s.owner = os.Getuid()
	s.now = func() time.Time { return time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC) }
	s.wait = func(time.Duration) {}
	s.freeSpace = func(string) (uint64, error) { return 2 << 30, nil }
	s.run = func(_ context.Context, args []string, _ commandOptions) ([]byte, error) {
		switch args[0] {
		case "dpkg-query":
			return []byte("installed 0.2.39"), nil
		case "dpkg":
			if len(args) > 1 && args[1] == "--print-architecture" {
				return []byte("amd64"), nil
			}
			return nil, nil
		default:
			t.Fatalf("unexpected command: %v", args)
			return nil, nil
		}
	}
	s.fetch = func(_ context.Context, url string, _ int64) ([]byte, error) {
		t.Fatalf("unexpected download: %s", url)
		return nil, nil
	}
	for _, path := range []string{updateRoot, "/etc/panasms", "/etc/samba", "/etc/exports.d", "/var/lib/panasms-agent", "/var/lib/panasms-installer", "/var/lib/panasms-modules", "/run/panasms-agent", "/run/lock"} {
		if e := s.mkdir(s.path(path)); e != nil {
			t.Fatal(e)
		}
	}
	put(t, s, ownerPath, []byte(runtimeVersion+"\n"))
	return s
}
func put(t *testing.T, s *service, path string, b []byte) {
	t.Helper()
	if e := s.writeFile(s.path(path), b, 0600); e != nil {
		t.Fatal(e)
	}
}
func save(t *testing.T, s *service, name string, v any) {
	t.Helper()
	if e := s.save(name, v); e != nil {
		t.Fatal(e)
	}
}
func readState(t *testing.T, s *service) state {
	t.Helper()
	var v state
	if e := s.read("state.json", &v); e != nil {
		t.Fatal(e)
	}
	return v
}
func testRelease() json.RawMessage {
	return json.RawMessage(`{"version":"0.2.40","rollbackCompatible":true,"requiresReboot":false,"packages":{"amd64":[{"name":"panasms-prototype","file":"core.deb","size":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","url":"https://panasms.github.io/updates/core.deb"}]}}`)
}
func catalogFixture(t *testing.T, s *service) catalog {
	t.Helper()
	c := catalog{1, "stable", "2026-12-11T00:00:00Z", "2026-12-13T00:00:00Z", "2026-12-11T10:00:00Z", []json.RawMessage{testRelease()}}
	save(t, s, "catalog.json", c)
	return c
}

func TestLegacyStateAndSettings(t *testing.T) {
	s := fixture(t)
	put(t, s, updateRoot+"/state.json", []byte(`{"id":"old","phase":"recovery-required","version":null,"error":"interrupted"}`))
	q, e := s.query(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if q.Settings != (settings{"stable", "notify", 3}) || q.Busy || q.State.Version != "" {
		t.Fatalf("query: %+v", q)
	}
	for _, p := range []map[string]any{{"channel": "testing", "mode": "auto", "hour": true}, {"channel": "testing", "mode": "auto", "hour": 3.5}, {"channel": "testing", "mode": "auto", "hour": 24}, {"channel": "wrong", "mode": "notify", "hour": 3}} {
		if _, e := decodeSettings(p); e == nil {
			t.Fatal("invalid settings accepted", p)
		}
	}
	save(t, s, "state.json", state{})
	p := map[string]any{"channel": "testing", "mode": "download", "hour": json.Number("4")}
	plan, e := s.plan(context.Background(), "system.update.settings", p)
	if e != nil {
		t.Fatal(e)
	}
	if plan.Target != "{'channel': 'testing', 'mode': 'download', 'hour': 4}" {
		t.Fatal(plan.Target)
	}
	called := false
	_, e = s.execute(context.Background(), "system.update.settings", p, plan.Fingerprint, func() error { called = true; return errors.New("revoked") })
	if e == nil || !called {
		t.Fatal("authorization was not enforced")
	}
	if _, e = os.Stat(s.path(configPath)); !os.IsNotExist(e) {
		t.Fatal("preferences changed before authorization")
	}
	if _, e = s.execute(context.Background(), "system.update.settings", p, "stale", nil); e == nil {
		t.Fatal("stale plan accepted")
	}
	if _, e = s.execute(context.Background(), "system.update.settings", p, plan.Fingerprint, nil); e != nil {
		t.Fatal(e)
	}
	config, e := s.config()
	if e != nil || config.Channel != "testing" || config.Hour != 4 {
		t.Fatalf("%+v %v", config, e)
	}
}
func TestStagedOwnerSurvivesReplacement(t *testing.T) {
	s := fixture(t)
	put(t, s, binaryPath, []byte("first updater"))
	first, e := s.stage()
	if e != nil {
		t.Fatal(e)
	}
	v := state{ID: strings.Repeat("a", 32), Runtime: runtimeVersion, Worker: first, Phase: "installing"}
	save(t, s, "state.json", v)
	put(t, s, updateRoot+"/worker/system_updates.py", []byte("retained legacy worker"))
	put(t, s, binaryPath, []byte("replacement updater"))
	if e = s.bootstrap(); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(s.path(binaryPath)); e != nil {
		t.Fatal(e)
	}
	args, e := s.dispatch("recover")
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(args[0], first) || args[1] != "native-recover" {
		t.Fatal(args)
	}
	raw, e := s.readFile(args[0], 1024)
	if e != nil || string(raw) != "first updater" {
		t.Fatalf("%s %v", raw, e)
	}
	legacy, e := s.readFile(s.path(updateRoot+"/worker/system_updates.py"), 1024)
	if e != nil || string(legacy) != "retained legacy worker" {
		t.Fatal("legacy worker replaced")
	}
	for _, name := range []string{"panasms-update.service", "panasms-update-recover.service"} {
		raw, e := os.ReadFile(s.path("/etc/systemd/system/" + name + ".d/panasms-updater.conf"))
		if e != nil || !bytes.Contains(raw, []byte(runnerPath)) {
			t.Fatalf("missing persistent launcher: %s %v", raw, e)
		}
	}
	if e = os.Remove(args[0]); e != nil {
		t.Fatal(e)
	}
	if _, e = s.dispatch("recover"); e == nil {
		t.Fatal("missing native worker fell back")
	}
}
func TestLegacyOwnerIsExplicit(t *testing.T) {
	s := fixture(t)
	for _, name := range []string{"system_updates.py", "common.py", "sharing_compat.py"} {
		put(t, s, updateRoot+"/worker/"+name, []byte("legacy"))
	}
	save(t, s, "state.json", state{Phase: "installing"})
	args, e := s.dispatch("recover")
	if e != nil || len(args) != 3 || args[0] != "/usr/bin/python3" {
		t.Fatalf("%v %v", args, e)
	}
	for _, runtime := range []string{"unknown", runtimeVersion} {
		save(t, s, "state.json", state{Phase: "installing", Runtime: runtime})
		if _, e = s.dispatch("recover"); e == nil {
			t.Fatal("invalid owner selected legacy")
		}
	}
	save(t, s, "state.json", state{Phase: "complete"})
	args, e = s.dispatch("recover")
	if e != nil || len(args) != 0 {
		t.Fatal("terminal transaction restarted")
	}
}
func TestPackageDispatchBeforeAndAfterBootstrap(t *testing.T) {
	s := fixture(t)
	if e := os.Remove(s.path(ownerPath)); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"system_updates.py", "common.py", "sharing_compat.py"} {
		put(t, s, updateRoot+"/worker/"+name, []byte("legacy"))
	}
	if err := os.Chmod(s.path(updateRoot+"/worker"), 0770); err != nil {
		t.Fatal(err)
	}
	save(t, s, "state.json", state{Phase: "installing"})
	argv, err := s.packageDispatch("recover")
	if err != nil || len(argv) != 3 || argv[2] != "recover" || argv[1] != s.path(updateRoot+"/worker/system_updates.py") {
		t.Fatal(argv, err)
	}
	save(t, s, "state.json", state{Phase: "installing", Runtime: runtimeVersion})
	if _, err = s.packageDispatch("recover"); err == nil {
		t.Fatal("native journal without runner accepted")
	}
	save(t, s, "state.json", state{Phase: "installing"})
	if err = os.Symlink("missing", s.path(ownerPath)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.packageDispatch("recover"); err == nil {
		t.Fatal("dangling native marker selected legacy worker")
	}
	put(t, s, runnerPath, []byte("retained runner"))
	argv, err = s.packageDispatch("work")
	if err != nil || len(argv) != 2 || argv[0] != s.path(runnerPath) || argv[1] != "work" {
		t.Fatal(argv, err)
	}
}

func TestQueueBindsApprovedRelease(t *testing.T) {
	s := fixture(t)
	c := catalogFixture(t, s)
	put(t, s, binaryPath, []byte("worker"))
	base := s.run
	s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
		if args[0] == "systemctl" {
			if strings.Join(args, " ") != "systemctl start --no-block panasms-update.service" {
				t.Fatal(args)
			}
			return nil, nil
		}
		return base(ctx, args, o)
	}
	if e := s.queue(context.Background(), "system.update.install", "0.2.40"); e != nil {
		t.Fatal(e)
	}
	v := readState(t, s)
	if v.Runtime != runtimeVersion || !sameRelease(v.Approved, c.Releases[0]) || !digestPattern.MatchString(v.Worker) {
		t.Fatalf("unbound transaction: %+v", v)
	}
}
func TestCatalogSignatureExpiryAndRollback(t *testing.T) {
	for _, scenario := range []string{"valid", "bad-signature", "expired", "older", "channel"} {
		t.Run(scenario, func(t *testing.T) {
			s := fixture(t)
			c := catalogFixture(t, s)
			if scenario == "expired" {
				c.ExpiresAt = "2026-12-10T00:00:00Z"
			}
			if scenario == "older" {
				c.GeneratedAt = "2026-12-10T00:00:00Z"
			}
			if scenario == "channel" {
				c.Channel = "testing"
			}
			raw, _ := json.Marshal(c)
			s.fetch = func(_ context.Context, url string, _ int64) ([]byte, error) {
				if strings.HasSuffix(url, ".asc") {
					return []byte("signature"), nil
				}
				return raw, nil
			}
			base := s.run
			verified := false
			s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
				if args[0] == "gpgv" {
					verified = true
					if scenario == "bad-signature" {
						return nil, errors.New("bad signature")
					}
					return nil, nil
				}
				return base(ctx, args, o)
			}
			_, e := s.check(context.Background())
			if (e == nil) != (scenario == "valid") || !verified {
				t.Fatalf("verified=%v err=%v", verified, e)
			}
		})
	}
}
func TestDownloadVerifiesOptionalRowsAndIdentity(t *testing.T) {
	for _, scenario := range []string{"valid", "checksum", "identity", "duplicate", "optional-untrusted"} {
		t.Run(scenario, func(t *testing.T) {
			s := fixture(t)
			var entry release
			json.Unmarshal(testRelease(), &entry)
			if scenario == "duplicate" {
				entry.Packages["amd64"] = append(entry.Packages["amd64"], entry.Packages["amd64"][0])
			}
			if scenario == "optional-untrusted" {
				p := entry.Packages["amd64"][0]
				p.Name = "panasms-cooling"
				p.URL = "https://invalid.example/package.deb"
				entry.Packages["amd64"] = append(entry.Packages["amd64"], p)
			}
			s.fetch = func(context.Context, string, int64) ([]byte, error) {
				if scenario == "checksum" {
					return []byte("bad"), nil
				}
				return []byte("abc"), nil
			}
			base := s.run
			s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
				if args[0] == "dpkg-deb" {
					switch args[3] {
					case "Package":
						if scenario == "identity" {
							return []byte("foreign"), nil
						}
						return []byte(core), nil
					case "Version":
						return []byte(entry.Version), nil
					case "Architecture":
						return []byte("amd64"), nil
					}
				}
				return base(ctx, args, o)
			}
			_, e := s.download(context.Background(), entry)
			if (e == nil) != (scenario == "valid") {
				t.Fatal(e)
			}
		})
	}
}
func makeArchive(t *testing.T, s *service, folder string, entries map[string][]byte) {
	t.Helper()
	if e := s.mkdir(folder); e != nil {
		t.Fatal(e)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for path, body := range entries {
		if e := tw.WriteHeader(&tar.Header{Name: path, Mode: 0600, Size: int64(len(body)), Typeflag: tar.TypeReg}); e != nil {
			t.Fatal(e)
		}
		if _, e := tw.Write(body); e != nil {
			t.Fatal(e)
		}
	}
	if e := tw.Close(); e != nil {
		t.Fatal(e)
	}
	if e := s.writeFile(filepath.Join(folder, "data.tar"), buf.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
}
func TestWithdrawnPublisherTrust(t *testing.T) {
	s := fixture(t)
	folder := s.path(updateRoot + "/backups/" + strings.Repeat("b", 32))
	source := []byte(`[{"id":"custom","url":"https://example.test/","signers":["custom"]}]`)
	makeArchive(t, s, folder, map[string][]byte{"etc/panasms/module-sources.json": source, "etc/panasms/module-keys/custom.pem": []byte("key")})
	put(t, s, "/etc/panasms/module-sources.json", source)
	put(t, s, "/etc/panasms/module-keys/custom.pem", []byte("key"))
	if e := s.trustKept(folder); e != nil {
		t.Fatal(e)
	}
	put(t, s, "/etc/panasms/module-keys/custom.pem", []byte("replacement"))
	if e := s.trustKept(folder); e == nil {
		t.Fatal("withdrawn key restored")
	}
	put(t, s, "/etc/panasms/module-keys/custom.pem", []byte("key"))
	put(t, s, "/etc/panasms/module-sources.json", []byte("[]"))
	if e := s.trustKept(folder); e == nil {
		t.Fatal("withdrawn source restored")
	}
	put(t, s, sharingGuard, []byte(`{"schema":1,"phase":"restoring","transaction":"foreign"}`))
	if e := s.trustKept(folder); e == nil {
		t.Fatal("unbound restoring guard bypassed trust")
	}
}
func TestPairedRestoreAndForeignEdit(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(map[bool]string{false: "restore", true: "foreign-edit"}[foreign], func(t *testing.T) {
			s := fixture(t)
			put(t, s, sharingFiles[0], []byte(`{"shares":[]}`))
			put(t, s, sharingFiles[1], []byte("old export"))
			files, e := s.capture(sharingFiles)
			if e != nil {
				t.Fatal(e)
			}
			activation, e := s.capture(activationFiles)
			if e != nil {
				t.Fatal(e)
			}
			folder := s.path(updateRoot + "/backups/" + strings.Repeat("c", 32))
			makeArchive(t, s, folder, map[string][]byte{"etc/panasms/sharing.json": files[sharingFiles[0]].Data})
			digest, e := s.savePair(folder, files, activation)
			if e != nil {
				t.Fatal(e)
			}
			backup := backupState{Folder: folder, Complete: true, PairHash: digest, Packages: []string{filepath.Join(folder, "core.deb")}}
			pair, e := s.loadPair(backup)
			if e != nil {
				t.Fatal(e)
			}
			g, e := s.prepareRestore(context.Background(), backup, pair, strings.Repeat("d", 32), []string{})
			if e != nil {
				t.Fatal(e)
			}
			if e = s.beginRestore(&g); e != nil {
				t.Fatal(e)
			}
			if foreign {
				put(t, s, sharingFiles[1], []byte("administrator changed export"))
				if e = s.restorePair(g); e == nil {
					t.Fatal("foreign edit overwritten")
				}
				return
			}
			if e = s.restorePair(g); e != nil {
				t.Fatal(e)
			}
			if e = s.finishRestore(); e != nil {
				t.Fatal(e)
			}
			current, e := s.capture(sharingFiles)
			if e != nil || !reflect.DeepEqual(current, files) {
				t.Fatal("sharing did not restore", e)
			}
			put(t, s, folder[len(s.prefix):]+"/data.tar", []byte("changed"))
			if _, e = s.loadPair(backup); e == nil {
				t.Fatal("changed archive accepted")
			}
		})
	}
}
func TestNativeWorkRejectsChangedApprovalBeforeDownload(t *testing.T) {
	s := fixture(t)
	c := catalogFixture(t, s)
	changed := bytes.ReplaceAll(testRelease(), []byte("0.2.40"), []byte("0.2.41"))
	c.Releases = []json.RawMessage{changed}
	raw, _ := json.Marshal(c)
	s.fetch = func(_ context.Context, url string, _ int64) ([]byte, error) {
		if strings.HasSuffix(url, ".asc") {
			return []byte("sig"), nil
		}
		if !strings.HasSuffix(url, ".json") {
			t.Fatal("downloaded unapproved release")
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
	save(t, s, "state.json", state{ID: strings.Repeat("e", 32), Runtime: runtimeVersion, Phase: "queued", Operation: "install", Approved: testRelease()})
	if e := s.work(context.Background()); e == nil {
		t.Fatal("changed approval accepted")
	}
	if readState(t, s).Phase != "failed" {
		t.Fatal(readState(t, s))
	}
}
func TestPreInstallRecoveryNeverMutatesPackages(t *testing.T) {
	for _, phase := range []string{"queued", "checking", "downloading", "preparing", "backing-up"} {
		t.Run(phase, func(t *testing.T) {
			s := fixture(t)
			save(t, s, "state.json", state{Runtime: runtimeVersion, Phase: phase, Operation: "install"})
			save(t, s, "active-units.json", []string{"panasms-core.service"})
			base := s.run
			started := false
			s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
				if args[0] == "systemctl" {
					if len(args) > 1 && args[1] == "start" {
						started = true
					}
					return nil, nil
				}
				return base(ctx, args, o)
			}
			if e := s.recover(context.Background(), true, false); e != nil {
				t.Fatal(e)
			}
			if !started || readState(t, s).Phase != "failed" {
				t.Fatal("preinstall recovery incomplete")
			}
		})
	}
}
func TestInterruptedMutationRequiresBackupAndNoForwardReplay(t *testing.T) {
	for _, phase := range []string{"installing", "verifying", "rolling-back"} {
		t.Run(phase, func(t *testing.T) {
			s := fixture(t)
			put(t, s, "/run/lock/panasms-maintenance.lock", nil)
			save(t, s, "state.json", state{Runtime: runtimeVersion, Phase: phase, ID: strings.Repeat("f", 32)})
			if e := s.recover(context.Background(), true, false); e == nil {
				t.Fatal("missing backup accepted")
			}
			if readState(t, s).Phase != "recovery-required" {
				t.Fatal(readState(t, s))
			}
			if e := s.recover(context.Background(), true, false); e != nil {
				t.Fatal("recovery required auto-retried", e)
			}
		})
	}
}
func TestMaintenanceLockExcludesActiveWork(t *testing.T) {
	s := fixture(t)
	path := s.path("/run/lock/panasms-maintenance.lock")
	put(t, s, "/run/lock/panasms-maintenance.lock", nil)
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	if unlock, e := s.maintenance(context.Background(), true); e == nil {
		unlock()
		t.Fatal("maintenance entered while requests active")
	}
	unix.Flock(int(f.Fd()), unix.LOCK_UN)
	unlock, e := s.maintenance(context.Background(), false)
	if e != nil {
		t.Fatal(e)
	}
	unlock()
}
func TestJobsBlockWorkerAndAllowPlanningUpdateJob(t *testing.T) {
	s := fixture(t)
	put(t, s, "/etc/os-release", []byte("ID=debian\nVERSION_ID=13\n"))
	db, e := sql.Open("sqlite3", s.path("/var/lib/panasms-agent/jobs.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if _, e = db.Exec("CREATE TABLE jobs(action TEXT,target TEXT,status TEXT); INSERT INTO jobs VALUES('system.update.install','0.2.40','running')"); e != nil {
		t.Fatal(e)
	}
	if e = s.preflight(context.Background(), "0.2.40", false); e != nil {
		t.Fatal(e)
	}
	if e = s.preflight(context.Background(), "0.2.40", true); e == nil {
		t.Fatal("worker ignored active job")
	}
}
func TestSecureStateRefusesSymlink(t *testing.T) {
	s := fixture(t)
	outside := filepath.Join(t.TempDir(), "state")
	os.WriteFile(outside, []byte("original"), 0600)
	if e := os.Symlink(outside, s.path(updateRoot+"/state.json")); e != nil {
		t.Fatal(e)
	}
	if e := s.save("state.json", state{}); e == nil {
		t.Fatal("symlink overwritten")
	}
	if _, e := s.query(context.Background()); e == nil {
		t.Fatal("symlink read")
	}
	raw, _ := os.ReadFile(outside)
	if string(raw) != "original" {
		t.Fatal("outside file changed")
	}
}
func TestRealGPGVerification(t *testing.T) {
	if _, e := exec.LookPath("gpg"); e != nil {
		t.Skip("gpg unavailable")
	}
	if _, e := exec.LookPath("gpgv"); e != nil {
		t.Skip("gpgv unavailable")
	}
	s := fixture(t)
	home := t.TempDir()
	t.Cleanup(func() { _ = exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent").Run() })
	run := func(args ...string) []byte {
		t.Helper()
		c := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		var stderr bytes.Buffer
		c.Stderr = &stderr
		b, e := c.Output()
		if e != nil {
			t.Fatalf("gpg: %v %s", e, stderr.String())
		}
		return b
	}
	run("--quick-generate-key", "Updater fixture <fixture@example.test>", "ed25519", "sign", "0")
	key := run("--export")
	put(t, s, "/usr/share/keyrings/panasms-updates.gpg", key)
	c := catalogFixture(t, s)
	raw, _ := json.Marshal(c)
	feed := filepath.Join(home, "feed.json")
	os.WriteFile(feed, raw, 0600)
	run("--armor", "--detach-sign", feed)
	sig, _ := os.ReadFile(feed + ".asc")
	s.fetch = func(_ context.Context, url string, _ int64) ([]byte, error) {
		if strings.HasSuffix(url, ".asc") {
			return sig, nil
		}
		return raw, nil
	}
	base := s.run
	s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
		if args[0] == "gpgv" {
			return s.command(ctx, args, o)
		}
		return base(ctx, args, o)
	}
	if _, e := s.check(context.Background()); e != nil {
		t.Fatal(e)
	}
	raw = append(raw, ' ')
	if _, e := s.check(context.Background()); e == nil {
		t.Fatal("modified signed feed accepted")
	}
}

func TestUnconfiguredNativeUpdaterCannotCreateLegacyOwnedWork(t *testing.T) {
	s := fixture(t)
	if e := os.Remove(s.path(ownerPath)); e != nil {
		t.Fatal(e)
	}
	if e := s.queue(context.Background(), "system.update.check", ""); e == nil {
		t.Fatal("native transaction queued without persistent owner marker")
	}
	if _, e := os.Stat(s.path(updateRoot + "/state.json")); !os.IsNotExist(e) {
		t.Fatal("unconfigured updater wrote transaction")
	}
}

func TestLegacyPlanFingerprintsRemainCompatible(t *testing.T) {
	s := fixture(t)
	for _, test := range []struct {
		action      string
		params      map[string]any
		fingerprint string
	}{{"system.update.settings", map[string]any{"channel": "testing", "mode": "download", "hour": json.Number("4")}, "eef1ec03f16751bf56077905f4a5fa6eb13c4b7b0a2ebad7cae227442667290a"}, {"system.update.check", map[string]any{}, "2cd30d01e2aa488072c592b864a098cba2a109802165632ecb2d0b0a26cd842f"}} {
		plan, e := s.plan(context.Background(), test.action, test.params)
		if e != nil {
			t.Fatal(e)
		}
		if plan.Fingerprint != test.fingerprint {
			t.Fatalf("%s fingerprint changed: %s", test.action, plan.Fingerprint)
		}
	}
}

func TestPolicyTickRespectsBusyModeHistoryAndWindow(t *testing.T) {
	for _, scenario := range []string{"busy", "recovery", "notify", "stale", "download", "downloaded", "outside-window", "install-failed"} {
		t.Run(scenario, func(t *testing.T) {
			s := fixture(t)
			catalog := catalogFixture(t, s)
			settings := settings{"stable", "notify", 3}
			want := ""
			switch scenario {
			case "busy":
				save(t, s, "state.json", state{Phase: "installing"})
			case "recovery":
				save(t, s, "state.json", state{Phase: "recovery-required"})
			case "stale":
				catalog.CheckedAt = "2026-12-09T00:00:00Z"
				save(t, s, "catalog.json", catalog)
				want = "check"
			case "download":
				settings.Mode = "download"
				want = "download"
			case "downloaded":
				settings.Mode = "download"
				save(t, s, "downloaded.json", map[string]any{"version": "0.2.40"})
			case "outside-window":
				settings.Mode = "auto"
			case "install-failed":
				settings.Mode = "download"
				save(t, s, "history.json", []state{{Operation: "install", Phase: "failed", Version: "0.2.40"}})
			}
			raw, _ := json.Marshal(settings)
			put(t, s, configPath, raw)
			put(t, s, binaryPath, []byte("worker"))
			scheduled := false
			base := s.run
			s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
				if args[0] == "systemctl" {
					scheduled = true
					return nil, nil
				}
				return base(ctx, args, o)
			}
			if e := s.tick(context.Background()); e != nil {
				t.Fatal(e)
			}
			if scheduled != (want != "") {
				t.Fatal("wrong policy decision", scheduled, want)
			}
			if want != "" && readState(t, s).Operation != want {
				t.Fatal(readState(t, s))
			}
		})
	}
}

func TestExplicitRetryKeepsOriginalTransactionOwner(t *testing.T) {
	for _, runtime := range []string{"", runtimeVersion} {
		t.Run("runtime-"+runtime, func(t *testing.T) {
			s := fixture(t)
			put(t, s, binaryPath, []byte("original native worker"))
			digest, e := s.stage()
			if e != nil {
				t.Fatal(e)
			}
			for _, name := range []string{"system_updates.py", "common.py", "sharing_compat.py"} {
				put(t, s, updateRoot+"/worker/"+name, []byte("original legacy worker"))
			}
			if runtime == "" {
				digest = ""
			}
			previous := state{ID: strings.Repeat("b", 32), Runtime: runtime, Worker: digest, Phase: "recovery-required"}
			save(t, s, "state.json", previous)
			put(t, s, binaryPath, []byte("new installed worker"))
			base := s.run
			s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
				if args[0] == "systemctl" {
					return nil, nil
				}
				return base(ctx, args, o)
			}
			if e = s.queue(context.Background(), "system.update.rollback", "0.2.39"); e != nil {
				t.Fatal(e)
			}
			current := readState(t, s)
			if current.ID != previous.ID || current.Runtime != previous.Runtime || current.Worker != previous.Worker {
				t.Fatalf("retained owner replaced: %+v", current)
			}
			args, e := s.dispatch("work")
			if e != nil {
				t.Fatal(e)
			}
			if runtime == "" {
				if args[0] != "/usr/bin/python3" || args[2] != "retry-rollback" || current.Phase != "recovery-required" {
					t.Fatal(current, args)
				}
				recovery, e := s.dispatch("recover")
				if e != nil || recovery[2] != "recover" {
					t.Fatal(recovery, e)
				}
			}
			if runtime != "" && !strings.Contains(args[0], digest) {
				t.Fatal(args)
			}
		})
	}
}

func TestManualRollbackRefusesMissingSystemDependency(t *testing.T) {
	s := fixture(t)
	folder := s.path(updateRoot + "/backups/" + strings.Repeat("a", 32))
	path := filepath.Join(folder, "previous.deb")
	backup := backupState{Complete: true, Folder: folder, PairHash: strings.Repeat("f", 64), Packages: []string{path}}
	run := s.run
	s.run = func(ctx context.Context, args []string, options commandOptions) ([]byte, error) {
		if args[0] == "dpkg-deb" {
			return []byte(core), nil
		}
		if args[0] == "apt-get" {
			if !reflect.DeepEqual(args, []string{"apt-get", "--simulate", "--no-remove", "install", path}) {
				t.Fatalf("unexpected rollback simulation: %v", args)
			}
			return []byte("Inst python3-dbus (1.3.2 Debian)\nInst panasms-prototype (0.2.39 local)\n"), nil
		}
		return run(ctx, args, options)
	}
	err := s.rollbackDependencies(context.Background(), backup)
	if err == nil || !strings.Contains(err.Error(), "python3-dbus") {
		t.Fatalf("missing archived dependency was not reported: %v", err)
	}
	if _, err := os.Stat(s.path(sharingGuard)); !os.IsNotExist(err) {
		t.Fatal("rollback guard changed during simulation", err)
	}
}

func TestRollbackCanReinstallArchivedCoolingPackage(t *testing.T) {
	s := fixture(t)
	folder := s.path(updateRoot + "/backups/" + strings.Repeat("c", 32))
	corePath, coolingPath := filepath.Join(folder, "old-core.deb"), filepath.Join(folder, "old-cooling.deb")
	b := backupState{Complete: true, Folder: folder, PairHash: strings.Repeat("a", 64), Packages: []string{corePath, coolingPath}}
	s.run = func(_ context.Context, args []string, _ commandOptions) ([]byte, error) {
		switch args[0] {
		case "dpkg-deb":
			if args[2] == coolingPath {
				return []byte("panasms-cooling"), nil
			}
			return []byte(core), nil
		case "apt-get":
			return []byte("Inst panasms-cooling (0.2.39 local)\nInst panasms-prototype (0.2.39 local)\n"), nil
		default:
			t.Fatalf("unexpected command: %v", args)
			return nil, nil
		}
	}
	if err := s.rollbackDependencies(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	b.Packages = []string{corePath}
	if err := s.rollbackDependencies(context.Background(), b); err == nil {
		t.Fatal("accepted cooling outside the archive")
	}
}
