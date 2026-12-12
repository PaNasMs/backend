package systemupdates

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func inactiveError(t *testing.T) error {
	t.Helper()
	e := exec.Command("sh", "-c", "exit 3").Run()
	if e == nil {
		t.Fatal("expected exit 3")
	}
	return e
}
func TestInstallAndPairedRollbackPreserveState(t *testing.T) {
	for _, scenario := range []string{"complete", "before-unpack-failure", "install-failure", "health-failure", "backup-failure", "manual-publication-failure"} {
		t.Run(scenario, func(t *testing.T) {
			s := fixture(t)
			ctx := context.Background()
			catalog := catalogFixture(t, s)
			raw, _ := json.Marshal(catalog)
			put(t, s, "/etc/os-release", []byte("ID=debian\nVERSION_ID=13\n"))
			put(t, s, "/run/lock/panasms-maintenance.lock", nil)
			put(t, s, "/etc/panasms/settings-fixture", []byte("original config"))
			put(t, s, sharingFiles[0], []byte(`{"shares":[]}`))
			put(t, s, sharingFiles[1], []byte("[fixture]\nroot preexec = /usr/lib/panasms/panasms-system-helper sharing check fixture\n"))
			put(t, s, activationFiles[0], []byte("original receipt"))
			put(t, s, "/var/lib/panasms/user-state", []byte("original state"))
			for _, path := range []string{"/var/lib/panasms/state.db", "/var/lib/panasms-agent/jobs.db"} {
				db, e := sql.Open("sqlite3", s.path(path))
				if e != nil {
					t.Fatal(e)
				}
				_, e = db.Exec("CREATE TABLE jobs(action TEXT,target TEXT,status TEXT)")
				db.Close()
				if e != nil {
					t.Fatal(e)
				}
			}
			version := "0.2.39"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/health":
					if scenario == "health-failure" && version == "0.2.40" {
						fmt.Fprint(w, `{"status":"failed"}`)
					} else {
						fmt.Fprint(w, `{"status":"ok"}`)
					}
				case "/":
					fmt.Fprint(w, `<html><script src="/assets/app.js"></script></html>`)
				case "/assets/app.js":
					w.Header().Set("Content-Type", "application/javascript")
					fmt.Fprint(w, "ok")
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			put(t, s, "/etc/panasms/web.env", []byte("PANASMS_HTTP_PORT="+strings.TrimPrefix(server.URL, "http://127.0.0.1:")))
			originalSharing, _ := s.capture(sharingFiles)
			originalActivation, _ := s.capture(activationFiles)
			missing := inactiveError(t)
			commands := [][]string{}
			installs, restores := 0, 0
			s.fetch = func(_ context.Context, url string, _ int64) ([]byte, error) {
				if strings.HasSuffix(url, ".json") {
					return raw, nil
				}
				if strings.HasSuffix(url, ".asc") {
					return []byte("signature"), nil
				}
				return []byte("abc"), nil
			}
			s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
				commands = append(commands, slices.Clone(args))
				switch args[0] {
				case "dpkg-query":
					if scenario == "manual-publication-failure" && readState(t, s).Phase == "rolled-back" {
						return nil, errors.New("publication query failed")
					}
					return []byte("installed " + version), nil
				case "dpkg":
					switch args[1] {
					case "--print-architecture":
						return []byte("amd64"), nil
					case "--audit", "--compare-versions", "--validate-version":
						return nil, nil
					case "--force-confold":
						restores++
						version = "0.2.39"
						return nil, nil
					}
				case "gpgv":
					return nil, nil
				case "dpkg-deb":
					switch args[3] {
					case "Package":
						if filepath.Base(args[2]) == "panasms-cooling.deb" {
							return []byte("panasms-cooling"), nil
						}
						return []byte(core), nil
					case "Version":
						return []byte("0.2.40"), nil
					case "Architecture":
						return []byte("amd64"), nil
					}
				case "systemctl":
					switch args[1] {
					case "is-active":
						unit := args[len(args)-1]
						if strings.HasPrefix(unit, "panasms-core") || strings.HasPrefix(unit, "panasms-agent") || unit == "panasms-cooling.service" {
							return nil, nil
						}
						return nil, missing
					case "list-units":
						return nil, nil
					case "stop":
						if slices.Contains(args, "panasms-cooling.service") {
							t.Fatal("cooling stopped by transaction")
						}
						return nil, nil
					case "start", "daemon-reload":
						return nil, nil
					}
				case "apt-get":
					if slices.Contains(args, "--simulate") || slices.Contains(args, "--download-only") {
						return nil, nil
					}
					installs++
					if scenario == "before-unpack-failure" {
						return nil, errors.New("failed before unpack")
					}
					version = "0.2.40"
					put(t, s, "/etc/panasms/settings-fixture", []byte("migrated config"))
					put(t, s, "/var/lib/panasms/user-state", []byte("migrated state"))
					if scenario == "install-failure" {
						return nil, errors.New("interrupted dpkg")
					}
					return nil, nil
				case "dpkg-repack":
					if scenario == "backup-failure" {
						return nil, errors.New("backup failure")
					}
					return nil, s.writeFile(filepath.Join(o.Dir, args[1]+".deb"), []byte("original package"), 0600)
				case "tar":
					return s.command(ctx, args, o)
				}
				t.Fatalf("unexpected command %v", args)
				return nil, nil
			}
			save(t, s, "state.json", state{ID: strings.Repeat("a", 32), Runtime: runtimeVersion, Operation: "install", Phase: "queued", Approved: testRelease()})
			e := s.work(ctx)
			if scenario == "manual-publication-failure" {
				if e != nil {
					t.Fatal(e)
				}
				save(t, s, "state.json", state{ID: strings.Repeat("b", 32), Runtime: runtimeVersion, Operation: "rollback", Phase: "queued", Version: "0.2.39"})
				e = s.work(ctx)
			}
			v := readState(t, s)
			switch scenario {
			case "complete":
				if e != nil || v.Phase != "complete" || installs != 1 || restores != 0 {
					t.Fatalf("%+v installs=%d restores=%d err=%v", v, installs, restores, e)
				}
			case "manual-publication-failure":
				var committed *finalizedError
				if !errors.As(e, &committed) || v.Phase != "rolled-back" || installs != 1 || restores != 1 {
					t.Fatalf("%+v installs=%d restores=%d err=%v", v, installs, restores, e)
				}
			case "backup-failure":
				if e == nil || v.Phase != "failed" || installs != 0 || restores != 0 {
					t.Fatalf("%+v %v", v, e)
				}
			default:
				if e != nil || v.Phase != "rolled-back" || installs != 1 || restores != 1 {
					t.Fatalf("%+v installs=%d restores=%d err=%v", v, installs, restores, e)
				}
			}
			if scenario != "complete" {
				for path, want := range map[string]string{"/etc/panasms/settings-fixture": "original config", "/var/lib/panasms/user-state": "original state"} {
					b, e := s.readFile(s.path(path), 1024)
					if e != nil || string(b) != want {
						t.Fatalf("%s: %s %v", path, b, e)
					}
				}
				actual, _ := s.capture(sharingFiles)
				activation, _ := s.capture(activationFiles)
				if !reflect.DeepEqual(actual, originalSharing) || !reflect.DeepEqual(activation, originalActivation) {
					t.Fatal("paired state not retained")
				}
			}
			for _, args := range commands {
				if strings.Contains(strings.Join(args, " "), "python") || slices.Contains(args, "reboot") {
					t.Fatal("native transaction invoked Python or reboot", args)
				}
			}
		})
	}
}
func TestPartialPairedRestoreRetriesWithoutClobbering(t *testing.T) {
	s := fixture(t)
	for _, path := range sharingFiles {
		put(t, s, path, []byte("source "+path))
	}
	for _, path := range activationFiles {
		put(t, s, path, []byte("source "+path))
	}
	source, _ := s.capture(sharingFiles)
	sourceActivation, _ := s.capture(activationFiles)
	for _, path := range sharingFiles {
		put(t, s, path, []byte("witness "+path))
	}
	for _, path := range activationFiles {
		put(t, s, path, []byte("witness "+path))
	}
	witness, _ := s.capture(sharingFiles)
	witnessActivation, _ := s.capture(activationFiles)
	g := restoreGuard{Schema: 1, Transaction: strings.Repeat("b", 32), Phase: "restoring", Source: source, Witness: witness, SourceActivation: sourceActivation, WitnessActivation: witnessActivation, ResumeUnits: []string{}}
	if e := s.restoreSnapshot(sharingFiles[0], source[sharingFiles[0]]); e != nil {
		t.Fatal(e)
	}
	if e := s.restoreSnapshot(activationFiles[0], sourceActivation[activationFiles[0]]); e != nil {
		t.Fatal(e)
	}
	if e := s.beginRestore(&g); e != nil {
		t.Fatal(e)
	}
	if e := s.restorePair(g); e != nil {
		t.Fatal(e)
	}
	current, _ := s.capture(sharingFiles)
	if !reflect.DeepEqual(current, source) {
		t.Fatal("partial restore failed")
	}
	put(t, s, activationFiles[0], []byte("administrator edit"))
	if e := s.restorePair(g); e == nil {
		t.Fatal("foreign activation overwritten")
	}
}
func TestSharingLockKeepsLegacyInodeAndModes(t *testing.T) {
	s := fixture(t)
	for _, dir := range []string{"/var/lib/panasms-agent", "/run/panasms-agent"} {
		if e := os.Chmod(s.path(dir), 0755); e != nil {
			t.Fatal(e)
		}
		put(t, s, dir+"/sharing.lock", nil)
	}
	before, e := os.Stat(s.path("/run/panasms-agent/sharing.lock"))
	if e != nil {
		t.Fatal(e)
	}
	unlock, e := s.sharingLocked(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	unlock()
	after, e := os.Stat(s.path("/run/panasms-agent/sharing.lock"))
	if e != nil || !os.SameFile(before, after) {
		t.Fatal("legacy lock replaced", e)
	}
}

func TestRollbackRetryRetainsServiceResumeState(t *testing.T) {
	s := fixture(t)
	put(t, s, binaryPath, []byte("worker"))
	digest, e := s.stage()
	if e != nil {
		t.Fatal(e)
	}
	save(t, s, "state.json", state{ID: strings.Repeat("a", 32), Runtime: runtimeVersion, Worker: digest, Phase: "recovery-required"})
	save(t, s, "active-units.json", []string{"panasms-core.service", "panasms-agent.service"})
	base := s.run
	s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
		if args[0] == "systemctl" {
			return nil, nil
		}
		return base(ctx, args, o)
	}
	if e := s.queue(context.Background(), "system.update.rollback", "0.2.39"); e != nil {
		t.Fatal(e)
	}
	v := readState(t, s)
	if !v.Retry {
		t.Fatal("retry intent lost")
	}
	var units []string
	if e := s.read("active-units.json", &units); e != nil {
		t.Fatal(e)
	}
	if len(units) != 2 {
		t.Fatal("service resume state discarded")
	}
	put(t, s, "/etc/os-release", []byte("ID=debian\nVERSION_ID=13\n"))
	original := s.run
	s.run = func(ctx context.Context, args []string, o commandOptions) ([]byte, error) {
		if args[0] == "dpkg" && args[1] == "--audit" {
			return []byte("package is half-configured"), nil
		}
		return original(ctx, args, o)
	}
	if e := s.preflightPolicy(context.Background(), "0.2.39", true, false); e == nil {
		t.Fatal("new update accepted incomplete dpkg state")
	}
	if e := s.preflightPolicy(context.Background(), "0.2.39", true, true); e != nil {
		t.Fatal("explicit rollback retry rejected interrupted dpkg", e)
	}
}
