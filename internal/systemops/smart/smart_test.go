package smart

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"panasms.local/backend/internal/systemops"
	"panasms.local/backend/internal/systemops/storagequery"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) *service {
	t.Helper()
	root, err := os.MkdirTemp("", "go10-smart-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	units := filepath.Join(root, "units")
	if e := os.Mkdir(units, 0700); e != nil {
		t.Fatal(e)
	}
	return &service{units: units, root: filepath.Join(root, "journal"), owner: os.Getuid(), now: func() time.Time { return time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC) }, run: func(context.Context, []string, systemops.CommandOptions) ([]byte, error) { return nil, nil }}
}
func put(t *testing.T, s *service, name, value string) {
	t.Helper()
	if e := os.WriteFile(filepath.Join(s.units, name), []byte(value), 0644); e != nil {
		t.Fatal(e)
	}
}

const base = "panasms-smart-1044dec7206e8d7c"

func TestDueCivilDaysAcrossYearAndDST(t *testing.T) {
	loc, e := time.LoadLocation("Europe/Warsaw")
	if e != nil {
		t.Fatal(e)
	}
	for _, date := range []string{"2026-12-28", "2026-03-23", "2026-10-19"} {
		start, _ := time.ParseInLocation("2006-01-02", date, loc)
		for days, want := range map[int]bool{-7: false, 0: true, 7: false, 14: true, 21: false, 28: true} {
			if got := due(start.AddDate(0, 0, days), start, 2); got != want {
				t.Fatalf("%s %d: %v", date, days, got)
			}
		}
	}
}
func TestQueryNeverWakesAndPreservesSmartExitBits(t *testing.T) {
	s := fixture(t)
	s.resolve = func(p string) (string, error) { return p, nil }
	s.load = func(context.Context) (*storagequery.Preflight, error) {
		return &storagequery.Preflight{Inventory: &storagequery.Inventory{Rows: map[string]map[string]any{"/dev/sda": {"type": "disk"}}}}, nil
	}
	s.run = func(_ context.Context, args []string, o systemops.CommandOptions) ([]byte, error) {
		if !reflect.DeepEqual(args, []string{"smartctl", "-n", "standby,3,5", "-a", "-j", "/dev/sda"}) || o.Operation || len(o.Accepted) != 256 {
			t.Fatalf("%v %+v", args, o)
		}
		return []byte(`{"smartctl":{"exit_status":3},"power_mode":"STANDBY"}`), nil
	}
	raw, e := s.query(context.Background(), "/dev/sda")
	if e != nil || !strings.Contains(string(raw), "STANDBY") {
		t.Fatal(string(raw), e)
	}
}
func TestScheduledSkipsRunningTestAndRechecksDevice(t *testing.T) {
	for _, kind := range []string{"running", "idle", "changed", "unsupported"} {
		t.Run(kind, func(t *testing.T) {
			s := fixture(t)
			calls := 0
			s.run = func(_ context.Context, a []string, o systemops.CommandOptions) ([]byte, error) {
				calls++
				if calls == 1 {
					if kind == "unsupported" {
						return nil, errors.New("unsupported")
					}
					if kind == "running" {
						return []byte(`{"ata_smart_data":{"self_test":{"status":{"value":249}}}}`), nil
					}
					return []byte(`{}`), nil
				}
				if !reflect.DeepEqual(a, []string{"smartctl", "-t", "long", "/pinned"}) || !o.Operation {
					t.Fatal(a)
				}
				return nil, nil
			}
			e := s.startScheduled(context.Background(), "/pinned", "long", func() error {
				if kind == "changed" {
					return errors.New("changed")
				}
				return nil
			})
			want := 1
			if kind == "idle" {
				want = 2
			}
			if calls != want || (e != nil) != (kind == "changed" || kind == "unsupported") {
				t.Fatalf("%d %v", calls, e)
			}
		})
	}
}
func TestMigratePreservesTimerNamesStateAndBothSchedules(t *testing.T) {
	s := fixture(t)
	timer := "[Timer]\nOnCalendar=Mon *-*-* 02:00:00\nPersistent=false\n"
	legacyBase := "panasms-smart-0000000000000001"
	old := []string{legacyBase, base + "-short", base + "-long"}
	for _, u := range old {
		service := "[Service]\nExecStart=/usr/bin/python3 /usr/lib/panasms/management/smart_schedule.py /dev/disk/by-id/ata-disk short 2 2026-12-28\n"
		if u == legacyBase {
			service = "[Service]\nExecStart=/usr/sbin/smartctl -t long /dev/sda\n"
		}
		if u == base+"-long" {
			service = strings.ReplaceAll(service, " short 2 ", " long 2 ")
		}
		put(t, s, u+".service", service)
		put(t, s, u+".timer", timer)
	}
	calls := [][]string{}
	s.run = func(_ context.Context, a []string, _ systemops.CommandOptions) ([]byte, error) {
		calls = append(calls, a)
		return nil, nil
	}
	for range 2 {
		if e := s.migrate(context.Background(), false); e != nil {
			t.Fatal(e)
		}
	}
	if !reflect.DeepEqual(calls, [][]string{{"systemctl", "daemon-reload"}}) {
		t.Fatal(calls)
	}
	for _, u := range old {
		v, _ := s.readFile(u + ".service")
		if !strings.Contains(*v, "panasms-system-helper smart scheduled") || strings.Contains(*v, "python") {
			t.Fatal(*v)
		}
		v, _ = s.readFile(u + ".timer")
		if *v != timer {
			t.Fatal(*v)
		}
	}
}
func TestMigrationRecoversReloadFailureAndRejectsForeignEdit(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(map[bool]string{false: "resume", true: "foreign"}[foreign], func(t *testing.T) {
			s := fixture(t)
			name := base + "-short.service"
			put(t, s, name, "ExecStart=/usr/bin/python3 /usr/lib/panasms/management/smart_schedule.py /dev/disk/by-id/ata-disk short 2 2026-12-28\n")
			s.run = func(context.Context, []string, systemops.CommandOptions) ([]byte, error) {
				return nil, errors.New("reload failed")
			}
			if e := s.migrate(context.Background(), false); e == nil {
				t.Fatal("expected failure")
			}
			if foreign {
				put(t, s, name, "foreign edit\n")
			}
			calls := 0
			s.run = func(context.Context, []string, systemops.CommandOptions) ([]byte, error) { calls++; return nil, nil }
			e := s.recover(context.Background())
			if (e != nil) != foreign {
				t.Fatal(e)
			}
			if foreign {
				v, _ := s.readFile(name)
				if *v != "foreign edit\n" || calls != 0 {
					t.Fatal("overwrote foreign state")
				}
			} else {
				if _, e = os.Stat(filepath.Join(s.root, "pending.json")); !os.IsNotExist(e) {
					t.Fatal("journal remains", e)
				}
			}
		})
	}
}
func TestScheduleReplacesLegacyAndKeepsOtherTest(t *testing.T) {
	s := fixture(t)
	put(t, s, base+".service", "ExecStart=/usr/sbin/smartctl -t short /dev/sda\n")
	put(t, s, base+".timer", "legacy timer")
	put(t, s, base+"-long.service", "long service")
	put(t, s, base+"-long.timer", "long timer")
	files, e := s.readFiles(base)
	if e != nil {
		t.Fatal(e)
	}
	p := map[string]any{"test": "short", "weekday": json.Number("0"), "hour": json.Number("2"), "weeks": json.Number("2")}
	calls := [][]string{}
	s.run = func(_ context.Context, a []string, _ systemops.CommandOptions) ([]byte, error) {
		calls = append(calls, a)
		return nil, nil
	}
	if e = s.configure(context.Background(), "smart.schedule", p, &plan{base: base, stable: "/dev/disk/by-id/ata-disk", files: files}); e != nil {
		t.Fatal(e)
	}
	service, _ := s.readFile(base + "-short.service")
	if !strings.Contains(*service, "2027-01-04") || !strings.Contains(*service, " short 2 ") {
		t.Fatal(*service)
	}
	long, _ := s.readFile(base + "-long.service")
	if *long != "long service" {
		t.Fatal(*long)
	}
	old, _ := s.readFile(base + ".timer")
	if old != nil {
		t.Fatal("duplicate timer")
	}
	if !reflect.DeepEqual(calls[0], []string{"systemctl", "disable", "--now", base + ".timer"}) {
		t.Fatal(calls)
	}
}
func TestInvalidScheduleAndUnsafeUnits(t *testing.T) {
	for _, p := range []map[string]any{{"test": "long", "hour": true, "weekday": json.Number("1")}, {"test": "short", "hour": json.Number("24"), "weekday": json.Number("1")}, {"test": "short", "hour": json.Number("2"), "weekday": json.Number("1"), "weeks": json.Number("3")}} {
		if validateSchedule(p) == nil {
			t.Fatal(p)
		}
	}
	s := fixture(t)
	if e := os.Symlink("/etc/passwd", filepath.Join(s.units, base+".service")); e != nil {
		t.Fatal(e)
	}
	if _, e := s.readFiles(base); e == nil {
		t.Fatal("followed symlink")
	}
}

func TestDowngradeAndReupgradePreserveOldCommandsAndAnchors(t *testing.T) {
	s := fixture(t)
	old := map[string]string{base + ".service": "ExecStart=/usr/sbin/smartctl -t long /dev/sda\n", base + "-short.service": "# PaNasMs schedule: {\"test\":\"short\",\"weeks\":2,\"startDate\":\"2026-12-28\"}\nExecStart=/usr/bin/python3 /usr/lib/panasms/management/smart_schedule.py /dev/disk/by-id/ata-disk short 2 2026-12-28\n"}
	for name, value := range old {
		put(t, s, name, value)
	}
	if e := s.migrate(context.Background(), false); e != nil {
		t.Fatal(e)
	}
	if e := s.migrate(context.Background(), true); e != nil {
		t.Fatal(e)
	}
	for name, want := range old {
		got, e := s.readFile(name)
		if e != nil || got == nil || *got != want {
			t.Fatalf("%s %v %v", name, got, e)
		}
	}
	if e := s.migrate(context.Background(), false); e != nil {
		t.Fatal(e)
	}
}

func TestMigrationRetiresOnlyRecognizedDuplicateLegacyTimer(t *testing.T) {
	s := fixture(t)
	put(t, s, base+".service", "ExecStart=/usr/sbin/smartctl -t short /dev/sda\n")
	put(t, s, base+".timer", "legacy timer")
	put(t, s, base+"-short.service", "ExecStart=/usr/bin/python3 /usr/lib/panasms/management/smart_schedule.py /dev/disk/by-id/ata-disk short 2 2026-12-28\n")
	put(t, s, base+"-short.timer", "new timer")
	var calls [][]string
	s.run = func(_ context.Context, a []string, _ systemops.CommandOptions) ([]byte, error) {
		calls = append(calls, a)
		return nil, nil
	}
	if e := s.migrate(context.Background(), false); e != nil {
		t.Fatal(e)
	}
	if v, _ := s.readFile(base + ".timer"); v != nil {
		t.Fatal("duplicate retained")
	}
	if v, _ := s.readFile(base + "-short.timer"); v == nil || *v != "new timer" {
		t.Fatal("new timer changed")
	}
	if !reflect.DeepEqual(calls, [][]string{{"systemctl", "disable", "--now", base + ".timer"}, {"systemctl", "daemon-reload"}}) {
		t.Fatal(calls)
	}
}

func TestPlanBindsDeviceEpochAndExistingSchedule(t *testing.T) {
	s := fixture(t)
	s.resolve = func(p string) (string, error) { return p, nil }
	s.load = func(context.Context) (*storagequery.Preflight, error) {
		return &storagequery.Preflight{Inventory: &storagequery.Inventory{Rows: map[string]map[string]any{"/dev/sda": {"type": "disk", "serial": "disk", "kname": "sda"}}}}, nil
	}
	sequence := "41"
	s.identity = func(*storagequery.Preflight, string) (storagequery.StorageIdentity, error) {
		return storagequery.StorageIdentity{BootID: "boot", Devices: []storagequery.DeviceIdentity{{Path: "/dev/sda", DiskSequence: sequence}}}, nil
	}
	params := map[string]any{"target": "/dev/sda"}
	first, e := s.prepare(context.Background(), "smart.short", params)
	if e != nil {
		t.Fatal(e)
	}
	sequence = "42"
	second, e := s.prepare(context.Background(), "smart.short", params)
	if e != nil {
		t.Fatal(e)
	}
	if first.fingerprint == second.fingerprint {
		t.Fatal("replacement disk accepted")
	}
	put(t, s, first.base+"-short.timer", "new schedule")
	third, e := s.prepare(context.Background(), "smart.short", params)
	if e != nil {
		t.Fatal(e)
	}
	if second.fingerprint == third.fingerprint {
		t.Fatal("schedule change ignored")
	}
}

func TestScheduledBusyArrayDoesNotProbeOrStart(t *testing.T) {
	s := fixture(t)
	s.resolve = func(p string) (string, error) { return p, nil }
	s.load = func(context.Context) (*storagequery.Preflight, error) {
		return &storagequery.Preflight{Inventory: &storagequery.Inventory{Rows: map[string]map[string]any{"/dev/sda": {"type": "disk", "kname": "sda"}}}}, nil
	}
	s.busy = func(name string) (bool, error) {
		if name != "sda" {
			t.Fatal(name)
		}
		return true, nil
	}
	s.run = func(context.Context, []string, systemops.CommandOptions) ([]byte, error) {
		t.Fatal("busy RAID disk was probed")
		return nil, nil
	}
	if err := s.scheduled(context.Background(), "/dev/sda", "long"); err != nil {
		t.Fatal(err)
	}
}
func TestRecoveryFinishesPartiallyPublishedUnitPair(t *testing.T) {
	s := fixture(t)
	if err := os.Mkdir(s.root, 0700); err != nil {
		t.Fatal(err)
	}
	service, timer := base+"-short.service", base+"-short.timer"
	tx := transaction{Before: map[string]*string{service: ptr("old service"), timer: ptr("old timer")}, After: map[string]*string{service: ptr("new service"), timer: ptr("new timer")}, Restart: []string{timer}}
	put(t, s, service, "new service")
	put(t, s, timer, "old timer")
	raw, _ := json.Marshal(tx)
	if err := os.WriteFile(filepath.Join(s.root, "pending.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	for name, want := range tx.After {
		got, err := s.readFile(name)
		if err != nil || !same(got, want) {
			t.Fatal(name, got, err)
		}
	}
	if err := s.recover(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryAfterTimerRemovalDoesNotDisableMissingUnit(t *testing.T) {
	s := fixture(t)
	if err := os.Mkdir(s.root, 0700); err != nil {
		t.Fatal(err)
	}
	timer := base + "-short.timer"
	tx := transaction{Before: map[string]*string{timer: ptr("old timer")}, After: map[string]*string{timer: nil}, Disable: []string{timer}}
	raw, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.root, "pending.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	s.run = func(_ context.Context, args []string, _ systemops.CommandOptions) ([]byte, error) {
		if !reflect.DeepEqual(args, []string{"systemctl", "daemon-reload"}) {
			t.Fatalf("unexpected command: %v", args)
		}
		return nil, nil
	}
	if err := s.recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.root, "pending.json")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
