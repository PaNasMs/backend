package disksleep

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"panasms.local/backend/internal/systemops"
	"path/filepath"
	"testing"
)

func TestSleepExecuteRechecksPlanAndAuthorizationUnderSharedLock(t *testing.T) {
	root := t.TempDir()
	tool := filepath.Join(root, "hdparm")
	if e := os.WriteFile(tool, []byte("#!/bin/sh\nexit 0\n"), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", root)
	s := &service{config: filepath.Join(root, "config"), state: filepath.Join(root, "state"), lock: filepath.Join(root, "lock")}
	calls := 0
	s.run = func(string, ...string) ([]byte, int, error) { calls++; return nil, 0, nil }
	p := map[string]any{"minutes": json.Number("0")}
	if e := os.WriteFile(s.config, []byte(`{"minutes":15}`), 0600); e != nil {
		t.Fatal(e)
	}
	raw, e := s.plan(p)
	if e != nil {
		t.Fatal(e)
	}
	var plan struct {
		Fingerprint string `json:"fingerprint"`
	}
	json.Unmarshal(raw, &plan)
	os.WriteFile(s.config, []byte(`{"minutes":30}`), 0600)
	if _, e = s.execute(p, plan.Fingerprint, nil); e == nil || !systemops.Unchanged(e) {
		t.Fatal("stale plan wrote configuration", e)
	}
	raw, e = s.plan(p)
	if e != nil {
		t.Fatal(e)
	}
	json.Unmarshal(raw, &plan)
	denied := errors.New("authorization changed")
	if _, e = s.execute(p, plan.Fingerprint, func() error { return denied }); !errors.Is(e, denied) || !systemops.Unchanged(e) {
		t.Fatal(e)
	}
	cfg, _ := s.readConfig()
	if cfg.Minutes != 30 || calls != 0 {
		t.Fatal("rejected operation changed state")
	}
	if e = os.Remove(s.config); e != nil {
		t.Fatal(e)
	}
	raw, e = s.plan(p)
	if e != nil {
		t.Fatal(e)
	}
	json.Unmarshal(raw, &plan)
	if _, e = s.execute(p, plan.Fingerprint, func() error {
		fd, err := unix.Open(s.lock, unix.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != unix.EWOULDBLOCK {
			t.Fatalf("authorization ran outside shared disk lock: %v", err)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	cfg, _ = s.readConfig()
	if cfg.Minutes != 0 || calls != 2 {
		t.Fatal("configuration not applied")
	}
}

func TestSleepPlanCanReplaceInvalidConfigAndRejectsChangedBytes(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hdparm"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)
	s := &service{config: filepath.Join(root, "config"), state: filepath.Join(root, "state"), lock: filepath.Join(root, "lock"), run: func(string, ...string) ([]byte, int, error) { return nil, 0, nil }}
	p := map[string]any{"minutes": json.Number("15")}
	plan := func() string {
		t.Helper()
		raw, err := s.plan(p)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Fingerprint string `json:"fingerprint"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		return result.Fingerprint
	}
	if err := os.WriteFile(s.config, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	old := plan()
	if err := os.WriteFile(s.config, []byte("changed invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.execute(p, old, nil); err == nil || !systemops.Unchanged(err) {
		t.Fatal("changed bytes accepted", err)
	}
	stop := errors.New("validated replacement before write")
	if _, err := s.execute(p, plan(), func() error { return stop }); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if err := os.Remove(s.config); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.config, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.plan(p); err == nil {
		t.Fatal("read error ignored")
	}
}
