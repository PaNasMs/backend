package disksleep

import (
	"encoding/json"

	"fmt"
	"os/exec"
	"panasms.local/backend/internal/systemops"
)

func Plan(p map[string]any) (json.RawMessage, error) { return defaultService().plan(p) }
func (s *service) plan(p map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	cfg, err := decodeConfig(raw)
	if err != nil {
		return nil, err
	}
	if _, err = exec.LookPath("hdparm"); err != nil {
		return nil, fmt.Errorf("The hdparm package is required to configure disk sleep")
	}
	previous, err := s.readConfig()
	if err != nil {
		return nil, err
	}
	state, _ := json.Marshal(previous)
	var value any
	if err = systemops.Decode(state, &value); err != nil {
		return nil, err
	}
	fingerprint, err := systemops.Fingerprint("disk.sleep", p, value)
	if err != nil {
		return nil, err
	}
	detail := "Never sleep"
	if cfg.Minutes != 0 {
		detail = fmt.Sprintf("Sleep after %d minutes of no disk access", cfg.Minutes)
	}
	return json.Marshal(map[string]any{"target": "all-hdd", "confirmation": "all-hdd", "fingerprint": fingerprint, "details": []string{"All non-system SATA HDDs", detail, "The setting persists across restarts and applies to new HDDs. For busy RAID arrays, it is deferred until the background operation finishes."}})
}

func Execute(p map[string]any, expected string, authorize func() error) (json.RawMessage, error) {
	s := defaultService()
	// Serialize API requests separately: save starts the service which acquires the disk lock.
	var result json.RawMessage
	err := s.lockOperation(func() error {
		if authorize != nil {
			if e := authorize(); e != nil {
				return systemops.BeforeMutation(e)
			}
		}
		plan, err := s.plan(p)
		if err != nil {
			return systemops.BeforeMutation(err)
		}
		var current struct {
			Fingerprint string `json:"fingerprint"`
		}
		if err = json.Unmarshal(plan, &current); err != nil {
			return systemops.BeforeMutation(err)
		}
		if expected == "" || expected != current.Fingerprint {
			return systemops.BeforeMutation(fmt.Errorf("State has changed. Review a new operation plan."))
		}
		raw, _ := json.Marshal(p)
		cfg, err := decodeConfig(raw)
		if err != nil {
			return systemops.BeforeMutation(err)
		}
		if err = s.save(cfg); err != nil {
			return err
		}
		result = json.RawMessage(`{"message":"Operation complete. Background synchronization or SMART testing is shown in device status.","target":"all-hdd"}`)
		return nil
	})
	return result, err
}

func (s *service) lockOperation(fn func() error) error {
	copy := *s
	copy.lock = "/run/panasms-disk-sleep-config.lock"
	return copy.locked(false, fn)
}
func BusyArrays(name string) (bool, error) { return defaultService().busy(name, map[string]bool{}) }
