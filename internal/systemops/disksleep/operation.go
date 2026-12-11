package disksleep

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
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
	previous, err := os.ReadFile(s.config)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	fingerprint, err := systemops.Fingerprint("disk.sleep", p, map[string]any{"exists": err == nil, "contents": hex.EncodeToString(previous)})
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
	return defaultService().execute(p, expected, authorize)
}
func (s *service) execute(p map[string]any, expected string, authorize func() error) (json.RawMessage, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, systemops.BeforeMutation(err)
	}
	cfg, err := decodeConfig(raw)
	if err != nil {
		return nil, systemops.BeforeMutation(err)
	}
	err = s.saveChecked(cfg, func() error {
		plan, err := s.plan(p)
		if err != nil {
			return err
		}
		var current struct {
			Fingerprint string `json:"fingerprint"`
		}
		if err = json.Unmarshal(plan, &current); err != nil {
			return err
		}
		if expected == "" || expected != current.Fingerprint {
			return &systemops.Rejected{Message: "State has changed. Review a new operation plan."}
		}
		if authorize != nil {
			return authorize()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(`{"message":"Operation complete. Background synchronization or SMART testing is shown in device status.","target":"all-hdd"}`), nil
}
func BusyArrays(name string) (bool, error) { return defaultService().busy(name, map[string]bool{}) }
