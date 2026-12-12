package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInspectReadsHwmonWithoutChangingControl(t *testing.T) {
	root := t.TempDir()
	if fans := inspect(root)["fanControllers"].([]record); len(fans) != 0 {
		t.Fatal(fans)
	}
	hw := filepath.Join(root, "sys/class/hwmon/hwmon0")
	chip := filepath.Join(root, "sys/class/pwm/pwmchip0")
	for _, dir := range []string{hw, chip} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range map[string]string{"name": "pwmfan", "fan1_input": "3150", "pwm1": "75", "pwm1_enable": "1", "temp1_input": "45000"} {
		if err := os.WriteFile(filepath.Join(hw, name), []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(chip, "npwm"), []byte("4"), 0644); err != nil {
		t.Fatal(err)
	}
	report := inspect(root)
	if attr := report["fanControllers"].([]record)[0]["attributes"].(record); attr["fan1_input"] != "3150" {
		t.Fatal(attr)
	}
	if report["coolingControl"] != "unchanged" || len(report["errors"].([]record)) != 0 {
		t.Fatal(report)
	}
	if supported := report["supportedCooling"].(map[string]bool); supported["cpu"] || supported["disk"] {
		t.Fatal(supported)
	}
	if data, err := os.ReadFile(filepath.Join(hw, "pwm1")); err != nil || string(data) != "75" {
		t.Fatal(string(data), err)
	}
	if _, err := os.Stat(filepath.Join(chip, "export")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
