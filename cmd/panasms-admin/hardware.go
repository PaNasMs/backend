package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"panasms.local/backend/internal/cooling"
)

type record map[string]any

func inspect(root string) record {
	sys := filepath.Join(root, "sys")
	glob := func(dir, pattern string) []string {
		paths, _ := filepath.Glob(filepath.Join(dir, pattern))
		return paths
	}
	errs := []record{}
	read := func(path string) any {
		data, err := os.ReadFile(path)
		if err != nil {
			errs = append(errs, record{"path": path, "error": err.Error()})
			return nil
		}
		return strings.Trim(strings.TrimSpace(string(data)), "\x00")
	}
	resolve := func(path string) string {
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			return resolved
		}
		if parent, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
			return filepath.Join(parent, filepath.Base(path))
		}
		return path
	}
	fans, temps, thermal, pwm, sata := []record{}, []record{}, []record{}, []record{}, []record{}
	for _, hw := range glob(sys, "class/hwmon/hwmon*") {
		name := read(filepath.Join(hw, "name"))
		attrs := record{}
		for _, path := range glob(hw, "*") {
			key := filepath.Base(path)
			if strings.HasPrefix(key, "pwm") || strings.HasPrefix(key, "fan") && strings.HasSuffix(key, "_input") {
				attrs[key] = read(path)
			}
		}
		if len(attrs) > 0 {
			fans = append(fans, record{"name": name, "path": resolve(hw), "device": resolve(filepath.Join(hw, "device")), "attributes": attrs})
		}
		for _, path := range glob(hw, "temp*_input") {
			temps = append(temps, record{"name": name, "path": resolve(path), "millidegreesC": read(path)})
		}
	}
	for _, path := range glob(sys, "class/thermal/cooling_device*") {
		r := record{"path": resolve(path)}
		for _, key := range []string{"type", "cur_state", "max_state"} {
			r[key] = read(filepath.Join(path, key))
		}
		thermal = append(thermal, r)
	}
	for _, path := range glob(sys, "class/pwm/pwmchip*") {
		pwm = append(pwm, record{"path": resolve(path), "channels": read(filepath.Join(path, "npwm"))})
	}
	for _, path := range glob(sys, "bus/pci/devices/*") {
		class, _ := read(filepath.Join(path, "class")).(string)
		if !strings.HasPrefix(class, "0x0106") {
			continue
		}
		var driver any
		if resolved, err := filepath.EvalSymlinks(filepath.Join(path, "driver")); err == nil {
			driver = filepath.Base(resolved)
		}
		sata = append(sata, record{"path": resolve(path), "vendor": read(filepath.Join(path, "vendor")), "device": read(filepath.Join(path, "device")), "driver": driver})
	}
	caps := cooling.DetectCapabilities(root)
	return record{"version": 1, "observedAt": time.Now().UTC().Format(time.RFC3339Nano), "fanControllers": fans, "temperatureSensors": temps, "thermalCoolingDevices": thermal, "pwmControllers": pwm, "sataControllers": sata, "errors": errs, "supportedCooling": map[string]bool{"cpu": caps.CPU, "disk": caps.Disk}, "coolingControl": "unchanged", "fanAssignment": "requires physical verification", "note": "Read-only detection. PWM presence does not prove a connected fan. No PWM export, GPIO, I2C probes or driver changes are performed."}
}
