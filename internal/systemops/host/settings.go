package host

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"panasms.local/backend/internal/systemops"
	"panasms.local/backend/internal/systemops/networknative"
	"panasms.local/backend/internal/systemops/systemupdates"
)

type settingsCommand func(context.Context, []string, systemops.CommandOptions) ([]byte, error)

type machineSettings struct {
	Zone        string                        `json:"zone"`
	Zones       []string                      `json:"zones"`
	Now         string                        `json:"now"`
	NTP         bool                          `json:"ntp"`
	CanNTP      bool                          `json:"canNtp"`
	Synced      bool                          `json:"synced"`
	SSH         string                        `json:"ssh"`
	Boot        string                        `json:"boot"`
	Socket      bool                          `json:"socket"`
	Certificate systemupdates.CertificateInfo `json:"certificate"`
}

func properties(out []byte) map[string]string {
	result := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			result[k] = v
		}
	}
	return result
}
func readSettings(ctx context.Context, run settingsCommand) (machineSettings, error) {
	var s machineSettings
	get := func(args ...string) ([]byte, error) {
		return run(ctx, args, systemops.CommandOptions{Timeout: 10 * time.Second})
	}
	raw, err := get("timedatectl", "show", "-p", "Timezone", "-p", "NTP", "-p", "CanNTP", "-p", "NTPSynchronized")
	if err != nil {
		return s, err
	}
	p := properties(raw)
	if p["Timezone"] == "" || p["NTP"] == "" || p["CanNTP"] == "" {
		return s, reject("Clock status unavailable")
	}
	s.Zone = p["Timezone"]
	s.NTP = p["NTP"] == "yes"
	s.CanNTP = p["CanNTP"] == "yes"
	s.Synced = p["NTPSynchronized"] == "yes"
	s.Now = time.Now().UTC().Format(time.RFC3339)
	raw, err = get("timedatectl", "list-timezones", "--no-pager")
	if err != nil {
		return s, err
	}
	s.Zones = strings.Fields(string(raw))
	if len(s.Zones) == 0 {
		return s, reject("Time zones unavailable")
	}
	if !slices.Contains(s.Zones, s.Zone) {
		s.Zones = append(s.Zones, s.Zone)
	}
	for _, unit := range []string{"ssh.service", "ssh.socket"} {
		raw, err = get("systemctl", "show", "--property=LoadState,ActiveState,UnitFileState", unit)
		if err != nil {
			return s, err
		}
		st := properties(raw)
		if unit == "ssh.socket" {
			s.Socket = st["ActiveState"] == "active" || strings.HasPrefix(st["UnitFileState"], "enabled")
			continue
		}
		s.SSH = st["ActiveState"]
		s.Boot = st["UnitFileState"]
		if st["LoadState"] != "loaded" {
			s.SSH = "unavailable"
			s.Boot = "unavailable"
		}
	}
	s.Certificate = systemupdates.LocalCertificate()
	return s, nil
}

func (s machineSettings) command(action string, params map[string]any) ([]string, error) {
	value, ok := params["value"].(string)
	if !ok || len(params) != 1 {
		return nil, reject("Invalid system setting")
	}
	switch action {
	case "system.timezone":
		if value != s.Zone && slices.Contains(s.Zones, value) {
			return []string{"timedatectl", "set-timezone", value}, nil
		}
	case "system.ntp":
		if s.CanNTP && (value == "yes" && !s.NTP || value == "no" && s.NTP) {
			return []string{"timedatectl", "set-ntp", value}, nil
		}
	case "system.clock":
		if _, err := time.Parse("2006-01-02T15:04", value); err == nil && !s.NTP && len(value) == 16 {
			return []string{"timedatectl", "set-time", strings.Replace(value, "T", " ", 1) + ":00"}, nil
		}
	case "system.ssh":
		if !s.Socket && s.SSH != "unavailable" && (value == "start" && (s.SSH == "inactive" || s.SSH == "failed") || value == "stop" && s.SSH == "active" || value == "enable" && s.Boot == "disabled" || value == "disable" && s.Boot == "enabled") {
			return []string{"systemctl", value, "ssh.service"}, nil
		}
	case "system.renew-certificate":
		if s.Certificate.Renewable && value == s.Certificate.Fingerprint {
			return nil, nil
		}
	}
	return nil, reject("Setting unavailable or already applied")
}

func configure(ctx context.Context, action string, p map[string]any, r *systemops.Reporter, execute bool, run settingsCommand) (json.RawMessage, error) {
	if action == "system.clock" || action == "system.ntp" {
		unlock, err := networknative.GuardClock()
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	s, err := readSettings(ctx, run)
	if err != nil {
		return nil, err
	}
	args, err := s.command(action, p)
	if err != nil {
		return nil, err
	}
	if !execute {
		s.Now = ""
		s.Synced = false
		s.Zones = nil
		fp, err := fingerprint(action, p, s)
		if err != nil {
			return nil, err
		}
		return marshal(map[string]any{"target": p["value"], "confirmation": p["value"], "details": []any{action, p["value"]}, "fingerprint": fp})
	}
	if action == "system.renew-certificate" {
		err = systemupdates.RenewLocalCertificate(s.Certificate.Fingerprint)
	} else {
		_, err = run(ctx, args, systemops.CommandOptions{Operation: true, Reporter: r})
	}
	if err != nil {
		return nil, err
	}
	if action == "system.ssh" {
		next, err := readSettings(ctx, run)
		if err != nil {
			return nil, err
		}
		if next.Socket || !(args[1] == "start" && next.SSH == "active" || args[1] == "stop" && next.SSH == "inactive" || args[1] == "enable" && next.Boot == "enabled" || args[1] == "disable" && next.Boot == "disabled") {
			return nil, reject("SSH did not reach the requested state")
		}
	}
	return marshal(map[string]any{"message": "System setting applied"})
}
