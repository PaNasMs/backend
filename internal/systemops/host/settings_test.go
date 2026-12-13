package host

import (
	"context"
	"panasms.local/backend/internal/systemops"
	"strings"
	"testing"
)

func TestMachineSettings(t *testing.T) {
	s := machineSettings{Zone: "UTC", Zones: []string{"UTC", "Europe/Warsaw"}, NTP: true, CanNTP: true, SSH: "active", Boot: "enabled"}
	for _, c := range []struct{ action, value, expected string }{
		{"timezone", "Europe/Warsaw", "timedatectl set-timezone Europe/Warsaw"}, {"timezone", "../UTC", ""}, {"ntp", "no", "timedatectl set-ntp no"}, {"ntp", "enabled", ""}, {"clock", "2026-01-01T10:00", ""}, {"ssh", "stop", "systemctl stop ssh.service"}, {"ssh", "enable", ""}, {"ssh", "disable", "systemctl disable ssh.service"}, {"ssh", "restart other", ""}, {"renew-certificate", "fake", ""},
	} {
		args, err := s.command("system."+c.action, map[string]any{"value": c.value})
		if (err == nil) != (c.expected != "") || strings.Join(args, " ") != c.expected {
			t.Fatal(c, err, args)
		}
	}
	s.Socket = true
	if _, err := s.command("system.ssh", map[string]any{"value": "stop"}); err == nil {
		t.Fatal("socket activation")
	}
	s.NTP = false
	if _, err := s.command("system.clock", map[string]any{"value": "2026-02-29T11:23"}); err == nil {
		t.Fatal("invalid date")
	}
	if _, err := s.command("system.clock", map[string]any{"value": "2026-12-13T11:23"}); err != nil {
		t.Fatal(err)
	}
}
func TestAdministrationPlan(t *testing.T) {
	var writes int
	run := func(ctx context.Context, args []string, o systemops.CommandOptions) ([]byte, error) {
		if o.Operation {
			writes++
			return nil, context.Canceled
		}
		if args[1] == "list-timezones" {
			return []byte("UTC\nEurope/Warsaw"), nil
		}
		if args[0] == "timedatectl" {
			return []byte("Timezone=UTC\nNTP=yes\nCanNTP=yes"), nil
		}
		return []byte("LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled"), nil
	}
	p := map[string]any{"value": "Europe/Warsaw"}
	if _, err := configure(context.Background(), "system.timezone", p, nil, false, run); err != nil || writes != 0 {
		t.Fatal(err, writes)
	}
	if _, err := configure(context.Background(), "system.timezone", p, nil, true, run); err == nil || writes != 1 {
		t.Fatal(err, writes)
	}

	noStart := func(ctx context.Context, args []string, o systemops.CommandOptions) ([]byte, error) {
		if o.Operation {
			return nil, nil
		}
		return run(ctx, args, o)
	}
	if _, err := configure(context.Background(), "system.ssh", map[string]any{"value": "start"}, nil, true, noStart); err == nil {
		t.Fatal("skipped SSH start reported success")
	}
}
