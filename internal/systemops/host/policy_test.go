package host

import (
	"context"
	"errors"
	"panasms.local/backend/internal/systemops"
	"strings"
	"testing"
	"time"
)

func TestOSPolicy(t *testing.T) {
	for _, s := range []string{"24:00", "03:45", "reboot", "install", ""} {
		if _, err := policyValue(map[string]any{"schedule": s}); err == nil {
			t.Fatal(s)
		}
	}
	for s, want := range map[string]bool{"Debian-Security:13/stable-security [arm64]": true, "Ubuntu:24.04/noble-security [amd64]": true, "Other:security [amd64]": false, "Debian:13/stable [arm64]": false, "": false} {
		if securityOrigin.MatchString(s) != want {
			t.Fatal(s)
		}
	}
	now := time.Date(2026, 1, 1, 3, 0, 0, 0, time.UTC)
	for _, failure := range []error{errors.New("Could not get lock"), errors.New("Failed to fetch"), nil} {
		calls := 0
		run := func(_ context.Context, args []string, _ systemops.CommandOptions) ([]byte, error) {
			calls++
			if strings.Join(args, " ") != "apt-get --error-on=any update" {
				t.Fatal(args)
			}
			return nil, failure
		}
		for _, s := range []string{"manual", "04:00", "03:00"} {
			err := checkAt(context.Background(), s, now, run)
			if s == "03:00" && err != failure || s != "03:00" && err != nil {
				t.Fatal(err)
			}
		}
		if calls != 1 {
			t.Fatal(calls)
		}
	}
}
