package host

import (
	"context"
	"os"
	"panasms.local/backend/internal/systemops"
	"regexp"
	"strings"
	"time"
)

const policyPath = "/etc/panasms/os-check"

var schedulePattern = regexp.MustCompile("^(manual|([01][0-9]|2[0-3]):00)$")
var securityOrigin = regexp.MustCompile(`(^|, *)(Debian-Security:[^ ,]+|Ubuntu:[^ ,]+/[a-z0-9.-]+-security)( |,|$)`)

func schedule() (string, error) {
	b, err := os.ReadFile(policyPath)
	if os.IsNotExist(err) {
		return "manual", nil
	}
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if !schedulePattern.MatchString(s) {
		return "", reject("Invalid OS check schedule")
	}
	return s, nil
}

func policyValue(params map[string]any) (string, error) {
	s, _ := params["schedule"].(string)
	if len(params) != 1 || !schedulePattern.MatchString(s) {
		return "", reject("Invalid OS check schedule")
	}
	return s, nil
}

func ScheduledCheck(ctx context.Context) error {
	s, err := schedule()
	if err != nil {
		return err
	}
	return checkAt(ctx, s, time.Now(), systemops.Command)
}
func checkAt(ctx context.Context, s string, now time.Time, run settingsCommand) error {
	if s != now.Format("15:00") {
		return nil
	}
	_, err := run(ctx, []string{"apt-get", "--error-on=any", "update"}, systemops.CommandOptions{Timeout: 30 * time.Minute})
	return err
}
