package smart

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"panasms.local/backend/internal/systemops"
	"panasms.local/backend/internal/systemops/disksleep"
	"panasms.local/backend/internal/systemops/storagebase"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

const helper = "/usr/lib/panasms/panasms-system-helper"

var unitName = regexp.MustCompile(`^panasms-smart-[0-9a-f]{16}(?:-short|-long)?\.(?:timer|service)$`)
var legacyCommand = regexp.MustCompile(`(?m)^ExecStart=/usr/sbin/smartctl -t (short|long) (/dev/[a-zA-Z0-9_./:-]+)$`)
var pythonCommand = regexp.MustCompile(`(?m)^ExecStart=/usr/bin/python3 /usr/lib/panasms/management/smart_schedule.py (/dev/disk/by-id/[a-zA-Z0-9_.:-]+) (short|long) ([12]) (\d{4}-\d{2}-\d{2})$`)
var nativeLegacyCommand = regexp.MustCompile(`(?m)^ExecStart=/usr/lib/panasms/panasms-system-helper smart scheduled (/dev/[a-zA-Z0-9_./:-]+) (short|long) 1 -$`)

type transaction struct {
	Before  map[string]*string `json:"before"`
	After   map[string]*string `json:"after"`
	Disable []string           `json:"disable"`
	Restart []string           `json:"restart"`
}

func (s *service) readFile(name string) (*string, error) {
	if !unitName.MatchString(name) {
		return nil, reject("Invalid SMART unit")
	}
	path := filepath.Join(s.units, name)
	st, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != s.owner {
		return nil, reject("Unsafe SMART unit")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	v := string(raw)
	return &v, nil
}
func (s *service) readFiles(base string) (map[string]*string, error) {
	files := map[string]*string{}
	for _, kind := range []string{"", "-short", "-long"} {
		for _, suffix := range []string{".timer", ".service"} {
			name := base + kind + suffix
			v, e := s.readFile(name)
			if e != nil {
				return nil, e
			}
			files[name] = v
		}
	}
	return files, nil
}
func same(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
func ptr(s string) *string   { return &s }
func (s *service) configure(ctx context.Context, a string, p map[string]any, v *plan) error {
	after := map[string]*string{}
	for k, x := range v.files {
		after[k] = x
	}
	test := text(p, "test")
	unit := v.base + "-" + test
	tx := transaction{Before: v.files, After: after}
	if old := v.files[v.base+".service"]; old != nil {
		match := legacyCommand.FindStringSubmatch(*old)
		native := nativeLegacyCommand.FindStringSubmatch(*old)
		if len(match) > 0 && match[1] == test || len(native) > 0 && native[2] == test {
			tx.Disable = append(tx.Disable, v.base+".timer")
			after[v.base+".service"] = nil
			after[v.base+".timer"] = nil
		}
	}
	if a == "smart.unschedule" {
		if v.files[unit+".timer"] != nil {
			tx.Disable = append(tx.Disable, unit+".timer")
		}
		after[unit+".service"] = nil
		after[unit+".timer"] = nil
	} else {
		day, _ := integer(p, "weekday", 0, 6)
		hour, _ := integer(p, "hour", 0, 23)
		weeks := 1
		if _, ok := p["weeks"]; ok {
			weeks, _ = integer(p, "weeks", 1, 2)
		}
		now := s.now()
		start := now.AddDate(0, 0, (day-(int(now.Weekday())+6)%7+7)%7)
		if start.YearDay() == now.YearDay() && start.Year() == now.Year() && now.Hour() >= hour {
			start = start.AddDate(0, 0, 7)
		}
		date := start.Format("2006-01-02")
		metadata, _ := json.Marshal(map[string]any{"test": test, "weekday": day, "hour": hour, "weeks": weeks, "startDate": date})
		after[unit+".service"] = ptr(fmt.Sprintf("[Unit]\nDescription=PaNasMs SMART self-test\n# PaNasMs schedule: %s\n[Service]\nType=oneshot\nExecStart=%s smart scheduled %s %s %d %s\n", metadata, helper, v.stable, test, weeks, date))
		after[unit+".timer"] = ptr(fmt.Sprintf("[Unit]\nDescription=PaNasMs scheduled SMART test\n[Timer]\nOnCalendar=%s *-*-* %02d:00:00\nPersistent=false\n[Install]\nWantedBy=timers.target\n", []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}[day], hour))
		if v.files[unit+".timer"] != nil {
			tx.Disable = append(tx.Disable, unit+".timer")
		}
		tx.Restart = []string{unit + ".timer"}
	}
	return s.commit(ctx, &tx)
}
func (s *service) commit(ctx context.Context, tx *transaction) error {
	if e := storagebase.SecureDirectory(s.root, s.owner, true); e != nil {
		return e
	}
	if e := syncDir(filepath.Dir(s.root)); e != nil {
		return e
	}
	if _, e := os.Lstat(filepath.Join(s.root, "pending.json")); e == nil {
		return reject("A SMART schedule change needs recovery")
	} else if !os.IsNotExist(e) {
		return e
	}
	raw, e := json.Marshal(tx)
	if e != nil {
		return e
	}
	if e = durableWrite(filepath.Join(s.root, "pending.json"), string(raw), 0600); e != nil {
		return e
	}
	return s.recover(ctx)
}
func durableWrite(path, content string, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".smart-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(mode); e == nil {
		_, e = f.WriteString(content)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return syncDir(filepath.Dir(path))
}
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func (s *service) recover(ctx context.Context) error {
	path := filepath.Join(s.root, "pending.json")
	st, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if e = storagebase.SecureDirectory(s.root, s.owner, false); e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != s.owner {
		return reject("Unsafe SMART recovery state")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	var tx transaction
	if e = json.Unmarshal(raw, &tx); e != nil {
		return e
	}
	if len(tx.After) == 0 || len(tx.After) != len(tx.Before) {
		return reject("Invalid SMART recovery state")
	}
	names := []string{}
	for name, want := range tx.After {
		before, ok := tx.Before[name]
		if !ok {
			return reject("Invalid SMART recovery state")
		}
		current, e := s.readFile(name)
		if e != nil {
			return e
		}
		if !same(current, before) && !same(current, want) {
			return reject("SMART unit changed outside the recorded operation; recovery requires review")
		}
		names = append(names, name)
	}
	for _, unit := range append(append([]string{}, tx.Disable...), tx.Restart...) {
		if !unitName.MatchString(unit) || !strings.HasSuffix(unit, ".timer") {
			return reject("Invalid SMART recovery timer")
		}
		if _, ok := tx.After[unit]; !ok {
			return reject("Unrecorded SMART recovery timer")
		}
	}
	for _, unit := range tx.Disable {
		current, err := s.readFile(unit)
		if err != nil {
			return err
		}
		if current == nil {
			continue
		}
		if _, e = s.run(ctx, []string{"systemctl", "disable", "--now", unit}, systemops.CommandOptions{}); e != nil {
			return e
		}
	}
	sort.Strings(names)
	for _, name := range names {
		current, e := s.readFile(name)
		if e != nil {
			return e
		}
		want := tx.After[name]
		if same(current, want) {
			continue
		}
		if !same(current, tx.Before[name]) {
			return reject("SMART unit changed during recovery")
		}
		dest := filepath.Join(s.units, name)
		if want == nil {
			e = os.Remove(dest)
			if os.IsNotExist(e) {
				e = nil
			}
		} else {
			e = durableWrite(dest, *want, 0644)
		}
		if e != nil {
			return e
		}
	}
	if e = syncDir(s.units); e != nil {
		return e
	}
	if _, e = s.run(ctx, []string{"systemctl", "daemon-reload"}, systemops.CommandOptions{}); e != nil {
		return e
	}
	for _, unit := range tx.Restart {
		if _, e = s.run(ctx, []string{"systemctl", "enable", unit}, systemops.CommandOptions{}); e != nil {
			return e
		}
		if _, e = s.run(ctx, []string{"systemctl", "restart", unit}, systemops.CommandOptions{}); e != nil {
			return e
		}
	}
	if e = os.Remove(path); e != nil {
		return e
	}
	return syncDir(s.root)
}
func Migrate(ctx context.Context) error {
	return disksleep.WithStorageLock(func() error {
		s := defaults()
		if e := s.recover(ctx); e != nil {
			return e
		}
		return s.migrate(ctx, false)
	})
}
func Downgrade(ctx context.Context) error {
	return disksleep.WithStorageLock(func() error {
		s := defaults()
		if e := s.recover(ctx); e != nil {
			return e
		}
		return s.migrate(ctx, true)
	})
}

var nativeCommand = regexp.MustCompile(`(?m)^ExecStart=/usr/lib/panasms/panasms-system-helper smart scheduled (/dev/disk/by-id/[a-zA-Z0-9_.:-]+) (short|long) ([12]) (\d{4}-\d{2}-\d{2})$`)

func (s *service) migrate(ctx context.Context, downgrade bool) error {
	paths, e := filepath.Glob(filepath.Join(s.units, "panasms-smart-*.service"))
	if e != nil {
		return e
	}
	tx := transaction{Before: map[string]*string{}, After: map[string]*string{}}
	for _, path := range paths {
		name := filepath.Base(path)
		if !unitName.MatchString(name) {
			continue
		}
		before, e := s.readFile(name)
		if e != nil {
			return e
		}
		if before == nil {
			continue
		}
		after := pythonCommand.ReplaceAllString(*before, "ExecStart="+helper+" smart scheduled ${1} ${2} ${3} ${4}")
		after = legacyCommand.ReplaceAllString(after, "ExecStart="+helper+" smart scheduled ${2} ${1} 1 -")
		if downgrade {
			after = nativeCommand.ReplaceAllString(*before, "ExecStart=/usr/bin/python3 /usr/lib/panasms/management/smart_schedule.py ${1} ${2} ${3} ${4}")
			after = nativeLegacyCommand.ReplaceAllString(after, "ExecStart=/usr/sbin/smartctl -t ${2} ${1}")
		}
		if !downgrade {
			legacyTest := ""
			if m := legacyCommand.FindStringSubmatch(*before); len(m) > 0 {
				legacyTest = m[1]
			}
			if m := nativeLegacyCommand.FindStringSubmatch(*before); len(m) > 0 {
				legacyTest = m[2]
			}
			if legacyTest != "" && !strings.HasSuffix(name, "-short.service") && !strings.HasSuffix(name, "-long.service") {
				stem := strings.TrimSuffix(name, ".service")
				replacement, e := s.readFile(stem + "-" + legacyTest + ".service")
				if e != nil {
					return e
				}
				timer, e := s.readFile(stem + "-" + legacyTest + ".timer")
				if e != nil {
					return e
				}
				recognized := false
				if replacement != nil {
					for _, pattern := range []*regexp.Regexp{pythonCommand, nativeCommand} {
						m := pattern.FindStringSubmatch(*replacement)
						if len(m) > 0 && m[2] == legacyTest {
							recognized = true
						}
					}
				}
				if timer != nil && recognized {
					oldTimer, e := s.readFile(stem + ".timer")
					if e != nil {
						return e
					}
					tx.Before[name] = before
					tx.After[name] = nil
					tx.Before[stem+".timer"] = oldTimer
					tx.After[stem+".timer"] = nil
					if oldTimer != nil {
						tx.Disable = append(tx.Disable, stem+".timer")
					}
					continue
				}
			}
		}
		if after == *before {
			if !downgrade && strings.Contains(after, "smart_schedule.py") || downgrade && strings.Contains(after, helper+" smart scheduled") {
				return reject("Unrecognized legacy SMART schedule; inspect its service before upgrading")
			}
			continue
		}
		tx.Before[name] = before
		tx.After[name] = ptr(after)
	}
	if len(tx.After) == 0 {
		return nil
	}
	// Keep each timer's name, enabled/active state and missed-run policy unchanged.
	return s.commit(ctx, &tx)
}
