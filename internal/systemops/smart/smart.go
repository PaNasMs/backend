package smart

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"panasms.local/backend/internal/systemops"
	"panasms.local/backend/internal/systemops/disksleep"
	"panasms.local/backend/internal/systemops/storagebase"
	"panasms.local/backend/internal/systemops/storagequery"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func reject(s string) error                  { return &systemops.Rejected{Message: s} }
func text(p map[string]any, k string) string { s, _ := p[k].(string); return s }
func IsAction(a string) bool {
	switch a {
	case "smart.short", "smart.long", "smart.abort", "smart.schedule", "smart.unschedule":
		return true
	}
	return false
}

type service struct {
	units, root, byID string
	owner             int
	now               func() time.Time
	load              func(context.Context) (*storagequery.Preflight, error)
	identity          func(*storagequery.Preflight, string) (storagequery.StorageIdentity, error)
	resolve           func(string) (string, error)
	busy              func(string) (bool, error)
	run               func(context.Context, []string, systemops.CommandOptions) ([]byte, error)
}

func defaults() *service {
	return &service{units: "/etc/systemd/system", root: "/var/lib/panasms-agent/smart", byID: "/dev/disk/by-id", now: time.Now, load: storagequery.LoadPreflight, identity: func(p *storagequery.Preflight, t string) (storagequery.StorageIdentity, error) { return p.Identity(t) }, resolve: filepath.EvalSymlinks, busy: disksleep.BusyArrays, run: systemops.Command}
}

type plan struct {
	target, base, stable, fingerprint string
	identity                          storagequery.StorageIdentity
	files                             map[string]*string
	details                           []string
}

func (v *plan) public() (json.RawMessage, error) {
	return json.Marshal(map[string]any{"target": v.target, "confirmation": v.target, "fingerprint": v.fingerprint, "details": v.details})
}
func integer(p map[string]any, k string, lo, hi int) (int, error) {
	raw, ok := p[k].(json.Number)
	if !ok {
		return 0, reject("Invalid schedule")
	}
	n, e := strconv.Atoi(string(raw))
	if e != nil || n < lo || n > hi {
		return 0, reject("Invalid schedule")
	}
	return n, nil
}
func validateSchedule(p map[string]any) error {
	if text(p, "test") != "short" && text(p, "test") != "long" {
		return reject("Select a test type")
	}
	for k, hi := range map[string]int{"weekday": 6, "hour": 23} {
		if _, e := integer(p, k, 0, hi); e != nil {
			return e
		}
	}
	if _, ok := p["weeks"]; ok {
		_, e := integer(p, "weeks", 1, 2)
		return e
	}
	return nil
}
func (s *service) prepare(ctx context.Context, a string, p map[string]any) (*plan, error) {
	if !IsAction(a) {
		return nil, reject("Unknown SMART action")
	}
	if a == "smart.schedule" {
		if e := validateSchedule(p); e != nil {
			return nil, e
		}
	}
	if a == "smart.unschedule" && text(p, "test") != "short" && text(p, "test") != "long" {
		return nil, reject("Select a test type")
	}
	target, e := s.resolve(text(p, "target"))
	if e != nil {
		return nil, e
	}
	pf, e := s.load(ctx)
	if e != nil {
		return nil, e
	}
	row := pf.Inventory.Rows[target]
	if row == nil || row["type"] != "disk" || text(row, "serial") == "" {
		return nil, reject("SMART requires a physical disk with a serial number")
	}
	id, e := s.identity(pf, target)
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256([]byte(text(row, "serial")))
	v := &plan{target: target, base: fmt.Sprintf("panasms-smart-%x", sum[:8]), identity: id, details: []string{"The test may wake the disk", target}}
	v.files, e = s.readFiles(v.base)
	if e != nil {
		return nil, e
	}
	if a == "smart.schedule" || a == "smart.unschedule" {
		v.details = []string{"SMART tests wake disks; busy arrays and running tests are skipped", target}
	}
	if a == "smart.schedule" {
		links, e := filepath.Glob(filepath.Join(s.byID, "ata-*"))
		if e != nil {
			return nil, e
		}
		for _, link := range links {
			if strings.Contains(filepath.Base(link), "-part") {
				continue
			}
			resolved, e := s.resolve(link)
			if e == nil && resolved == target {
				v.stable = link
				break
			}
		}
		if v.stable == "" {
			return nil, reject("No stable ATA ID")
		}
		if !stableID.MatchString(v.stable) {
			return nil, reject("Unsupported device ID")
		}
	}
	raw, e := json.Marshal([]any{v.identity, v.files, v.stable})
	if e != nil {
		return nil, e
	}
	var state any
	if e = systemops.Decode(raw, &state); e != nil {
		return nil, e
	}
	v.fingerprint, e = systemops.Fingerprint(a, p, state)
	return v, e
}

var stableID = regexp.MustCompile(`^/dev/disk/by-id/[a-zA-Z0-9_.:-]+$`)

func Plan(ctx context.Context, a string, p map[string]any) (json.RawMessage, error) {
	v, e := defaults().prepare(ctx, a, p)
	if e != nil {
		return nil, e
	}
	return v.public()
}
func Query(ctx context.Context, target string) (json.RawMessage, error) {
	return defaults().query(ctx, target)
}
func (s *service) query(ctx context.Context, target string) (json.RawMessage, error) {
	target, e := s.resolve(target)
	if e != nil {
		return nil, e
	}
	pf, e := s.load(ctx)
	if e != nil {
		return nil, e
	}
	if row := pf.Inventory.Rows[target]; row == nil || row["type"] != "disk" {
		return nil, reject("Select a physical disk")
	}
	codes := make([]int, 256)
	for i := range codes {
		codes[i] = i
	}
	raw, e := s.run(ctx, []string{"smartctl", "-n", "standby,3,5", "-a", "-j", target}, systemops.CommandOptions{Accepted: codes})
	if e != nil {
		return nil, e
	}
	if !json.Valid(raw) {
		return nil, reject("Invalid SMART response")
	}
	return raw, nil
}
func smartCodes() []int {
	codes := []int{}
	for i := 0; i < 256; i += 8 {
		codes = append(codes, i)
	}
	return codes
}
func Execute(ctx context.Context, a string, p map[string]any, expected string, authorize func() error, r *systemops.Reporter) (json.RawMessage, error) {
	s := defaults()
	var result json.RawMessage
	domain, e := storagebase.DomainLock(ctx)
	if e != nil {
		return nil, systemops.BeforeMutation(e)
	}
	defer domain.Close()
	e = disksleep.WithStorageLock(func() error {
		if authorize != nil {
			if e := authorize(); e != nil {
				return systemops.BeforeMutation(e)
			}
		}
		if a == "smart.schedule" || a == "smart.unschedule" {
			if e := s.recover(ctx); e != nil {
				return e
			}
		}
		v, e := s.prepare(ctx, a, p)
		if e != nil {
			return systemops.BeforeMutation(e)
		}
		if expected == "" || v.fingerprint != expected {
			return systemops.BeforeMutation(reject("State has changed. Review a new operation plan."))
		}
		if authorize != nil {
			if e = authorize(); e != nil {
				return systemops.BeforeMutation(e)
			}
		}
		if a == "smart.schedule" || a == "smart.unschedule" {
			if e = storagebase.CheckPendingRoots("smart", v.target, v.identity); e != nil {
				return systemops.BeforeMutation(e)
			}
			e = s.configure(ctx, a, p, v)
		} else {
			var device storagequery.DeviceIdentity
			for _, d := range v.identity.Devices {
				if d.Path == v.target {
					device = d
				}
			}
			pin, err := storagebase.PinDevice(device)
			if err != nil {
				return systemops.BeforeMutation(err)
			}
			defer pin.Close()
			args := []string{"smartctl", "-X", pin.Path()}
			if a != "smart.abort" {
				args = []string{"smartctl", "-t", strings.TrimPrefix(a, "smart."), pin.Path()}
			}
			_, e = s.run(ctx, args, systemops.CommandOptions{Accepted: smartCodes(), Operation: true, Reporter: r})
		}
		if e != nil {
			return e
		}
		result, _ = json.Marshal(map[string]any{"message": "Operation complete. Background synchronization or SMART testing is shown in device status.", "target": v.target})
		return nil
	})
	return result, e
}
func due(now, start time.Time, weeks int) bool {
	a := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	b := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)
	days := int(a.Sub(b).Hours() / 24)
	return days >= 0 && days%(weeks*7) == 0
}
func Scheduled(ctx context.Context, device, test string, weeks int, date string) error {
	if test != "short" && test != "long" || weeks != 1 && weeks != 2 {
		return reject("Invalid schedule")
	}
	s := defaults()
	if date != "-" {
		start, e := time.Parse("2006-01-02", date)
		if e != nil {
			return e
		}
		if !due(s.now(), start, weeks) {
			return nil
		}
	}
	return disksleep.WithStorageLock(func() error { return s.scheduled(ctx, device, test) })
}
func (s *service) scheduled(ctx context.Context, device, test string) error {
	target, e := s.resolve(device)
	if e != nil {
		return e
	}
	pf, e := s.load(ctx)
	if e != nil {
		return e
	}
	row := pf.Inventory.Rows[target]
	if row == nil || row["type"] != "disk" {
		return reject("Disk unavailable")
	}
	busy, e := s.busy(text(row, "kname"))
	if e != nil {
		return e
	}
	if busy {
		return nil
	}
	id, e := s.identity(pf, target)
	if e != nil {
		return e
	}
	var disk storagequery.DeviceIdentity
	for _, d := range id.Devices {
		if d.Path == target {
			disk = d
		}
	}
	pin, e := storagebase.PinDevice(disk)
	if e != nil {
		return e
	}
	defer pin.Close()
	return s.startScheduled(ctx, pin.Path(), test, pin.Verify)
}
func (s *service) startScheduled(ctx context.Context, target, test string, verify func() error) error {
	raw, e := s.run(ctx, []string{"smartctl", "-c", "-j", target}, systemops.CommandOptions{Accepted: smartCodes()})
	if e != nil {
		return e
	}
	var status struct {
		ATA struct {
			Test struct {
				Status struct {
					Value int `json:"value"`
				} `json:"status"`
			} `json:"self_test"`
		} `json:"ata_smart_data"`
	}
	if e = json.Unmarshal(raw, &status); e != nil {
		return e
	}
	if status.ATA.Test.Status.Value&0xf0 == 0xf0 {
		return nil
	}
	if e = verify(); e != nil {
		return e
	}
	_, e = s.run(ctx, []string{"smartctl", "-t", test, target}, systemops.CommandOptions{Accepted: smartCodes(), Operation: true})
	return e
}
