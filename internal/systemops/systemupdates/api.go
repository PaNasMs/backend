package systemupdates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"panasms.local/backend/internal/systemops"
)

type queryResult struct {
	Settings          settings          `json:"settings"`
	Installed         map[string]string `json:"installed"`
	Candidate         json.RawMessage   `json:"candidate"`
	CheckedAt         any               `json:"checkedAt"`
	Available         bool              `json:"available"`
	State             state             `json:"state"`
	Busy              bool              `json:"busy"`
	History           []state           `json:"history"`
	RollbackAvailable bool              `json:"rollbackAvailable"`
}
type planResult struct {
	Target       string   `json:"target"`
	Confirmation string   `json:"confirmation"`
	Fingerprint  string   `json:"fingerprint"`
	Details      []string `json:"details"`
}

func IsAction(a string) bool {
	switch a {
	case "system.update.settings", "system.update.check", "system.update.download", "system.update.install", "system.update.rollback":
		return true
	}
	return false
}
func Query(ctx context.Context) (json.RawMessage, error) {
	v, e := defaults().query(ctx)
	if e != nil {
		return nil, e
	}
	return json.Marshal(v)
}
func Plan(ctx context.Context, a string, p map[string]any) (json.RawMessage, error) {
	v, e := defaults().plan(ctx, a, p)
	if e != nil {
		return nil, e
	}
	return json.Marshal(v)
}
func Execute(ctx context.Context, a string, p map[string]any, expected string, authorize func() error) (json.RawMessage, error) {
	return defaults().execute(ctx, a, p, expected, authorize)
}
func exitCode(e error, code int) bool {
	var ex *exec.ExitError
	return errors.As(e, &ex) && ex.ExitCode() == code
}
func (s *service) installed(ctx context.Context) (map[string]string, error) {
	values := map[string]string{}
	for _, name := range packages {
		b, e := s.run(ctx, []string{"dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", name}, commandOptions{})
		if exitCode(e, 1) {
			continue
		}
		if e != nil {
			return nil, e
		}
		f := strings.Fields(string(b))
		if len(f) == 2 && f[0] == "installed" {
			values[name] = f[1]
		}
	}
	return values, nil
}
func (s *service) greater(ctx context.Context, a, b string) (bool, error) {
	_, e := s.run(ctx, []string{"dpkg", "--compare-versions", a, "gt", b}, commandOptions{})
	if exitCode(e, 1) {
		return false, nil
	}
	return e == nil, e
}
func (s *service) query(ctx context.Context) (queryResult, error) {
	q := queryResult{History: []state{}}
	var c catalog
	var b backupState
	var e error
	if e = s.read("catalog.json", &c); e != nil {
		return q, e
	}
	if e = s.read("state.json", &q.State); e != nil {
		return q, e
	}
	if e = s.read("history.json", &q.History); e != nil {
		return q, e
	}
	if e = s.read("backup.json", &b); e != nil {
		return q, e
	}
	if q.Settings, e = s.config(); e != nil {
		return q, e
	}
	if q.Installed, e = s.installed(ctx); e != nil {
		return q, e
	}
	if c.CheckedAt != "" {
		q.CheckedAt = c.CheckedAt
	}
	if c.Channel == q.Settings.Channel && len(c.Releases) > 0 {
		q.Candidate = c.Releases[0]
		var entry release
		if e = json.Unmarshal(q.Candidate, &entry); e != nil {
			return q, e
		}
		old := q.Installed[core]
		if old == "" {
			old = "0"
		}
		if q.Available, e = s.greater(ctx, entry.Version, old); e != nil {
			return q, e
		}
	}
	q.Busy = activePhases[q.State.Phase]
	q.RollbackAvailable = b.Complete && b.PairHash != "" && !q.Busy
	return q, nil
}
func (s *service) plan(ctx context.Context, a string, p map[string]any) (planResult, error) {
	var out planResult
	if !IsAction(a) {
		return out, reject("Unknown operation")
	}
	q, e := s.query(ctx)
	if e != nil {
		return out, e
	}
	if q.Busy {
		return out, reject("A system update operation is already running")
	}
	if q.State.Phase == "recovery-required" && a != "system.update.rollback" {
		return out, reject("Restore the failed update before starting another operation")
	}
	var target any
	switch a {
	case "system.update.settings":
		c, e := decodeSettings(p)
		if e != nil {
			return out, e
		}
		target = c
		out.Target = fmt.Sprintf("{'channel': '%s', 'mode': '%s', 'hour': %d}", c.Channel, c.Mode, c.Hour)
		out.Details = []string{c.Channel, c.Mode, fmt.Sprint(c.Hour)}
	case "system.update.install", "system.update.download":
		if !q.Available {
			return out, reject("No newer PaNasMs version is available in this channel")
		}
		var c release
		if e = json.Unmarshal(q.Candidate, &c); e != nil {
			return out, e
		}
		target = c.Version
		out.Target = c.Version
		out.Details = []string{c.Version, "Only PaNasMs packages are updated. The panel will reconnect automatically."}
		if a == "system.update.install" {
			if e = s.preflight(ctx, c.Version, false); e != nil {
				return out, e
			}
			if e = s.moduleIdle(ctx, true); e != nil {
				return out, e
			}
		}
	case "system.update.rollback":
		if e = s.moduleIdle(ctx, true); e != nil {
			return out, e
		}
		var b backupState
		if e = s.read("backup.json", &b); e != nil {
			return out, e
		}
		if !b.Complete {
			return out, reject("No complete rollback backup is available")
		}
		if b.PairHash == "" {
			return out, reject("This backup predates paired sharing rollback; manual recovery is required")
		}
		h, e := s.moduleHash()
		if e != nil {
			return out, e
		}
		if b.ModuleHash != h {
			return out, reject("Installed modules changed after the backup; automatic rollback is unavailable")
		}
		if q.Installed[core] != b.ToVersion && q.State.Phase != "recovery-required" {
			return out, reject("Rollback backup does not match the installed version")
		}
		if e = s.trustKept(b.Folder); e != nil {
			return out, e
		}
		if q.State.Phase != "recovery-required" {
			if e = s.rollbackDependencies(ctx, b); e != nil {
				return out, e
			}
		}
		target = b.Version
		out.Target = b.Version
		out.Details = []string{b.Version, "Restore previous PaNasMs packages, settings and databases. User files are not restored."}
	default:
		target = q.Settings.Channel
		out.Target = q.Settings.Channel
		out.Details = []string{"Check signed system update catalog"}
	}
	value, e := normalized([]any{target, q.Settings, q.Installed, q.Candidate})
	if e != nil {
		return out, e
	}
	out.Fingerprint, e = systemops.Fingerprint(a, p, value)
	out.Confirmation = out.Target
	return out, e
}
func (s *service) execute(ctx context.Context, a string, p map[string]any, expected string, authorize func() error) (json.RawMessage, error) {
	lock, e := s.locked(ctx)
	if e != nil {
		return nil, systemops.BeforeMutation(e)
	}
	defer lock.Close()
	plan, e := s.plan(ctx, a, p)
	if e != nil {
		return nil, systemops.BeforeMutation(e)
	}
	if expected == "" || plan.Fingerprint != expected {
		return nil, systemops.BeforeMutation(reject("State has changed. Review a new operation plan."))
	}
	if authorize != nil {
		if e = authorize(); e != nil {
			return nil, systemops.BeforeMutation(e)
		}
	}
	if a == "system.update.settings" {
		c, e := decodeSettings(p)
		if e != nil {
			return nil, systemops.BeforeMutation(e)
		}
		b, _ := json.Marshal(c)
		if e = s.writeFile(s.path(configPath), b, 0600); e != nil {
			return nil, e
		}
		if e = s.publish(ctx); e != nil {
			return nil, e
		}
		return json.RawMessage(`{"message":"Update preferences saved"}`), nil
	}
	if e = s.queue(ctx, a, plan.Target); e != nil {
		return nil, e
	}
	return json.RawMessage(`{"message":"System update operation scheduled"}`), nil
}
func (s *service) queue(ctx context.Context, a, version string) error {
	marker, e := s.readFile(s.path(ownerPath), 128)
	if e != nil {
		return e
	}
	if string(marker) != runtimeVersion+"\n" {
		return reject("Finish configuring the native updater before scheduling updates")
	}

	var previous state
	if e := s.read("state.json", &previous); e != nil {
		return e
	}
	id, e := nonce()
	if e != nil {
		return e
	}
	guardID := ""
	if a == "system.update.rollback" {
		var b backupState
		if e = s.read("backup.json", &b); e != nil {
			return e
		}
		guardID, e = s.retryTransaction(b.PairHash)
		if e != nil {
			return e
		}
		if guardID != "" {
			id = guardID
		}
	}
	retry := a == "system.update.rollback" && previous.Phase == "recovery-required"
	runtime, worker := runtimeVersion, ""
	if retry {
		if !transactionID.MatchString(previous.ID) {
			return reject("Invalid retained update transaction")
		}
		if guardID != "" && guardID != previous.ID {
			return reject("Another sharing rollback requires recovery")
		}
		if _, e = s.dispatch("work"); e != nil {
			return e
		}
		id, runtime, worker = previous.ID, previous.Runtime, previous.Worker
	} else {
		worker, e = s.stage()
		if e != nil {
			return e
		}
	}
	if a != "system.update.rollback" || previous.Phase != "recovery-required" {
		if e = s.save("active-units.json", []string{}); e != nil {
			return e
		}
	}
	v := state{ID: id, Operation: strings.TrimPrefix(a, "system.update."), Phase: "queued", StartedAt: s.timestamp(), Version: version, Runtime: runtime, Worker: worker, Retry: retry}
	if retry && runtime == "" {
		v.Phase = "recovery-required"
	}
	if v.Operation != "rollback" {
		q, e := s.query(ctx)
		if e != nil {
			return e
		}
		v.Version = ""
		if len(q.Candidate) > 0 {
			var candidate release
			if e = json.Unmarshal(q.Candidate, &candidate); e != nil {
				return e
			}
			v.Version = candidate.Version
		}
		if v.Operation == "install" || v.Operation == "download" {
			v.Approved = q.Candidate
		}
	}
	if e = s.save("state.json", v); e != nil {
		return e
	}
	if _, e = s.run(ctx, []string{"systemctl", "start", "--no-block", "panasms-update.service"}, commandOptions{Timeout: 30 * time.Second}); e != nil {
		if retry {
			v = previous
		} else {
			v.Phase = "failed"
		}
		v.Error = e.Error()
		v.FinishedAt = s.timestamp()
		if se := s.save("state.json", v); se != nil {
			return errors.Join(e, se)
		}
		return e
	}
	return nil
}
func (s *service) publish(ctx context.Context) error {
	q, e := s.query(ctx)
	if e != nil {
		return e
	}
	version := ""
	if len(q.Candidate) > 0 {
		var c release
		if e = json.Unmarshal(q.Candidate, &c); e != nil {
			return e
		}
		version = c.Version
	}
	return s.save("public.json", map[string]any{"available": q.Available, "version": version, "phase": q.State.Phase, "id": q.State.ID, "error": q.State.Error})
}
func (s *service) phase(ctx context.Context, phase, version string) error {
	var v state
	if e := s.read("state.json", &v); e != nil {
		return e
	}
	v.Phase = phase
	if version != "" {
		v.Version = version
	}
	if e := s.save("state.json", v); e != nil {
		return e
	}
	return s.publish(ctx)
}

type finalizedError struct{ cause error }

func (e *finalizedError) Error() string {
	return "Update outcome committed; reporting failed: " + e.cause.Error()
}
func (e *finalizedError) Unwrap() error { return e.cause }
func (s *service) finish(ctx context.Context, phase string, cause error) (result error) {
	var v state
	if e := s.read("state.json", &v); e != nil {
		return e
	}
	v.Phase = phase
	v.FinishedAt = s.timestamp()
	v.Approved = nil
	v.Error = ""
	if cause != nil {
		v.Error = cause.Error()
	}
	if e := s.save("state.json", v); e != nil {
		return e
	}
	defer func() {
		if result != nil {
			result = &finalizedError{result}
		}
	}()
	var h []state
	if e := s.read("history.json", &h); e != nil {
		return e
	}
	h = append([]state{v}, h...)
	if len(h) > 30 {
		h = h[:30]
	}
	if e := s.save("history.json", h); e != nil {
		return e
	}
	if phase == "rolled-back" {
		var b backupState
		if e := s.read("backup.json", &b); e != nil {
			return e
		}
		b.Complete = false
		if e := s.save("backup.json", b); e != nil {
			return e
		}
	}
	return s.publish(ctx)
}
func (s *service) moduleHash() (string, error) {
	b, e := s.readFile(s.path("/var/lib/panasms-modules/registry.json"), 16<<20)
	if e != nil && !os.IsNotExist(e) {
		return "", e
	}
	return hash(b), nil
}
