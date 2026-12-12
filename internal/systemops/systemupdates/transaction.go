package systemupdates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

func sameRelease(a, b json.RawMessage) bool {
	x, e := normalized(a)
	if e != nil {
		return false
	}
	y, e := normalized(b)
	if e != nil {
		return false
	}
	left, _ := json.Marshal(x)
	right, _ := json.Marshal(y)
	return string(left) == string(right)
}
func (s *service) work(ctx context.Context) error {
	lock, e := s.locked(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	var v state
	if e = s.read("state.json", &v); e != nil {
		return e
	}
	if v.Phase != "queued" {
		return nil
	}
	if v.Runtime != runtimeVersion {
		return reject("The journal is owned by a different updater")
	}
	s.wait(4 * time.Second)
	units := []string{}
	mutated := false
	var releaseMaintenance func()
	defer func() {
		if releaseMaintenance != nil {
			releaseMaintenance()
		}
	}()
	acquire := func() error { var e error; releaseMaintenance, e = s.maintenance(ctx, true); return e }
	e = func() error {
		if v.Operation == "rollback" {
			var b backupState
			if e := s.read("backup.json", &b); e != nil {
				return e
			}
			if e := s.preflightPolicy(ctx, b.Version, true, v.Retry); e != nil {
				return e
			}
			if e := s.trustKept(b.Folder); e != nil {
				return e
			}
			if !v.Retry {
				if e := s.rollbackDependencies(ctx, b); e != nil {
					return e
				}
			}
			var e error
			units, e = s.services(ctx)
			if e != nil {
				return e
			}
			cooling, e := s.active(ctx, "panasms-cooling.service")
			if e != nil {
				return e
			}
			if cooling {
				units = append(units, "panasms-cooling.service")
			}
			if v.Retry {
				var retained []string
				if e = s.read("active-units.json", &retained); e != nil {
					return e
				}
				for _, unit := range retained {
					if !slices.Contains(units, unit) {
						units = append(units, unit)
					}
				}
			}
			if e = s.save("active-units.json", units); e != nil {
				return e
			}
			if e = s.stopTerminals(ctx, units); e != nil {
				return e
			}
			if e = s.moduleIdle(ctx, false); e != nil {
				return e
			}
			if e = acquire(); e != nil {
				return e
			}
			if e = s.moduleIdle(ctx, false); e != nil {
				return e
			}
			if e = s.preflightPolicy(ctx, b.Version, true, v.Retry); e != nil {
				return e
			}
			if e = s.trustKept(b.Folder); e != nil {
				return e
			}
			mutated = true
			s.env = append(s.env, "PANASMS_UPDATE_TRANSACTION="+v.ID)
			if _, e = s.restore(ctx, false); e != nil {
				return e
			}
			return s.finish(ctx, "rolled-back", nil)
		}
		if v.Operation != "check" && v.Operation != "download" && v.Operation != "install" {
			return reject("Unknown update operation")
		}
		data, e := s.check(ctx)
		if e != nil {
			return e
		}
		if v.Operation == "check" {
			return s.finish(ctx, "checked", nil)
		}
		if len(data.Releases) == 0 {
			return reject("No release is available in this channel")
		}
		if len(v.Approved) == 0 || !sameRelease(v.Approved, data.Releases[0]) {
			var invalidated state
			if e = s.read("state.json", &invalidated); e != nil {
				return e
			}
			invalidated.ApprovalInvalidated = true
			if e = s.save("state.json", invalidated); e != nil {
				return e
			}
			return reject("The release changed after approval. Review a new operation plan.")
		}
		var entry release
		if e = json.Unmarshal(data.Releases[0], &entry); e != nil {
			return e
		}
		current, e := s.installed(ctx)
		if e != nil {
			return e
		}
		newer, e := s.greater(ctx, entry.Version, current[core])
		if e != nil {
			return e
		}
		if !newer {
			return reject("No newer PaNasMs version is available in this channel")
		}
		downloads, e := s.download(ctx, entry)
		if e != nil {
			return e
		}
		if v.Operation == "download" {
			return s.finish(ctx, "downloaded", nil)
		}
		if !entry.RollbackCompatible || entry.RequiresReboot {
			return reject("This release requires manual maintenance")
		}
		paths := []string{}
		for _, name := range packages {
			if path := downloads[name]; path != "" {
				paths = append(paths, path)
			}
		}
		if e = s.phase(ctx, "preparing", ""); e != nil {
			return e
		}
		if e = s.preflight(ctx, entry.Version, true); e != nil {
			return e
		}
		if e = s.aptPlan(ctx, paths, downloads); e != nil {
			return e
		}
		if _, e = s.run(ctx, append([]string{"apt-get", "--download-only", "--yes", "--no-remove", "install"}, paths...), commandOptions{Timeout: 1800 * time.Second}); e != nil {
			return e
		}
		units, e = s.services(ctx)
		if e != nil {
			return e
		}
		keep := []string{}
		active, e := s.active(ctx, "panasms-cooling.service")
		if e != nil {
			return e
		}
		if active {
			keep = append(keep, "panasms-cooling.service")
		}
		resume := append(slices.Clone(units), keep...)
		if e = s.save("active-units.json", resume); e != nil {
			return e
		}
		if e = s.stopTerminals(ctx, units); e != nil {
			return e
		}
		if e = s.moduleIdle(ctx, false); e != nil {
			return e
		}
		if e = acquire(); e != nil {
			return e
		}
		if e = s.moduleIdle(ctx, false); e != nil {
			return e
		}
		if e = s.preflight(ctx, entry.Version, true); e != nil {
			return e
		}
		if e = s.stop(ctx, units); e != nil {
			return e
		}
		if e = s.backup(ctx, resume); e != nil {
			return e
		}
		if e = s.phase(ctx, "installing", ""); e != nil {
			return e
		}
		mutated = true
		s.env = append(s.env, "PANASMS_UPDATE_TRANSACTION="+v.ID)
		if _, e = s.run(ctx, append([]string{"apt-get", "--yes", "--no-remove", "-o", "Dpkg::Options::=--force-confold", "install"}, paths...), commandOptions{Timeout: 1800 * time.Second}); e != nil {
			return e
		}
		if e = s.phase(ctx, "verifying", ""); e != nil {
			return e
		}
		if e = s.start(ctx, resume, false); e != nil {
			return e
		}
		if e = s.healthy(ctx); e != nil {
			return e
		}
		current, e = s.installed(ctx)
		if e != nil {
			return e
		}
		for name := range downloads {
			if current[name] != entry.Version {
				return reject("Installed version does not match the requested update")
			}
		}
		for _, unit := range keep {
			ok, e := s.active(ctx, unit)
			if e != nil {
				return e
			}
			if !ok {
				return reject("Independent service did not restart after the update: " + unit)
			}
		}
		if e = s.finish(ctx, "complete", nil); e != nil {
			return e
		}
		cleanupWarning(s.cleanup())
		return nil
	}()
	if e == nil {
		return nil
	}
	var finalized *finalizedError
	if errors.As(e, &finalized) {
		return e
	}
	if mutated {
		// A failed manual restore is never repeated implicitly in the same process.
		if v.Operation != "rollback" {
			if _, re := s.restore(ctx, false); re == nil {
				return s.finish(ctx, "rolled-back", e)
			} else {
				e = fmt.Errorf("%w; recovery: %v", e, re)
			}
		}
		return errors.Join(e, s.finish(ctx, "recovery-required", e))
	}
	if v.Retry {
		return errors.Join(e, s.finish(ctx, "recovery-required", e))
	}
	if len(units) > 0 {
		if se := s.start(ctx, units, false); se != nil {
			e = errors.Join(e, se)
		}
	}
	return errors.Join(e, s.finish(ctx, "failed", e))
}
func (s *service) recover(ctx context.Context, boot, retry bool) error {
	lock, e := s.locked(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	var v state
	if e = s.read("state.json", &v); e != nil {
		return e
	}
	if v.Runtime != runtimeVersion {
		return reject("The journal is owned by a different updater")
	}
	if retry && v.Phase != "recovery-required" {
		return reject("No failed rollback requires an explicit retry")
	}
	if v.Phase == "installing" || v.Phase == "verifying" || v.Phase == "rolling-back" || retry {
		var units []string
		e = func() error {
			unlock, e := s.maintenance(ctx, false)
			if e != nil {
				return e
			}
			defer unlock()
			s.env = append(s.env, "PANASMS_UPDATE_TRANSACTION="+v.ID)
			if retry {
				var b backupState
				if e = s.read("backup.json", &b); e != nil {
					return e
				}
				if e = s.trustKept(b.Folder); e != nil {
					return e
				}
			}
			units, e = s.restore(ctx, boot)
			return e
		}()
		if e == nil && boot {
			e = s.start(ctx, units, true)
		}
		if e != nil {
			return errors.Join(e, s.finish(ctx, "recovery-required", e))
		}
		message := "Interrupted update restored during recovery"
		if retry {
			message = "Failed rollback retried by administrator"
		}
		return s.finish(ctx, "rolled-back", errors.New(message))
	}
	if v.Retry && activePhases[v.Phase] {
		return s.finish(ctx, "recovery-required", errors.New("Rollback retry interrupted before restoration; explicit recovery is still required"))
	}
	if activePhases[v.Phase] {
		var units []string
		if e = s.read("active-units.json", &units); e != nil {
			return e
		}
		if e = s.start(ctx, units, boot); e != nil {
			return e
		}
		return s.finish(ctx, "failed", errors.New("Update interrupted before package installation; previous version retained"))
	}
	return nil
}
func (s *service) tick(ctx context.Context) error {
	lock, e := s.locked(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	q, e := s.query(ctx)
	if e != nil {
		return e
	}
	if q.Busy || q.State.Phase == "recovery-required" {
		return nil
	}
	var c catalog
	if e = s.read("catalog.json", &c); e != nil {
		return e
	}
	checked, e := time.Parse(time.RFC3339Nano, c.CheckedAt)
	action := ""
	version := ""
	if e != nil || c.Channel != q.Settings.Channel || s.now().Sub(checked) > 24*time.Hour {
		action = "system.update.check"
	} else {
		if !q.Available || q.Settings.Mode == "notify" {
			return nil
		}
		var entry release
		if e = json.Unmarshal(q.Candidate, &entry); e != nil {
			return e
		}
		version = entry.Version
		for _, h := range q.History {
			if !h.ApprovalInvalidated && (h.Operation == "install" || h.Operation == "download" || h.Operation == "rollback") && h.Version == version && (h.Phase == "failed" || h.Phase == "rolled-back" || h.Phase == "recovery-required") {
				return nil
			}
		}
		if q.Settings.Mode == "download" {
			var downloaded struct {
				Version string `json:"version"`
			}
			if e = s.read("downloaded.json", &downloaded); e != nil {
				return e
			}
			if downloaded.Version != version {
				action = "system.update.download"
			}
		} else if s.now().Hour() == q.Settings.Hour {
			action = "system.update.install"
		}
	}
	if action == "" {
		return nil
	}
	if _, e = s.plan(ctx, action, map[string]any{}); e != nil {
		return e
	}
	return s.queue(ctx, action, version)
}
