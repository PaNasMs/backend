package api

import (
	"panasms.local/backend/internal/management"
	"panasms.local/backend/internal/system"
	"strings"
	"time"
)

type homeSnapshot struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Version    int            `json:"version"`
	ObservedAt int64          `json:"observedAt"`
	Stale      bool           `json:"stale"`
	Scopes     []string       `json:"scopes"`
	Sensors    map[string]any `json:"sensors"`
}

// Publish immutable aggregates from the existing monitoring pass. Never
// expose paths, serials, job names, or an endpoint that initiates a disk read.
func (s *Server) cacheHome(m system.Metrics, storage system.Storage, storageErr error, jobs []management.Job, disks []smartAlertDisk, profile string) {
	values := map[string]any{}
	if m.CPU != nil {
		values["cpu"] = *m.CPU
	}
	if m.MemoryTotal > 0 {
		values["memory"] = float64(m.MemoryUsed) * 100 / float64(m.MemoryTotal)
	}
	if m.SystemTotal > 0 {
		values["systemFree"] = m.SystemAvailable
	}
	if m.CPUTemperature != nil {
		values["temperature"] = *m.CPUTemperature
	}
	if m.CPUFanRPM != nil {
		values["fan"] = *m.CPUFanRPM
	}
	var received, sent float64
	for name, r := range m.Network {
		if name != "lo" {
			received += r.Read
			sent += r.Write
		}
	}
	if len(m.Network) > 0 {
		values["received"] = received
		values["sent"] = sent
	}
	active := 0
	for _, j := range jobs {
		if j.Status == "running" || j.Status == "queued" {
			active++
		}
	}
	values["activeTasks"] = active
	if profile != "" {
		values["coolingProfile"] = profile
		warnings := 0
		for _, d := range disks {
			if d.Health == "warning" || d.Health == "failed" || len(d.Warnings) > 0 {
				warnings++
			}
		}
		if len(disks) > 0 {
			values["diskWarnings"] = warnings
		}
	}
	for _, t := range m.DiskTemperatures {
		if last, ok := values["diskTemperature"].(float64); !ok || t > last {
			values["diskTemperature"] = t
		}
	}
	if storageErr == nil {
		degraded := 0
		for _, a := range storage.Arrays {
			if a.Missing > 0 || (a.Degraded != "" && a.Degraded != "0") {
				degraded++
			}
		}
		values["raidDegraded"] = degraded
		seen := map[string]bool{}
		var total, free float64
		for _, mount := range storage.Mounts {
			target, _ := mount["target"].(string)
			device, _ := mount["maj:min"].(string)
			size, ok := mount["size"].(float64)
			avail, known := mount["avail"].(float64)
			if strings.HasPrefix(target, "/srv/") && ok && known && device != "" && !seen[device] {
				total += size
				free += avail
				seen[device] = true
			}
		}
		if total > 0 {
			values["storageTotal"] = total
			values["storageFree"] = free
		}
	}
	s.homeState.Store(&homeSnapshot{Name: m.Hostname, Version: 1, ObservedAt: m.ObservedAt.Unix(), Sensors: values})
}
func (s *Server) homeData(id string, scopes []string) homeSnapshot {
	result := homeSnapshot{Version: 1}
	if v := s.homeState.Load(); v != nil {
		result = *v
	}
	result.ID = id
	result.Scopes = scopes
	age := time.Now().Unix() - result.ObservedAt
	result.Stale = age > 45 || age < 0
	if result.Stale {
		result.Sensors = map[string]any{}
	}
	return result
}
