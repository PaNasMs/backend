package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"panasms.local/backend/internal/systemops"
	"panasms.local/backend/internal/systemops/accounts"
	"panasms.local/backend/internal/systemops/disksleep"
	"panasms.local/backend/internal/systemops/folders"
	"panasms.local/backend/internal/systemops/host"
	"panasms.local/backend/internal/systemops/hostname"
	"panasms.local/backend/internal/systemops/localmounts"
	"panasms.local/backend/internal/systemops/luks"
	"panasms.local/backend/internal/systemops/modulelifecycle"
	"panasms.local/backend/internal/systemops/network"
	"panasms.local/backend/internal/systemops/networkaccess"
	"panasms.local/backend/internal/systemops/networkmounts"
	"panasms.local/backend/internal/systemops/partitionfs"
	"panasms.local/backend/internal/systemops/raid"
	"panasms.local/backend/internal/systemops/smart"
	"panasms.local/backend/internal/systemops/snapshots"
	"panasms.local/backend/internal/systemops/storagebase"
	"panasms.local/backend/internal/systemops/systemupdates"
	"panasms.local/backend/internal/systemops/webaccess"
	"strings"
	"time"
)

func recoverOperation(ctx context.Context, req *systemops.Request) (json.RawMessage, error) {
	checks := []map[string]any{}
	route := "/"
	message := "Review the current state below. The interrupted operation has not been repeated."
	var next any
	add := func(label string, value any) { checks = append(checks, map[string]any{"label": label, "value": value}) }
	target, _ := req.Params["target"].(string)
	switch {
	case systemupdates.IsAction(req.Action):
		raw, err := systemupdates.Query(ctx)
		if err != nil {
			return nil, err
		}
		var state struct {
			Installed         map[string]string `json:"installed"`
			State             json.RawMessage   `json:"state"`
			RollbackAvailable bool              `json:"rollbackAvailable"`
		}
		if err = json.Unmarshal(raw, &state); err != nil {
			return nil, err
		}
		var journal struct {
			Phase string `json:"phase"`
		}
		if err = json.Unmarshal(state.State, &journal); err != nil {
			return nil, err
		}
		add("Installed packages", state.Installed)
		add("Update journal", state.State)
		add("Backup available", state.RollbackAvailable)
		route = "/settings/updates"
		if journal.Phase == "recovery-required" && state.RollbackAvailable {
			next = "system.update.rollback"
		}
		message = "The independent update worker owns installation recovery. Review its journal and backup before retrying; this check does not start or repeat an update."

	case smart.IsAction(req.Action):
		route = "/storage/disks"
		raw, err := smart.Query(ctx, target)
		if err == nil {
			add("SMART state", raw)
		} else {
			add("SMART state", "Unavailable. Inspect the disk before requesting another test.")
		}
		add("Target", target)
		message = "The interrupted SMART test has not been repeated. Inspect disk status and configured schedules before retrying. Pending schedule configuration is recovered at agent startup or by the next schedule operation. If recovery fails, inspect the agent log and run /usr/lib/panasms/panasms-system-helper smart migrate after resolving the conflict."
	case req.Action == "disk.sleep":
		route = "/storage/disks"
		var state bytes.Buffer
		if err := disksleep.Command("query", nil, &state); err != nil {
			add("Disk sleep", "Unavailable. Review and save a valid timeout to replace invalid configuration.")
		} else {
			add("Disk sleep", json.RawMessage(state.Bytes()))
		}
		message = "Review the configured timeout and service status. The interrupted change has not been repeated."
	case snapshots.IsAction(req.Action):
		return snapshots.Recovery(ctx, target, req.Params)
	case luks.IsAction(req.Action):
		route = "/storage/disks"
		add("Target", target)
		state, err := luks.Query(ctx, target)
		if err == nil {
			add("Encryption state", state)
		} else {
			add("Encryption state", "Unavailable. Inspect the device, header and active mappings.")
		}
		message = "Inspect the device and active mappings. Verify a known working key before changing slots or boot unlock settings. The interrupted operation has not been repeated."
	case raid.IsAction(req.Action):
		route = "/storage/disks"
		raw, err := systemops.Command(ctx, []string{"lsblk", "--json", "--bytes", "--output", "NAME,PATH,TYPE,SIZE,FSTYPE,UUID,MOUNTPOINTS"}, systemops.CommandOptions{})
		if err != nil {
			return nil, err
		}
		if !json.Valid(raw) {
			return nil, deny("Invalid storage inventory")
		}
		add("Storage state", json.RawMessage(raw))
		stat, err := os.ReadFile("/proc/mdstat")
		if err != nil {
			return nil, err
		}
		lifecycle, err := raid.LifecycleReport()
		if err != nil {
			return nil, err
		}
		add("RAID lifecycle journal", lifecycle)
		add("RAID state", string(stat[:min(len(stat), 16384)]))
		message = "Check array members and maintenance progress. Use the array pause/resume controls for an existing operation; do not recreate or reformat the array."
		if string(lifecycle) != "[]" {
			message = "Inspect the recorded RAID operation and its mounts and shares. As root, use panasms-system-helper raid finish UUID to finish a verified registration or stopped-array cleanup. After inspecting and resolving the live storage and configuration manually, use raid archive UUID SHA256 to retain the journal and release the block."
		}
	case modulelifecycle.IsAction(req.Action) || req.Action == "module.catalog-install":
		route = "/modules"
		raw, err := modulelifecycle.Inspect()
		if err != nil {
			return nil, err
		}
		var state struct {
			Pending bool `json:"pending"`
		}
		if err = json.Unmarshal(raw, &state); err != nil {
			return nil, err
		}
		add("Module transaction", raw)
		if state.Pending {
			next = "module.recover"
		}
		message = "Review the installed modules and recover the recorded transaction before retrying. The interrupted operation has not been repeated."
	case localmounts.IsAction(req.Action):
		route = "/storage"
		state, err := localmounts.Recovery(target)
		if err != nil {
			return nil, err
		}
		next = state["recoveryAction"]
		delete(state, "recoveryAction")
		add("Local storage", state)
	case req.Action == "storage.recover":
		route = "/storage"
		raw, err := storagebase.ConfigRecoveryReport(target)
		if err != nil {
			return nil, err
		}
		var state map[string]any
		if err = json.Unmarshal(raw, &state); err != nil {
			return nil, err
		}
		fallback, _ := state["recoveryAction"].(string)
		if suggestion := partitionfs.SuggestedRecovery(ctx, target, fallback); suggestion != "" {
			next = suggestion
		}
		delete(state, "recoveryAction")
		add("Storage operation", state)
	case partitionfs.IsAction(req.Action) || req.Action == "storage.archive-journal":
		route = "/storage"
		raw, err := partitionfs.Recovery(target)
		if err != nil {
			return nil, err
		}
		var state map[string]any
		if err = json.Unmarshal(raw, &state); err != nil {
			return nil, err
		}
		if journal, ok := state["journal"].(map[string]any); ok {
			fallback := ""
			if journal["configurationPending"] == true {
				fallback = "storage.recover"
			}
			if suggestion := partitionfs.SuggestedRecovery(ctx, target, fallback); suggestion != "" {
				next = suggestion
			}
		}
		add("Storage operation", state)
		message = "Inspect the current partition table and file system before preparing another operation. Interrupted writes are never repeated automatically."
	case networkmounts.IsAction(req.Action):
		route = "/storage/mounts"
		point := target
		if strings.HasSuffix(req.Action, ".mount") {
			point, _ = req.Params["point"].(string)
		}
		state, err := networkmounts.Recovery(point)
		if err != nil {
			return nil, err
		}
		next = state["recoveryAction"]
		delete(state, "recoveryAction")
		add("Network mount", state)
	case req.Action == "folder.permissions":
		route = "/storage"
		state, err := folders.PermissionState(target)
		if err != nil {
			return nil, err
		}
		add("Folder", state)
	case req.Action == "share.account":
		route = "/sharing"
		if _, err := systemops.Name(target); err != nil {
			return nil, err
		}
		add("Account", target)
		add("SMB access", "Unknown")
		message = "SMB account access may have changed before the operation was interrupted. Review and reapply the intended access in Shared folders."
	case accounts.IsSharing(req.Action):
		route = "/sharing"
		raw, err := accounts.SharingRecovery()
		if err != nil {
			return nil, err
		}
		var state struct {
			Shares   any
			Exports  any
			Recovery bool
			Drift    bool
		}
		if err = json.Unmarshal(raw, &state); err != nil {
			return nil, err
		}
		if strings.HasPrefix(req.Action, "nfs.") {
			add("NFS exports", state.Exports)
		} else {
			add("Shared folders", state.Shares)
		}
		if state.Recovery || state.Drift {
			next = "share.recover"
		}
	case strings.HasPrefix(req.Action, "homes."):
		route = "/settings/users"
		raw, err := accounts.HomesQuery()
		if err != nil {
			return nil, err
		}
		var state struct{ Recovery bool }
		if err := json.Unmarshal(raw, &state); err != nil {
			return nil, err
		}
		value := "No pending journal"
		if state.Recovery {
			value = "Recovery required"
			next = "homes.recover"
		}
		add("Home recovery journal", value)
		message = "Open home-folder settings. Recover an existing transfer before attempting another move; destination copies may have been retained."
	case strings.HasPrefix(req.Action, "network.access."):
		route = "/settings/network"
		raw, err := networkaccess.Query()
		if err != nil {
			return nil, err
		}
		var state struct {
			State any `json:"state"`
		}
		if err = json.Unmarshal(raw, &state); err != nil {
			return nil, err
		}
		add("Direct access", state.State)
	case req.Action == "network.configure" || req.Action == "network.confirm" || req.Action == "network.rollback" || strings.HasPrefix(req.Action, "network.wifi.") || strings.HasPrefix(req.Action, "network.share."):
		route = "/network/interfaces"
		raw, err := network.Query(ctx)
		if err != nil {
			return nil, err
		}
		var status map[string]any
		if err = json.Unmarshal(raw, &status); err != nil {
			return nil, err
		}
		add("Network change", status["change"])
	case accounts.IsNative(req.Action):
		route = "/users"
		if _, err := systemops.Name(target); err != nil {
			return nil, err
		}
		table := "passwd"
		if strings.HasPrefix(req.Action, "group.") {
			table = "group"
		}
		raw, err := systemops.Command(ctx, []string{"getent", table, target}, systemops.CommandOptions{Accepted: []int{0, 2}})
		if err != nil {
			return nil, err
		}
		state := "Absent"
		if len(raw) > 0 {
			state = "Present"
		}
		add("Account", state)
		if table == "passwd" && len(raw) > 0 {
			fields := strings.Split(strings.TrimSpace(string(raw)), ":")
			if len(fields) >= 6 {
				add("Home folder", fields[5])
			}
		}
		if req.Action == "user.password" {
			message = "A password change cannot be verified from stored credentials. Sign in or set a new password through Users."
		}
	case req.Action == "system.timezone", req.Action == "system.ntp", req.Action == "system.clock", req.Action == "system.ssh", req.Action == "system.renew-certificate":
		route = "/settings/general"
		raw, err := host.Query(ctx, "machine-settings", "")
		if err != nil {
			return nil, err
		}
		add("System settings", raw)
		message = "Review the current settings before applying another change."
	case req.Action == "system.hostname":
		route = "/settings/general"
		if err := hostname.Default().Recover(); err != nil {
			return nil, err
		}
		raw, err := hostname.Query()
		if err != nil {
			return nil, err
		}
		add("Hostname", raw)
		message = "Review the current network name before changing it again."
	case req.Action == "system.web-port":
		route = "/settings/general"
		raw, err := webaccess.Default().Query()
		if err != nil {
			return nil, err
		}
		add("Web access", raw)
		message = "Check the active address before applying another port change."
	case strings.HasPrefix(req.Action, "service."):
		route = "/system/services"
		if _, err := host.Plan(ctx, req.Action, req.Params); err != nil {
			return nil, err
		}
		raw, err := systemops.Command(ctx, []string{"systemctl", "show", "--property=ActiveState,SubState,UnitFileState", "--", target}, systemops.CommandOptions{Timeout: 10 * time.Second})
		if err != nil {
			return nil, err
		}
		add("Service", string(raw))
	case strings.HasPrefix(req.Action, "updates."):
		route = "/system/updates"
		raw, err := systemops.Command(ctx, []string{"dpkg", "--audit"}, systemops.CommandOptions{Timeout: 20 * time.Second})
		if err != nil {
			return nil, err
		}
		value := string(raw)
		if strings.TrimSpace(value) != "" {
			next = "updates.repair"
		} else {
			value = "No incomplete packages reported"
		}
		if len(value) > 8192 {
			value = value[:8192]
		}
		add("Package database", value)
		message = "Do not restart package installation blindly. Review package status and refresh the update list; incomplete packages require repair before another upgrade."
	case req.Action == "system.reboot" || req.Action == "system.poweroff":
		route = "/system/services"
		add("System", "The system is reachable")
		message = "Power actions are never replayed automatically. System availability alone does not prove whether the previous reboot completed."
	default:
		return nil, systemops.ErrNoRoute
	}
	return json.Marshal(map[string]any{"message": message, "checks": checks, "route": route, "recoveryAction": next})
}
