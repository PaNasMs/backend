package worker

import (
	"context"
	"encoding/json"
	"os"
	"panasms.local/backend/internal/systemops/localmounts"
	"panasms.local/backend/internal/systemops/luks"
	"panasms.local/backend/internal/systemops/modulelifecycle"
	"panasms.local/backend/internal/systemops/network"
	"panasms.local/backend/internal/systemops/networkaccess"
	"panasms.local/backend/internal/systemops/networkmounts"
	"panasms.local/backend/internal/systemops/partitionfs"
	"panasms.local/backend/internal/systemops/raid"
	"panasms.local/backend/internal/systemops/snapshots"
	"panasms.local/backend/internal/systemops/storagebase"
	"panasms.local/backend/internal/systemops/storagequery"
	"strings"

	"panasms.local/backend/internal/auth"
	"panasms.local/backend/internal/systemops"
	"panasms.local/backend/internal/systemops/accounts"
	"panasms.local/backend/internal/systemops/disksleep"
	"panasms.local/backend/internal/systemops/folders"
	"panasms.local/backend/internal/systemops/host"
	"panasms.local/backend/internal/systemops/hostname"
	"panasms.local/backend/internal/systemops/smart"
	"panasms.local/backend/internal/systemops/systemupdates"
	"panasms.local/backend/internal/systemops/webaccess"
)

type networkUserKey struct{}
type validatedPlanKey struct{}
type moduleAuthorizationKey struct{}
type authorizedIdentityKey struct{}
type moduleMemberKey struct{}

type Dispatcher struct {
	Authorize func(string) (auth.Identity, error)
	Changing  func() (bool, error)
	Query     func(context.Context, string, string, string) (json.RawMessage, error)
	Plan      func(context.Context, string, map[string]any, string) (json.RawMessage, error)
	Execute   func(context.Context, string, map[string]any, *systemops.Reporter) (json.RawMessage, error)
	Recover   func(context.Context, *systemops.Request) (json.RawMessage, error)
}

func New() Dispatcher {
	return Dispatcher{Authorize: accounts.Authorize, Changing: changing, Query: query, Plan: plan, Execute: execute, Recover: recoverOperation}
}

func deny(message string) error { return &systemops.Rejected{Message: message} }

func (d Dispatcher) Handle(mode systemops.Mode, user string, req *systemops.Request, r *systemops.Reporter) (result json.RawMessage, err error) {
	mutated := false
	defer func() {
		if err != nil && !mutated {
			err = systemops.BeforeMutation(err)
		}
	}()
	id, err := d.Authorize(user)
	if err != nil {
		return nil, err
	}
	if req.Actor != nil && (id.UID != req.Actor.UID || id.Principal != req.Actor.Principal || id.Epoch != req.Actor.Epoch) {
		return nil, deny("Account identity or access has changed; request a new operation plan")
	}
	if id.Role != "admin" {
		if mode == systemops.ModeQuery {
			if req.View != "account-sessions" && req.View != "account-details" && req.View != "storage-options" && req.View != "personal-folders" && req.View != "modules" {
				return nil, deny("Administrator permissions required")
			}
			if req.View != "storage-options" && req.View != "personal-folders" && req.View != "modules" {
				req.Target = user
			}
		} else if req.Action != "user.session.end" || req.Params["target"] != user {
			return nil, deny("Administrator permissions required")
		}
	}
	if mode == systemops.ModeQuery {
		ctx := context.WithValue(context.Background(), moduleMemberKey{}, id.Role != "admin")
		result, err := d.Query(ctx, req.View, req.Target, user)
		if err == nil && id.Role != "admin" && req.View == "storage-options" {
			return storagequery.Redact(result)
		}
		return result, err
	}
	if req.Params == nil {
		return nil, deny("Parameters must be an object")
	}
	if mode == systemops.ModeRecover {
		return d.Recover(context.Background(), req)
	}
	active, err := d.Changing()
	if err != nil {
		return nil, err
	}
	if active && req.Action != "system.update.rollback" {
		return nil, deny("A system update is in progress; wait for the panel to reconnect")
	}
	if mode == systemops.ModeExecute {
		r.Cancellable(true)
		defer r.Cancellable(false)
		if err := r.Checkpoint(); err != nil {
			return nil, err
		}
	}
	planned, err := d.Plan(context.Background(), req.Action, req.Params, user)
	if err != nil {
		return nil, err
	}
	if mode == systemops.ModePlan {
		return planned, nil
	}
	if mode != systemops.ModeExecute {
		return nil, deny("Unknown operation mode")
	}
	var p struct {
		Fingerprint  string `json:"fingerprint"`
		Confirmation string `json:"confirmation"`
	}
	if err := systemops.Decode(planned, &p); err != nil {
		return nil, err
	}
	if req.Fingerprint != p.Fingerprint || p.Fingerprint == "" {
		return nil, deny("State has changed. Review a new operation plan.")
	}
	if req.Confirmation != p.Confirmation {
		return nil, deny("The exact operation target was not confirmed")
	}
	// Recheck after potentially slow planning, before the non-cancellable boundary.
	fresh, err := d.Authorize(user)
	if err != nil {
		return nil, err
	}
	if fresh != id {
		return nil, deny("Account identity or access has changed; request a new operation plan")
	}
	active, err = d.Changing()
	if err != nil {
		return nil, err
	}
	if active && req.Action != "system.update.rollback" {
		return nil, deny("A system update is in progress; wait for the panel to reconnect")
	}
	r.Cancellable(false)
	if err := r.Checkpoint(); err != nil {
		return nil, err
	}
	mutated = true
	ctx := context.WithValue(context.Background(), networkUserKey{}, user)
	ctx = context.WithValue(ctx, validatedPlanKey{}, p.Fingerprint)
	ctx = context.WithValue(ctx, authorizedIdentityKey{}, id)
	ctx = context.WithValue(ctx, moduleAuthorizationKey{}, func() error {
		fresh, err := d.Authorize(user)
		if err != nil {
			return err
		}
		if fresh != id {
			return deny("Account identity or access has changed; request a new operation plan")
		}
		active, err := d.Changing()
		if err != nil {
			return err
		}
		if active && req.Action != "system.update.rollback" {
			return deny("A system update is in progress; wait for the panel to reconnect")
		}
		return nil
	})
	return d.Execute(ctx, req.Action, req.Params, r)
}

func changing() (bool, error) {
	raw, err := os.ReadFile("/var/lib/panasms-updates/state.json")
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var state struct {
		Phase     string `json:"phase"`
		Operation string `json:"operation"`
	}
	if err := systemops.Decode(raw, &state); err != nil {
		return false, err
	}
	switch state.Phase {
	case "preparing", "backing-up", "installing", "verifying", "rolling-back", "recovery-required":
		return true, nil
	case "queued":
		return state.Operation == "install" || state.Operation == "rollback", nil
	}
	return false, nil
}
func query(ctx context.Context, view, target, user string) (json.RawMessage, error) {
	switch view {
	case "system-updates":
		return systemupdates.Query(ctx)
	case "smart":
		return smart.Query(ctx, target)
	case "module-sources", "module-catalog":
		return modulelifecycle.CatalogQuery(ctx, view)
	case "modules":
		member, _ := ctx.Value(moduleMemberKey{}).(bool)
		return modulelifecycle.Query(member)
	case "storage-snapshots":
		return snapshots.Query(ctx, target)
	case "storage-luks":
		return luks.Query(ctx, target)
	case "storage-options", "raid-candidates":
		return storagequery.Query(ctx, view, target)
	case "home-folders", "data-folders", "mount-folders":
		return folders.Query(ctx, view, target)
	case "personal-folders":
		return folders.PersonalQuery(ctx, user, target)
	case "sharing", "share-folders", "nfs":
		return accounts.SharingQuery(ctx, view, target, user)
	case "network":
		return network.Query(ctx)
	case "network-access":
		return networkaccess.Query()
	case "accounts":
		return accounts.Query(ctx, "")
	case "account-details":
		return accounts.Query(ctx, target)
	case "account-sessions":
		return accounts.Sessions(ctx, target)
	case "hostname":
		return hostname.Query()
	case "web-access":
		return webaccess.Default().Query()
	case "homes":
		return accounts.HomesQuery()
	case "homes-check":
		return accounts.HomesPreflight(ctx, target)
	}
	return host.Query(ctx, view, target)
}
func plan(ctx context.Context, action string, p map[string]any, user string) (json.RawMessage, error) {
	if systemupdates.IsAction(action) {
		return systemupdates.Plan(ctx, action, p)
	}
	if smart.IsAction(action) {
		return smart.Plan(ctx, action, p)
	}
	if action == "disk.sleep" {
		return disksleep.Plan(p)
	}
	if snapshots.IsAction(action) {
		return snapshots.Plan(ctx, action, p)
	}
	if luks.IsAction(action) {
		return luks.Plan(ctx, action, p)
	}
	if raid.IsAction(action) {
		return raid.Plan(ctx, action, p)
	}

	if modulelifecycle.IsAction(action) {
		return modulelifecycle.Plan(ctx, action, p, user)
	}
	if localmounts.IsAction(action) {
		return localmounts.Plan(ctx, action, p, user)
	}
	if action == "storage.archive-journal" {
		return partitionfs.ArchivePlan(ctx, p)
	}
	if action == "storage.recover" {
		return storagebase.ConfigRecoveryPlan(ctx, p)
	}
	if partitionfs.IsAction(action) {
		return partitionfs.Plan(ctx, action, p)
	}
	if networkmounts.IsAction(action) {
		return networkmounts.Plan(ctx, action, p, user)
	}
	if action == "folder.permissions" {
		return folders.PlanPermissions(p)
	}
	if accounts.IsSharing(action) {
		return accounts.PlanSharing(ctx, action, p)
	}
	if action == "homes.move" || action == "homes.recover" {
		return accounts.PlanHomes(ctx, action, p)
	}
	if action == "network.configure" || action == "network.confirm" || action == "network.rollback" || strings.HasPrefix(action, "network.wifi.") || strings.HasPrefix(action, "network.share.") {
		return network.Operation(ctx, "plan", action, user, p)
	}
	if strings.HasPrefix(action, "network.access.") {
		return networkaccess.Plan(action, p)
	}
	if accounts.IsNative(action) {
		return accounts.Plan(ctx, action, p, user)
	}
	if action == "system.hostname" {
		return hostname.Default().Plan(p)
	}
	if action == "system.web-port" {
		return webaccess.Default().Plan(action, p)
	}
	return host.Plan(ctx, action, p)
}
func execute(ctx context.Context, action string, p map[string]any, r *systemops.Reporter) (json.RawMessage, error) {
	if systemupdates.IsAction(action) {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		authorize, _ := ctx.Value(moduleAuthorizationKey{}).(func() error)
		return systemupdates.Execute(ctx, action, p, expected, authorize)
	}
	if smart.IsAction(action) {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		authorize, _ := ctx.Value(moduleAuthorizationKey{}).(func() error)
		return smart.Execute(ctx, action, p, expected, authorize, r)
	}
	if action == "disk.sleep" {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		authorize, _ := ctx.Value(moduleAuthorizationKey{}).(func() error)
		return disksleep.Execute(p, expected, authorize)
	}
	if snapshots.IsAction(action) {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		authorize, _ := ctx.Value(moduleAuthorizationKey{}).(func() error)
		return snapshots.Execute(ctx, action, p, expected, authorize, r)
	}
	if luks.IsAction(action) {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		actor, ok := ctx.Value(authorizedIdentityKey{}).(auth.Identity)
		if !ok {
			return nil, systemops.BeforeMutation(deny("Account authorization is unavailable"))
		}
		authorize, _ := ctx.Value(moduleAuthorizationKey{}).(func() error)
		return luks.Execute(ctx, action, p, expected, actor, authorize, r)
	}
	if raid.IsAction(action) {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		return raid.Execute(ctx, action, p, expected, r)
	}

	if modulelifecycle.IsAction(action) {
		user, _ := ctx.Value(networkUserKey{}).(string)
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		authorize, _ := ctx.Value(moduleAuthorizationKey{}).(func() error)
		return modulelifecycle.Execute(ctx, action, p, user, expected, r, authorize)
	}
	if localmounts.IsAction(action) {
		user, _ := ctx.Value(networkUserKey{}).(string)
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		return localmounts.Execute(ctx, action, p, user, expected, r)
	}
	if action == "storage.archive-journal" {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		return partitionfs.ArchiveExecute(ctx, p, expected)
	}
	if action == "storage.recover" {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		return storagebase.ConfigRecoveryExecute(ctx, p, expected, r)
	}
	if partitionfs.IsAction(action) {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		return partitionfs.Execute(ctx, action, p, expected, r)
	}
	if networkmounts.IsAction(action) {
		user, _ := ctx.Value(networkUserKey{}).(string)
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		return networkmounts.Execute(ctx, action, p, user, expected, r)
	}
	if action == "folder.permissions" {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		return folders.ExecutePermissions(p, expected)
	}
	if accounts.IsSharing(action) {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		return accounts.ExecuteSharing(ctx, action, p, expected, r)
	}
	if action == "homes.move" || action == "homes.recover" {
		expected, _ := ctx.Value(validatedPlanKey{}).(string)
		return accounts.ExecuteHomes(ctx, action, p, expected, r)
	}
	if action == "network.configure" || action == "network.confirm" || action == "network.rollback" || strings.HasPrefix(action, "network.wifi.") || strings.HasPrefix(action, "network.share.") {
		user, _ := ctx.Value(networkUserKey{}).(string)
		return network.Operation(ctx, "execute", action, user, p)
	}
	if strings.HasPrefix(action, "network.access.") {
		return networkaccess.Execute(action, p)
	}
	if accounts.IsNative(action) {
		return accounts.Execute(ctx, action, p, r)
	}
	if action == "system.hostname" {
		return hostname.Default().Execute(p)
	}
	if action == "system.web-port" {
		return webaccess.Default().Execute(p)
	}
	return host.Execute(ctx, action, p, r)
}
