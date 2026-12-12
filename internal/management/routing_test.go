package management

import (
	"context"
	"encoding/json"
	"errors"
	"panasms.local/backend/internal/modules"
	"testing"
)

// recordingRunner records whether a request reached the native helper.
func recordingRunner(hit *bool) runner {
	return func(context.Context, string, string, any) (json.RawMessage, error) {
		*hit = true
		return json.RawMessage(`{"ok":true}`), nil
	}
}

func TestUnsupportedRequestsRejectedBeforeDispatch(t *testing.T) {
	isolateModuleRegistry(t)
	for _, item := range []struct {
		mode string
		body any
		want error
	}{
		{"bogus", Request{}, nil},
		{"query", map[string]string{"view": ""}, ErrUnknownView},
		{"query", map[string]string{"view": "files"}, ErrUnknownView},
		{"plan", Request{Action: "module.custom"}, ErrUnknownAction},
	} {
		var hit bool
		_, err := route(recordingRunner(&hit))(context.Background(), item.mode, "alice", item.body)
		if err == nil || hit || (item.want != nil && !errors.Is(err, item.want)) {
			t.Fatalf("%s: dispatched=%v err=%v", item.mode, hit, err)
		}
	}
}
func TestMissingNativeRunner(t *testing.T) {
	if _, err := route(nil)(context.Background(), "query", "alice", map[string]string{"view": "system-updates"}); err == nil {
		t.Fatal("missing native runner accepted")
	}
}

func TestRouteInventoryReflectsGoRoutes(t *testing.T) {
	queryViews["__test_go__"] = goNative
	defer delete(queryViews, "__test_go__")
	inv := RouteInventory()
	found := false
	for _, v := range inv.GoViews {
		if v == "__test_go__" {
			found = true
		}
	}
	if !found {
		t.Errorf("inventory GoViews missing the go-routed view: %v", inv.GoViews)
	}
}

func TestQueryViewsSortedAndComplete(t *testing.T) {
	views := QueryViews()
	if len(views) != len(queryViews) {
		t.Fatalf("QueryViews len %d != table len %d", len(views), len(queryViews))
	}
	for i := 1; i < len(views); i++ {
		if views[i-1] > views[i] {
			t.Errorf("QueryViews not sorted at %d: %q > %q", i, views[i-1], views[i])
		}
	}
}

func isolateModuleRegistry(t *testing.T) {
	previous := modules.Root
	modules.Root = t.TempDir()
	t.Cleanup(func() { modules.Root = previous })
}

func TestFolderQueriesNeverFallbackToPython(t *testing.T) {
	for _, view := range []string{"home-folders", "data-folders", "mount-folders", "personal-folders"} {
		r := route(func(context.Context, string, string, any) (json.RawMessage, error) {
			return nil, errors.New("native failure")
		})
		_, err := r(context.Background(), "query", "member", map[string]string{"view": view})
		if err == nil {
			t.Fatal(view, err)
		}
	}
}

func TestCatalogRecoveryNeverFallsBackToLegacyMutations(t *testing.T) {
	r := route(func(context.Context, string, string, any) (json.RawMessage, error) {
		return nil, errors.New("native inspection failed")
	})
	if _, err := r(context.Background(), "recover", "admin", Request{Action: "module.catalog-install"}); err == nil {
		t.Fatal(err)
	}
	if actionModules["module.catalog-install"] != goNative {
		t.Fatal("catalog selection/download route changed")
	}
}

func TestModuleLifecycleNativeFailuresNeverFallBackToPython(t *testing.T) {
	failure := errors.New("native lifecycle failed")

	r := route(func(context.Context, string, string, any) (json.RawMessage, error) {
		return nil, failure
	})
	if _, err := r(context.Background(), "query", "member", map[string]string{"view": "modules"}); !errors.Is(err, failure) {
		t.Fatal("native module query fell back", err)
	}
	for _, action := range []string{"module.install", "module.enable", "module.disable", "module.remove", "module.recover", "module.catalog-install", "module.source-add", "module.source-remove"} {
		for _, mode := range []string{"plan", "execute", "recover"} {
			if _, err := r(context.Background(), mode, "admin", Request{Action: action}); !errors.Is(err, failure) {
				t.Fatal("native lifecycle fell back", action, mode, err)
			}
		}
	}
	for _, action := range []string{"module.catalog-install", "module.source-add", "module.source-remove"} {
		if actionModules[action] != goNative {
			t.Fatal("catalog selection/source ownership changed", action)
		}
	}
}

func TestRAIDRoutesNeverRetryLegacy(t *testing.T) {
	failure := errors.New("native RAID failure")
	for _, action := range []string{"raid.create", "raid.delete", "raid.add", "raid.grow", "raid.replace", "raid.pause", "raid.resume", "raid.check", "raid.check-stop", "raid.convert"} {
		for _, mode := range []string{"plan", "execute", "recover"} {

			runner := route(func(context.Context, string, string, any) (json.RawMessage, error) { return nil, failure })
			_, err := runner(context.Background(), mode, "admin", map[string]any{"action": action, "params": map[string]any{}})
			if !errors.Is(err, failure) {
				t.Fatalf("%s %s: %v", action, mode, err)
			}
		}
	}
}
