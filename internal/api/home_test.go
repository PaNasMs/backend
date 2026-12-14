package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"panasms.local/backend/internal/auth"
	"panasms.local/backend/internal/homeassistant"
	"panasms.local/backend/internal/management"
	"panasms.local/backend/internal/system"
)

func homeFixture(t *testing.T, g homeassistant.Grant) (*Server, http.Handler, string, string) {
	t.Helper()
	dir := t.TempDir()
	token := strings.Repeat("a", 64)
	path := filepath.Join(dir, homeassistant.Digest([]byte(token))+".json")
	data, _ := json.Marshal(g)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	s := New(nil, "", "", nil, false)
	s.Agent = nil
	s.lookupIdentity = func(user string, _ map[string]bool) (auth.Identity, error) {
		return auth.Identity{Username: user, UID: g.UID, Role: "admin"}, nil
	}
	return s, s.homeHandler(dir, "one"), "Bearer " + token, path
}

func TestHomeCachedStateAndRevocation(t *testing.T) {
	s, h, header, path := homeFixture(t, homeassistant.Grant{})
	s.cacheHome(system.Metrics{ObservedAt: time.Now(), Hostname: "nas", MemoryUsed: 25, MemoryTotal: 100}, system.Storage{Arrays: []system.Array{{Missing: 1}}}, nil, []management.Job{{Status: "running", Target: "private"}}, nil, "")
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	response := call("GET", "/v1/state", "")
	var snap homeSnapshot
	if json.Unmarshal(response.Body.Bytes(), &snap) != nil || snap.ID != "one" || snap.Stale || snap.Sensors["memory"] != float64(25) || snap.Sensors["raidDegraded"] != float64(1) || snap.Sensors["activeTasks"] != float64(1) || strings.Contains(response.Body.String(), "private") {
		t.Fatal(response.Body.String())
	}
	for _, action := range []string{"poweroff", "reboot", "backup", "quiet", "other"} {
		if call("POST", "/v1/commands", `{"action":"`+action+`"}`).Code != 403 {
			t.Fatal(action)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if call("GET", "/v1/state", "").Code != 401 {
		t.Fatal("revocation ignored")
	}
	s.cacheHome(system.Metrics{ObservedAt: time.Now().Add(-time.Minute)}, system.Storage{}, nil, nil, nil, "")
	if v := s.homeData("one", nil); !v.Stale || len(v.Sensors) != 0 {
		t.Fatal(v)
	}
}

func TestHomeStreamReconcilesAndRevokes(t *testing.T) {
	s, h, header, path := homeFixture(t, homeassistant.Grant{})
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for _, name := range []string{"initial", "reconnected"} {
		s.cacheHome(system.Metrics{ObservedAt: time.Now(), Hostname: name}, system.Storage{}, nil, nil, nil, "")
		c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/v1/events", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {header}}})
		if err != nil {
			t.Fatal(err)
		}
		_, data, err := c.Read(ctx)
		if err != nil || !strings.Contains(string(data), name) {
			t.Fatalf("%s %v", data, err)
		}
		if name == "reconnected" {
			if err = os.Remove(path); err != nil {
				t.Fatal(err)
			}
			_, _, err = c.Read(ctx)
			if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
				t.Fatal(err)
			}
		}
		c.CloseNow()
	}
}

func TestHomeControls(t *testing.T) {
	s, h, header, _ := homeFixture(t, homeassistant.Grant{User: "fixture", Power: true, Cooling: true, Backup: "pinned"})
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("user") != "fixture" {
			t.Error("wrong account")
		}
		switch r.URL.Path {
		case "/manage":
			if r.URL.Query().Get("view") == "plan" {
				w.Write([]byte(`{"target":"NAS","confirmation":"NAS","fingerprint":"known"}`))
				return
			}
			var v management.Request
			if json.NewDecoder(r.Body).Decode(&v) != nil || v.Fingerprint != "known" || v.Confirmation != "NAS" || v.Action != "system.reboot" {
				t.Error("bad plan")
			}
		case "/jobs":
			var job map[string]string
			if json.NewDecoder(r.Body).Decode(&job) != nil || job["kind"] != "backup" || job["plan"] != "pinned" {
				t.Error("bad backup")
			}
		case "/cooling-profile":
			if r.URL.Query().Get("profile") != "quiet" {
				t.Error("bad profile")
			}
		default:
			t.Error(r.URL.Path)
		}
		w.WriteHeader(202)
	}))
	defer mock.Close()
	s.Agent = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, mock.Listener.Addr().String())
	}}}
	s.ModuleClient = func(id string) (*http.Client, error) {
		if id != "backup" {
			t.Error(id)
		}
		return s.Agent, nil
	}
	for _, cmd := range []string{"backup", "quiet", "reboot"} {
		r := httptest.NewRequest("POST", "/v1/commands", strings.NewReader(`{"action":"`+cmd+`"}`))
		r.Header.Set("Authorization", header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 202 {
			t.Fatal(cmd, w.Code)
		}
	}
}
