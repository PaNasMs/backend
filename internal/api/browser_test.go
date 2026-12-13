package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"panasms.local/backend/internal/auth"
	"panasms.local/backend/internal/store"
	"panasms.local/backend/internal/system"
	"path/filepath"
	"testing"
	"time"
)

func TestBrowserHarness(t *testing.T) {
	dir := os.Getenv("PANASMS_SMOKE_DIR")
	if dir == "" {
		t.Skip("manual browser integration harness")
	}
	user := os.Getenv("USER")
	allowed := map[string]bool{user: true}
	id, e := auth.LookupPanel(user, allowed)
	if e != nil {
		t.Fatal(e)
	}
	db, e := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	static, e := filepath.Abs("../../../frontend/dist")
	if e != nil {
		t.Fatal(e)
	}
	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	agent := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/account-check" && r.URL.Query().Get("user") == user {
			json.NewEncoder(w).Encode(id)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/manage" && r.URL.Query().Get("user") == user && r.URL.Query().Get("view") == "accounts" {
			inventory, err := system.AccountsRead(r.Context())
			if err != nil {
				http.Error(w, err.Error(), 503)
				return
			}
			json.NewEncoder(w).Encode(inventory)
			return
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	})}
	go agent.Serve(listener)
	defer agent.Close()
	app := New(db, socket, static, allowed, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go app.Run(ctx)
	srv := httptest.NewServer(app.Handler())
	defer srv.Close()
	if e = db.BindAccount(user, id.UID, id.Principal); e != nil {
		t.Fatal(e)
	}
	token, e := db.Session(user)
	if e != nil {
		t.Fatal(e)
	}
	if e = db.SessionDetails(token, id.UID, id.Epoch, "127.0.0.1", "browser"); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(map[string]string{"url": srv.URL, "token": token, "user": user})
	if e = os.WriteFile(filepath.Join(dir, "connection.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	timer := time.NewTimer(5 * time.Minute)
	defer timer.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-timer.C:
			t.Fatal("browser smoke timed out")
		case <-tick.C:
			if _, e := os.Stat(filepath.Join(dir, "done")); e == nil {
				return
			}
		}
	}
}
