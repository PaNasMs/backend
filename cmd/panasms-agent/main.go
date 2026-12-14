package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"golang.org/x/sys/unix"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"panasms.local/backend/internal/auth"
	"panasms.local/backend/internal/cooling"
	"panasms.local/backend/internal/management"
	"panasms.local/backend/internal/powercontrol"
	"panasms.local/backend/internal/profile"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	socket := flag.String("socket", "/run/panasms-agent/agent.sock", "Unix socket")
	peer := flag.Int("peer-uid", -1, "required core UID")
	peerGID := flag.Int("peer-gid", -1, "required core GID")
	flag.Parse()
	if *peer < 0 || *peerGID < 0 {
		log.Fatal("peer-uid required")
	}
	allowed, policyErr := auth.AccessPolicy(os.Getenv("PANASMS_AUTH_MODE"), os.Getenv("PANASMS_ALLOWED_USERS"))
	if policyErr != nil {
		log.Fatal(policyErr)
	}

	if _, err := os.Lstat(*socket); err == nil {
		log.Fatal("socket already exists; inspect and remove stale socket")
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: *socket, Net: "unix"})
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	defer os.Remove(*socket)
	if err = os.Chown(*socket, 0, *peerGID); err != nil {
		log.Fatal(err)
	}
	if err = os.Chmod(*socket, 0660); err != nil {
		log.Fatal(err)
	}
	manager, err := management.Open("/var/lib/panasms-agent/jobs.db")
	if err != nil {
		log.Fatal(err)
	}
	defer manager.Drain()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /update-feed", func(w http.ResponseWriter, r *http.Request) {
		raw, err := os.ReadFile("/var/lib/panasms-updates/public.json")
		if err != nil {
			raw = []byte("{}")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(raw)
	})
	mux.HandleFunc("GET /job-feed", func(w http.ResponseWriter, r *http.Request) {
		jobs, e := manager.Monitor(r.URL.Query()["alert"])
		if e != nil {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jobs)
	})
	mux.HandleFunc("/manage", manager.Handler(allowed))
	mux.HandleFunc("POST /module-upload", moduleUpload(allowed))
	mux.HandleFunc("/profile", profileHandler(allowed))
	mux.HandleFunc("GET /account-check", func(w http.ResponseWriter, r *http.Request) {
		id, err := auth.LookupPanel(r.URL.Query().Get("user"), allowed)
		if err != nil || auth.AccountAllowed(id.Username) != nil {
			http.Error(w, "account unavailable", 403)
			return
		}
		json.NewEncoder(w).Encode(id)
	})
	var loginAttempts auth.AttemptLimiter
	mux.HandleFunc("POST /authenticate", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 24000)
		var body struct {
			Username    string `json:"username"`
			ProofOnly   bool   `json:"proofOnly"`
			Password    string `json:"password"`
			NewPassword string `json:"newPassword"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || body.Username == "" || body.Password == "" || len(body.Username) > 64 || len(body.Password) > 4096 || len(body.NewPassword) > 4096 || strings.ContainsAny(body.Password+body.NewPassword, "\x00\r\n") {
			http.Error(w, "invalid request", 400)
			return
		}
		if !loginAttempts.Permit(body.Username, time.Now()) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Too many attempts. Wait a minute.", 429)
			return
		}
		id, err := auth.LookupPanel(body.Username, allowed)
		authErr := auth.Authenticate(body.Username, body.Password)
		if err != nil {
			http.Error(w, "authentication failed", 401)
			return
		}
		if errors.Is(authErr, auth.ErrPasswordExpired) || (authErr == nil && body.NewPassword != "") {
			if body.NewPassword == "" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(409)
				json.NewEncoder(w).Encode(map[string]string{"error": "Password change required"})
				return
			}
			if err = profile.Password(r.Context(), body.Username, body.Password, body.NewPassword); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			authErr = auth.Authenticate(body.Username, body.NewPassword)
		}
		if authErr != nil {
			http.Error(w, "authentication failed", 401)
			return
		}
		password := body.Password
		if body.NewPassword != "" {
			password = body.NewPassword
		}
		if !body.ProofOnly || body.NewPassword != "" {
			if err := profile.SyncSMB(r.Context(), body.Username, password); err != nil {
				id.SMBSyncWarning = true
				log.Printf("SMB synchronization failed user=%s", body.Username)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(id)
	})

	mux.HandleFunc("/power-control", powerControlHandler(allowed))
	mux.HandleFunc("/oled", oledHandler(allowed))
	mux.HandleFunc("/cooling-profile", func(w http.ResponseWriter, r *http.Request) {
		if id, err := auth.LookupPanel(r.URL.Query().Get("user"), allowed); err != nil || r.Method != "PUT" || id.Role != "admin" {
			w.WriteHeader(403)
			return
		}
		if cooling.SaveProfile(r.URL.Query().Get("profile")) != nil {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("/cooling", func(w http.ResponseWriter, r *http.Request) {
		if id, err := auth.LookupPanel(r.URL.Query().Get("user"), allowed); err != nil || (r.Method != "GET" && id.Role != "admin") {
			http.Error(w, "access denied", 403)
			return
		}
		if r.Method == "PUT" {
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			var cfg cooling.Settings
			d := json.NewDecoder(r.Body)
			d.DisallowUnknownFields()
			if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || cooling.Validate(cfg) != nil {
				http.Error(w, "invalid cooling settings", 400)
				return
			}
			if err := cooling.Save(cfg); err != nil {
				http.Error(w, err.Error(), 503)
				return
			}
		} else if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		state, err := cooling.Read()
		if err != nil {
			http.Error(w, "cooling controller unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(state)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 0, WriteTimeout: 0, IdleTimeout: 15 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go powercontrol.RunButton(ctx)
	go func() {
		<-ctx.Done()
		closeCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		srv.Shutdown(closeCtx)
	}()
	log.Print("agent ready; core UID=" + strconv.Itoa(*peer))
	if err := srv.Serve(&peerListener{UnixListener: l, uid: uint32(*peer)}); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

type peerListener struct {
	*net.UnixListener
	uid uint32
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		c, e := l.AcceptUnix()
		if e != nil {
			return nil, e
		}
		raw, e := c.SyscallConn()
		if e != nil {
			c.Close()
			continue
		}
		var cred *unix.Ucred
		var ce error
		e = raw.Control(func(fd uintptr) { cred, ce = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		if e != nil || ce != nil || cred == nil || cred.Uid != l.uid {
			c.Close()
			continue
		}
		return c, nil
	}
}
