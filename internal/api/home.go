package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/coder/websocket"
	"panasms.local/backend/internal/homeassistant"
	"panasms.local/backend/internal/maintenance"
)

func (s *Server) ServeHome(ctx context.Context) {
	path := filepath.Join(homeassistant.Directory, "identity.pem")
	pair, err := tls.LoadX509KeyPair(path, path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Print("Home Assistant TLS identity unavailable")
		}
		return
	}
	srv := &http.Server{Addr: fmt.Sprintf(":%d", homeassistant.Port), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 4096,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}},
		Handler:   s.homeHandler(homeassistant.Directory, homeassistant.Digest(pair.Certificate[0]))}
	go func() { <-ctx.Done(); srv.Close() }()
	if err = srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Print("Home Assistant endpoint unavailable: ", err)
	}
}

func (s *Server) homeAuthorized(g homeassistant.Grant) bool {
	actor, err := s.lookupIdentity(g.User, s.Allowed)
	return err == nil && actor.Role == "admin" && actor.UID == g.UID && actor.Principal == g.Principal && actor.Epoch == g.Epoch
}

func (s *Server) homeHandler(dir, id string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		header := r.Header.Get("Authorization")
		g, err := homeassistant.Lookup(dir, header)
		if err != nil || r.Header.Get("Origin") != "" || !s.homeAuthorized(g) {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/state":
			jsonResponse(w, 200, s.homeData(id, g.Scopes()))
		case r.Method == "GET" && r.URL.Path == "/v1/events":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			ctx := c.CloseRead(r.Context())
			tick := time.NewTicker(5 * time.Second)
			defer tick.Stop()
			checked := time.Now()
			for {
				if current, err := homeassistant.Lookup(dir, header); err != nil || current != g {
					c.Close(websocket.StatusPolicyViolation, "revoked")
					return
				}
				if time.Since(checked) >= 30*time.Second {
					if !s.homeAuthorized(g) {
						c.Close(websocket.StatusPolicyViolation, "access changed")
						return
					}
					checked = time.Now()
				}
				raw, err := json.Marshal(s.homeData(id, g.Scopes()))
				if err != nil {
					return
				}
				send, cancel := context.WithTimeout(ctx, 4*time.Second)
				err = c.Write(send, websocket.MessageText, raw)
				cancel()
				if err != nil {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		case r.Method == "POST" && r.URL.Path == "/v1/commands":
			var cmd struct {
				Action string `json:"action"`
			}
			if !decode(w, r, &cmd) {
				return
			}
			if !allowedAction(g, cmd.Action) {
				w.WriteHeader(403)
				return
			}
			if !s.permit("home:" + g.User) {
				w.WriteHeader(429)
				return
			}
			release, err := maintenance.Acquire()
			if err != nil {
				w.WriteHeader(503)
				return
			}
			defer release()
			if current, err := homeassistant.Lookup(dir, header); err != nil || current != g {
				w.WriteHeader(401)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			defer cancel()
			if err := s.homeCommand(ctx, g, cmd.Action); err != nil {
				w.WriteHeader(409)
				return
			}
			w.WriteHeader(202)
		default:
			http.NotFound(w, r)
		}
	})
}

func allowedAction(g homeassistant.Grant, action string) bool {
	switch action {
	case "poweroff", "reboot":
		return g.Power
	case "quiet", "balanced", "performance":
		return g.Cooling
	case "backup":
		return g.Backup != ""
	}
	return false
}

func homeCall(ctx context.Context, client *http.Client, method, endpoint string, body, result any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("command rejected")
	}
	if result != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(result)
	}
	return nil
}

func (s *Server) homeCommand(ctx context.Context, g homeassistant.Grant, action string) error {
	user := url.QueryEscape(g.User)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	id := hex.EncodeToString(nonce[:])
	switch action {
	case "backup":
		client, err := s.ModuleClient("backup")
		if err != nil {
			return err
		}
		return homeCall(ctx, client, "POST", "http://module/jobs?user="+user, map[string]string{"kind": "backup", "plan": g.Backup, "requestId": id}, nil)
	case "quiet", "balanced", "performance":
		return homeCall(ctx, s.Agent, "PUT", "http://agent/cooling-profile?user="+user+"&profile="+action, nil, nil)
	case "poweroff", "reboot":
		endpoint := "http://agent/manage?user=" + user + "&view="
		body := map[string]any{"action": "system." + action, "params": map[string]string{}}
		var plan struct{ Fingerprint, Confirmation, Target string }
		if err := homeCall(ctx, s.Agent, "POST", endpoint+"plan", body, &plan); err != nil {
			return err
		}
		if plan.Target != "NAS" || plan.Confirmation != "NAS" || plan.Fingerprint == "" {
			return errors.New("invalid power plan")
		}
		body["id"] = id
		body["confirmation"] = plan.Confirmation
		body["fingerprint"] = plan.Fingerprint
		return homeCall(ctx, s.Agent, "POST", endpoint+"run", body, nil)
	}
	return errors.New("unsupported command")
}

func (s *Server) ServeHomeMQTT(ctx context.Context) {
	homeassistant.RunMQTT(ctx, func() homeassistant.Reading {
		snapshot := s.homeData("", nil)
		return homeassistant.Reading{Name: snapshot.Name, Stale: snapshot.Stale, Sensors: snapshot.Sensors}
	})
}
