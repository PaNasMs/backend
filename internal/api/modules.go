package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"panasms.local/backend/internal/auth"
	"panasms.local/backend/internal/modules"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func (s *Server) moduleAssets(w http.ResponseWriter, r *http.Request) {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/api/v1/module-assets/"), "/", 2)
	if len(parts) != 2 || !modules.Enabled(parts[0]) {
		fail(w, 404, "Module unavailable")
		return
	}
	m := modules.Read()[parts[0]]
	rel := "ui/" + parts[1]
	if _, ok := m.Files[rel]; !ok || strings.Contains(rel, "..") {
		fail(w, 404, "File not found")
		return
	}
	path := filepath.Join(modules.Root, parts[0], rel)
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() {
		fail(w, 404, "File not found")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, path)
}
func (s *Server) moduleUpload(w http.ResponseWriter, r *http.Request) {
	id := r.Context().Value(identityKey{}).(auth.Identity)
	if id.Role != "admin" {
		fail(w, 403, "Administrator permissions required")
		return
	}
	req, e := http.NewRequestWithContext(r.Context(), "POST", "http://agent/module-upload?user="+url.QueryEscape(id.Username), http.MaxBytesReader(w, r.Body, 128<<20))
	if e != nil {
		fail(w, 400, "Invalid request")
		return
	}
	client := *s.Agent
	client.Timeout = 0
	resp, e := client.Do(req)
	if e != nil {
		fail(w, 503, "Could not upload archive")
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, io.LimitReader(resp.Body, 8192))
}
func (s *Server) moduleAPI(w http.ResponseWriter, r *http.Request) {
	id := r.Context().Value(identityKey{}).(auth.Identity)
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/api/v1/module-api/"), "/", 2)
	if len(parts) != 2 || parts[0] == "files" || parts[0] == "terminal" {
		fail(w, 404, "Not found")
		return
	}
	module, ok := modules.Read()[parts[0]]
	if !ok || !module.Enabled {
		fail(w, 404, "Module disabled")
		return
	}
	if id.Role != "admin" && !module.MemberAccess {
		fail(w, 403, "Administrator permissions required")
		return
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if r.Header.Get("Origin") != scheme+"://"+r.Host {
			fail(w, 403, "Invalid request origin")
			return
		}
	}
	client, e := s.ModuleClient(parts[0])
	if e != nil {
		fail(w, 404, "Module disabled")
		return
	}
	proxy := httputil.ReverseProxy{Transport: client.Transport, Rewrite: func(p *httputil.ProxyRequest) {
		p.Out.URL.Scheme = "http"
		p.Out.URL.Host = "module"
		p.Out.URL.Path = "/" + parts[1]
		v := p.Out.URL.Query()
		v.Set("user", id.Username)
		p.Out.URL.RawQuery = v.Encode()
		p.Out.Header.Del("Cookie")
		p.Out.Header.Del("Authorization")
		p.Out.Header.Set("X-PaNasMs-Role", id.Role)
	}}
	proxy.ServeHTTP(w, r)
}

const (
	driveSyncPath           = "/api/v1/drive/sync"
	drivePanelPath          = "/api/v1/module-api/drive"
	driveSyncBodyLimit      = 6 << 20
	driveSyncResponseLimit  = 8 << 20
	driveSyncMaxActive      = 4
	driveAuthorizeMaxActive = 16
	driveAuthorizeTimeout   = 5 * time.Second
	driveSyncTimeout        = 2 * time.Minute
)

var driveAuthorization = regexp.MustCompile(`^Bearer [a-f0-9]{64}$`)

func driveTransportAllowed(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	addr := peer.Addr().Unmap()
	if !addr.IsLoopback() && !addr.IsPrivate() {
		return false
	}
	// A proxy on the LAN may carry public traffic. Forwarding headers
	// disqualify plain HTTP and never establish the peer or transport.
	for key := range r.Header {
		name := strings.ToLower(key)
		if name == "forwarded" || name == "via" || name == "x-real-ip" || strings.HasPrefix(name, "x-forwarded-") {
			return false
		}
	}
	return true
}

func (s *Server) authorizeDrive(w http.ResponseWriter, r *http.Request, authorization string) *http.Client {
	if s.driveAuthorizeActive.Add(1) > driveAuthorizeMaxActive {
		s.driveAuthorizeActive.Add(-1)
		fail(w, http.StatusTooManyRequests, "Too many active Drive authorization requests")
		return nil
	}
	defer s.driveAuthorizeActive.Add(-1)

	if !modules.Enabled("drive") {
		fail(w, http.StatusNotFound, "Drive module disabled")
		return nil
	}
	client, err := s.ModuleClient("drive")
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "Drive module unavailable")
		return nil
	}
	// The transport dials a fixed socket regardless of any redirect target.
	moduleClient := &http.Client{
		Transport:     client.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       driveAuthorizeTimeout,
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://module/authorize", nil)
	req.Header.Set("Authorization", authorization)
	resp, err := moduleClient.Do(req)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "Drive module unavailable")
		return nil
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		moduleClient.Timeout = driveSyncTimeout
		return moduleClient
	case http.StatusUnauthorized, http.StatusForbidden:
		fail(w, resp.StatusCode, "Drive device token rejected")
	default:
		fail(w, http.StatusServiceUnavailable, "Drive module unavailable")
	}
	return nil
}

func (s *Server) driveSync(w http.ResponseWriter, r *http.Request) {
	authorization := r.Header.Values("Authorization")
	if len(authorization) != 1 || !driveAuthorization.MatchString(authorization[0]) ||
		len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 {
		fail(w, http.StatusUnauthorized, "A Drive device token is required")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusBadRequest, "Query parameters are not accepted")
		return
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		fail(w, http.StatusUnsupportedMediaType, "Expected application/json")
		return
	}
	if r.ContentLength > driveSyncBodyLimit {
		fail(w, http.StatusRequestEntityTooLarge, "Drive sync request is too large")
		return
	}
	for _, name := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
		if _, exists := r.Trailer[name]; exists {
			fail(w, http.StatusUnauthorized, "A Drive device token is required")
			return
		}
	}
	client := s.authorizeDrive(w, r, authorization[0])
	if client == nil {
		return
	}
	if s.driveSyncActive.Add(1) > driveSyncMaxActive {
		s.driveSyncActive.Add(-1)
		fail(w, http.StatusTooManyRequests, "Too many active Drive sync requests")
		return
	}
	defer s.driveSyncActive.Add(-1)

	conn := http.NewResponseController(w)
	_ = conn.SetReadDeadline(time.Now().Add(time.Minute))
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, driveSyncBodyLimit))
	if err == nil {
		w.Header().Del("Connection")
		_ = conn.SetReadDeadline(time.Time{})
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		fail(w, http.StatusRequestTimeout, "Drive sync request body timed out")
		return
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		fail(w, http.StatusRequestEntityTooLarge, "Drive sync request is too large")
		return
	}
	if err != nil || !json.Valid(raw) {
		fail(w, http.StatusBadRequest, "Invalid JSON request")
		return
	}
	if len(r.Trailer.Values("Authorization")) != 0 || len(r.Trailer.Values("Cookie")) != 0 ||
		len(r.Trailer.Values("Proxy-Authorization")) != 0 {
		fail(w, http.StatusUnauthorized, "A Drive device token is required")
		return
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://module/sync", bytes.NewReader(raw))
	req.Header.Set("Authorization", authorization[0])
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "Drive module unavailable")
		return
	}
	defer resp.Body.Close()
	mediaType, _, mediaErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/json" || resp.StatusCode < 200 ||
		(resp.StatusCode >= 300 && resp.StatusCode < 400) || resp.ContentLength > driveSyncResponseLimit {
		fail(w, http.StatusBadGateway, "Invalid Drive module response")
		return
	}
	reply, err := io.ReadAll(io.LimitReader(resp.Body, driveSyncResponseLimit+1))
	if err != nil || len(reply) > driveSyncResponseLimit || !json.Valid(reply) {
		fail(w, http.StatusBadGateway, "Invalid Drive module response")
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(driveSyncTimeout))
	defer conn.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	w.Write(reply)
}
