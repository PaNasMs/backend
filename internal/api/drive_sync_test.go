package api

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"panasms.local/backend/internal/auth"
	"panasms.local/backend/internal/modules"
)

var testDriveAuthorization = "Bearer " + strings.Repeat("ab01", 16)

func driveRegistry(t *testing.T, enabled bool) {
	t.Helper()
	old := modules.Root
	modules.Root = t.TempDir()
	t.Cleanup(func() { modules.Root = old })
	registry := `{"drive":{"id":"drive","memberAccess":true,"enabled":` + strconv.FormatBool(enabled) + `}}`
	if err := os.WriteFile(filepath.Join(modules.Root, "registry.json"), []byte(registry), 0600); err != nil {
		t.Fatal(err)
	}
}

func driveRequest(path, body string) *http.Request {
	return driveRequestAt("http://nas", path, body)
}

func driveRequestAt(origin, path, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Origin", origin)
	r.Header.Set("X-PaNasMs-Request", "1")
	r.Header.Set("Authorization", testDriveAuthorization)
	r.Header.Set("Content-Type", "application/json")
	return r
}

func driveAuthorizedResponse() *http.Response {
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}
}

func TestDriveSyncForwardsOnlyDeviceRequest(t *testing.T) {
	driveRegistry(t, true)
	const request = `{"action":"read"}`
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"success", http.StatusOK, `{"data":"aGVsbG8="}`},
		{"rejected by module", http.StatusUnauthorized, `{"error":"Device token rejected"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			s := &Server{Secure: true, ModuleClient: func(id string) (*http.Client, error) {
				if id != "drive" {
					t.Fatalf("requested module %q", id)
				}
				return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.URL.Path == "/authorize" {
						if r.Method != http.MethodPost || r.URL.String() != "http://module/authorize" ||
							len(r.Header) != 1 || r.Header.Get("Authorization") != testDriveAuthorization ||
							r.Body != nil || len(r.Trailer) != 0 {
							t.Error("unexpected authorization request")
						}
						if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > 5*time.Second {
							t.Error("authorization request has no short deadline")
						}
						return driveAuthorizedResponse(), nil
					}
					if r.Method != http.MethodPost || r.URL.String() != "http://module/sync" {
						t.Errorf("forwarded %s %s", r.Method, r.URL)
					}
					if len(r.Header) != 2 || r.Header.Get("Authorization") != testDriveAuthorization ||
						r.Header.Get("Content-Type") != "application/json" || len(r.Trailer) != 0 {
						t.Errorf("unexpected module request headers")
					}
					raw, err := io.ReadAll(r.Body)
					if err != nil || string(raw) != request {
						t.Errorf("unexpected module request body %q, error %v", raw, err)
					}
					return &http.Response{
						StatusCode: tc.status,
						Header: http.Header{
							"Content-Type":   {"application/json; charset=utf-8"},
							"Set-Cookie":     {"panasms_session=from-module"},
							"X-Module-Extra": {"internal"},
						},
						Body: io.NopCloser(strings.NewReader(tc.body)),
					}, nil
				})}, nil
			}}
			r := driveRequestAt("https://nas", driveSyncPath, request)
			r.Header.Set("X-PaNasMs-Role", "admin")
			r.Header.Set("X-PaNasMs-User", "someone")
			r.Header.Set("X-Forwarded-For", "192.0.2.1")
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if calls != 2 || w.Code != tc.status || w.Body.String() != tc.body {
				t.Fatalf("got %d module calls and response %d %q", calls, w.Code, w.Body)
			}
			if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Set-Cookie") != "" ||
				w.Header().Get("X-Module-Extra") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected response headers %v", w.Header())
			}
		})
	}
}

func TestDriveSyncRejectsInvalidRequests(t *testing.T) {
	driveRegistry(t, true)
	handler := (&Server{ModuleClient: func(string) (*http.Client, error) {
		t.Fatal("invalid request reached the module")
		return nil, nil
	}}).Handler()
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"other origin", func(r *http.Request) { r.Header.Set("Origin", "http://another-host") }, 403},
		{"missing request header", func(r *http.Request) { r.Header.Del("X-PaNasMs-Request") }, 403},
		{"missing device token", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"duplicate device token", func(r *http.Request) { r.Header.Add("Authorization", testDriveAuthorization) }, 401},
		{"combined device tokens", func(r *http.Request) {
			r.Header.Set("Authorization", testDriveAuthorization+", "+testDriveAuthorization)
		}, 401},
		{"upper case token", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 64)) }, 401},
		{"short token", func(r *http.Request) { r.Header.Set("Authorization", "Bearer ab01") }, 401},
		{"other auth scheme", func(r *http.Request) { r.Header.Set("Authorization", "Basic dXNlcjpwYXNz") }, 401},
		{"credential in trailer", func(r *http.Request) {
			r.Trailer = http.Header{"Authorization": {testDriveAuthorization}}
		}, 401},
		{"session cookie", func(r *http.Request) { r.Header.Set("Cookie", "panasms_session=ignored") }, 401},
		{"proxy credential", func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Basic dXNlcjpwYXNz") }, 401},
		{"extra query", func(r *http.Request) { r.URL.RawQuery = "user=admin" }, 400},
		{"empty query", func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		{"wrong type", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		{"oversize known length", func(r *http.Request) { r.ContentLength = driveSyncBodyLimit + 1 }, 413},
		{"wrong method", func(r *http.Request) { r.Method = http.MethodGet }, 404},
		{"unknown route", func(r *http.Request) { r.URL.Path = "/api/v1/drive/health" }, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := driveRequest("/api/v1/drive/sync", "{}")
			tc.change(r)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status || !json.Valid(w.Body.Bytes()) {
				t.Fatalf("got %d %q, want JSON with status %d", w.Code, w.Body, tc.status)
			}
		})
	}
}

func TestDriveSyncBoundsRequestBody(t *testing.T) {
	driveRegistry(t, true)
	calls := 0
	handler := (&Server{ModuleClient: func(string) (*http.Client, error) {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/authorize" {
				return driveAuthorizedResponse(), nil
			}
			calls++
			if r.ContentLength != driveSyncBodyLimit {
				t.Errorf("forwarded %d bytes, want %d", r.ContentLength, driveSyncBodyLimit)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		})}, nil
	}}).Handler()
	const prefix, suffix = `{"data":"`, `"}`
	body := prefix + strings.Repeat("a", driveSyncBodyLimit-len(prefix)-len(suffix)) + suffix
	for _, tc := range []struct {
		name   string
		body   string
		status int
		calls  int
	}{
		{"multiple JSON values", "{} {}", 400, 0},
		{"oversize chunked", body + " ", 413, 0},
		{"within limit", body, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = 0
			r := driveRequest("/api/v1/drive/sync", tc.body)
			r.ContentLength = -1
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status || calls != tc.calls || !json.Valid(w.Body.Bytes()) {
				t.Fatalf("got %d %q and %d module calls, want status %d and %d calls", w.Code, w.Body, calls, tc.status, tc.calls)
			}
		})
	}
}

func TestDriveSyncFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		status  int
		resp    *http.Response
	}{
		{"disabled module", false, 404, nil},
		{"unavailable module", true, 503, nil},
		{"non-JSON module reply", true, 502, &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/html"}},
			Body:       io.NopCloser(strings.NewReader("internal error")),
		}},
		{"malformed JSON module reply", true, 502, &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader("{")),
		}},
		{"oversize JSON module reply", true, 502, &http.Response{
			StatusCode:    http.StatusOK,
			ContentLength: -1,
			Header:        http.Header{"Content-Type": {"application/json"}},
			Body:          io.NopCloser(strings.NewReader("{}" + strings.Repeat(" ", driveSyncResponseLimit-1))),
		}},
		{"module redirect", true, 502, &http.Response{
			StatusCode: http.StatusTemporaryRedirect,
			Header:     http.Header{"Content-Type": {"application/json"}, "Location": {"/other"}},
			Body:       io.NopCloser(strings.NewReader(`{}`)),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			driveRegistry(t, tc.enabled)
			handler := (&Server{ModuleClient: func(string) (*http.Client, error) {
				if !tc.enabled {
					t.Fatal("disabled module was requested")
				}
				return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if tc.resp == nil {
						return nil, errors.New("socket unavailable")
					}
					if r.URL.Path == "/authorize" {
						return driveAuthorizedResponse(), nil
					}
					if r.URL.Path != "/sync" {
						t.Fatalf("unexpected module request to %s", r.URL)
					}
					return tc.resp, nil
				})}, nil
			}}).Handler()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, driveRequest("/api/v1/drive/sync", "{}"))
			if w.Code != tc.status || !json.Valid(w.Body.Bytes()) || w.Header().Get("Location") != "" {
				t.Fatalf("got %d %q, want JSON with status %d", w.Code, w.Body, tc.status)
			}
		})
	}
}

func TestDriveSyncLimitsConcurrentRequests(t *testing.T) {
	driveRegistry(t, true)
	for _, tc := range []struct {
		name      string
		phase     string
		limit     int
		responded int
	}{
		{"authorization", "/authorize", driveAuthorizeMaxActive, http.StatusUnauthorized},
		{"sync", "/sync", driveSyncMaxActive, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{}, tc.limit)
			release := make(chan struct{}, tc.limit)
			defer close(release)
			var calls atomic.Int32
			handler := (&Server{ModuleClient: func(string) (*http.Client, error) {
				return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path != tc.phase {
						return driveAuthorizedResponse(), nil
					}
					if calls.Add(1) > int32(tc.limit) {
						return nil, errors.New("request escaped concurrency limit")
					}
					started <- struct{}{}
					<-release
					return &http.Response{
						StatusCode: tc.responded,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{}`)),
					}, nil
				})}, nil
			}}).Handler()
			done := make(chan int, tc.limit)
			for range tc.limit {
				go func() {
					w := httptest.NewRecorder()
					handler.ServeHTTP(w, driveRequest(driveSyncPath, "{}"))
					done <- w.Code
				}()
			}
			deadline := time.After(5 * time.Second)
			for range tc.limit {
				select {
				case <-started:
				case <-deadline:
					t.Fatal("Drive calls did not reach the module")
				}
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, driveRequest(driveSyncPath, "{}"))
			if w.Code != http.StatusTooManyRequests || !json.Valid(w.Body.Bytes()) {
				t.Errorf("got %d %q, want JSON with status 429", w.Code, w.Body)
			}
			for range tc.limit {
				release <- struct{}{}
			}
			for range tc.limit {
				select {
				case status := <-done:
					if status != tc.responded {
						t.Errorf("active request returned %d", status)
					}
				case <-deadline:
					t.Fatal("Drive calls did not finish")
				}
			}
		})
	}
}

func TestDriveLocalHTTPAndRemoteHTTPS(t *testing.T) {
	driveRegistry(t, true)
	s := testServer(t)
	id := auth.Identity{Username: "alice", UID: 1000, Role: "user", Epoch: "epoch"}
	token, err := s.Store.Session(id.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Store.SessionDetails(token, id.UID, id.Epoch, "", "test"); err != nil {
		t.Fatal(err)
	}
	s.Agent = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return externalJSON(200, id), nil
	})}
	s.ModuleClient = func(name string) (*http.Client, error) {
		if name != "drive" {
			t.Fatalf("unexpected module %q", name)
		}
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/authorize":
				return driveAuthorizedResponse(), nil
			case "/panel", "/devices":
				if r.URL.Query().Get("user") != id.Username || r.Header.Get("Cookie") != "" {
					t.Fatal("invalid panel identity")
				}
			case "/sync":
				if r.Header.Get("Authorization") != testDriveAuthorization {
					t.Fatal("missing device token")
				}
			default:
				t.Fatalf("unexpected module path %q", r.URL.Path)
			}
			return externalJSON(200, map[string]bool{"ok": true}), nil
		})}, nil
	}

	const panel = drivePanelPath + "/"
	for _, scheme := range []string{"http", "https"} {
		s.Secure = scheme == "https"
		handler := s.Handler()
		peer, other := "192.168.10.8:12345", "https"
		if s.Secure {
			peer, other = "192.0.2.1:12345", "http"
		}
		for _, tc := range []struct {
			method, path, origin string
			authenticated        bool
			status               int
		}{
			{"GET", panel + "panel", "", true, 200},
			{"GET", panel + "panel", "", false, 401},
			{"POST", panel + "devices", scheme, true, 200},
			{"POST", panel + "devices", scheme, false, 401},
			{"POST", panel + "devices", other, true, 403},
			{"POST", driveSyncPath, scheme, true, 200},
			{"POST", driveSyncPath, scheme, false, 401},
			{"POST", driveSyncPath, other, true, 403},
		} {
			t.Run(scheme+tc.path+"/"+http.StatusText(tc.status), func(t *testing.T) {
				r := httptest.NewRequest(tc.method, scheme+"://nas"+tc.path, nil)
				r.RemoteAddr = peer
				if tc.method == "POST" {
					r.Body = io.NopCloser(strings.NewReader("{}"))
					r.ContentLength = 2
					r.Header.Set("Content-Type", "application/json")
					r.Header.Set("X-PaNasMs-Request", "1")
					r.Header.Set("Origin", tc.origin+"://nas")
				}
				if tc.authenticated {
					if tc.path == driveSyncPath {
						r.Header.Set("Authorization", testDriveAuthorization)
					} else {
						r.AddCookie(&http.Cookie{Name: "panasms_session", Value: token})
					}
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if w.Code != tc.status {
					t.Fatalf("got %d %q, want %d", w.Code, w.Body, tc.status)
				}
			})
		}
	}
}

func TestDriveTransportBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, scheme, peer, header, value string
		status                            int
	}{
		{"loopback", "http", "[::1]:12345", "", "", 401},
		{"private 10", "http", "10.0.0.1:12345", "", "", 401},
		{"private 172", "http", "172.31.255.254:12345", "", "", 401},
		{"private 192", "http", "192.168.0.11:12345", "", "", 401},
		{"mapped private", "http", "[::ffff:10.0.0.1]:12345", "", "", 401},
		{"unique local", "http", "[fd00::1]:12345", "", "", 401},
		{"remote IPv4", "http", "192.0.2.1:12345", "", "", 403},
		{"remote IPv6", "http", "[2001:db8::1]:12345", "", "", 403},
		{"outside private", "http", "172.32.0.1:12345", "", "", 403},
		{"link-local", "http", "[fe80::1]:12345", "", "", 403},
		{"bad peer", "http", "not-an-address", "", "", 403},
		{"spoofed private", "http", "192.0.2.1:12345", "X-Forwarded-For", "10.0.0.1", 403},
		{"proxy address", "http", "10.0.0.1:12345", "X-Forwarded-For", "127.0.0.1", 403},
		{"proxy scheme", "http", "10.0.0.1:12345", "X-Forwarded-Proto", "https", 403},
		{"proxy host", "http", "10.0.0.1:12345", "X-Forwarded-Host", "", 403},
		{"proxy real IP", "http", "[fd00::1]:12345", "X-Real-IP", "10.0.0.1", 403},
		{"proxy via", "http", "192.168.1.1:12345", "Via", "1.1 upstream", 403},
		{"loopback proxy", "http", "127.0.0.1:12345", "Forwarded", "for=127.0.0.1;proto=https", 403},
		{"TLS proxy", "https", "10.0.0.1:12345", "X-Forwarded-For", "192.0.2.1", 401},
	} {
		handler := (&Server{Secure: tc.scheme == "https"}).Handler()
		for _, path := range []string{driveSyncPath, drivePanelPath + "/devices"} {
			t.Run(tc.name+path, func(t *testing.T) {
				origin := tc.scheme + "://nas"
				r := httptest.NewRequest(http.MethodPost, origin+path, nil)
				r.RemoteAddr = tc.peer
				r.Header.Set("Origin", origin)
				r.Header.Set("X-PaNasMs-Request", "1")
				if tc.header != "" {
					r.Header.Set(tc.header, tc.value)
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if w.Code != tc.status {
					t.Fatalf("got %d %q, want %d", w.Code, w.Body, tc.status)
				}
			})
		}
	}
}

type unreadDriveBody struct{ t *testing.T }

func (b unreadDriveBody) Read([]byte) (int, error) {
	b.t.Error("request body read before successful authorization")
	return 0, io.EOF
}
func (unreadDriveBody) Close() error { return nil }

func TestDrivePreflightRejectsBeforeReadingBody(t *testing.T) {
	driveRegistry(t, true)
	for _, tc := range []struct {
		reply, want int
	}{
		{http.StatusUnauthorized, http.StatusUnauthorized},
		{http.StatusForbidden, http.StatusForbidden},
		{http.StatusOK, http.StatusServiceUnavailable},
		{http.StatusTemporaryRedirect, http.StatusServiceUnavailable},
	} {
		t.Run(http.StatusText(tc.reply), func(t *testing.T) {
			authorize := 0
			handler := (&Server{ModuleClient: func(string) (*http.Client, error) {
				return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					authorize++
					if r.URL.Path != "/authorize" {
						t.Fatalf("unexpected module request to %s", r.URL)
					}
					return &http.Response{
						StatusCode: tc.reply, Body: http.NoBody,
						Header: http.Header{"Location": {"/sync"}, "Set-Cookie": {"ignored=1"}},
					}, nil
				})}, nil
			}}).Handler()
			r := driveRequest(driveSyncPath, "{}")
			r.Body = unreadDriveBody{t}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.want || authorize != 1 || !json.Valid(w.Body.Bytes()) ||
				w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" {
				t.Fatalf("got %d %q with %d module requests", w.Code, w.Body, authorize)
			}
		})
	}
}

func TestDrivePreflightClosesUnreadHTTPBody(t *testing.T) {
	driveRegistry(t, true)
	server := httptest.NewServer((&Server{ModuleClient: func(string) (*http.Client, error) {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody}, nil
		})}, nil
	}}).Handler())
	defer server.Close()
	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: nas\r\nOrigin: http://nas\r\nX-PaNasMs-Request: 1\r\nAuthorization: %s\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n", driveSyncPath, testDriveAuthorization); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized || !response.Close {
		t.Fatalf("got status %d and connection close %v", response.StatusCode, response.Close)
	}
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("connection remained open for unread request body: %v", err)
	}
}
