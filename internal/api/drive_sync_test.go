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

	"panasms.local/backend/internal/modules"
)

var testDriveAuthorization = "Bearer " + strings.Repeat("ab01", 16)

func driveRegistry(t *testing.T, enabled bool) {
	t.Helper()
	old := modules.Root
	modules.Root = t.TempDir()
	t.Cleanup(func() { modules.Root = old })
	registry := `{"drive":{"id":"drive","enabled":` + strconv.FormatBool(enabled) + `}}`
	if err := os.WriteFile(filepath.Join(modules.Root, "registry.json"), []byte(registry), 0600); err != nil {
		t.Fatal(err)
	}
}

func driveRequest(path, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://nas"+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Origin", "http://nas")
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
			s := &Server{ModuleClient: func(id string) (*http.Client, error) {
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
			r := driveRequest("/api/v1/drive/sync", request)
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

func TestDriveTransportRequiresTLSOrLoopback(t *testing.T) {
	for _, path := range []string{driveSyncPath, drivePanelPath + "/pair"} {
		for _, tc := range []struct {
			name, scheme, peer string
			status             int
		}{
			{"plaintext network", "http", "192.0.2.1:12345", http.StatusForbidden},
			{"plaintext loopback", "http", "[::1]:12345", http.StatusUnauthorized},
			{"TLS network", "https", "192.0.2.1:12345", http.StatusUnauthorized},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				handler := (&Server{Secure: tc.scheme == "https"}).Handler()
				r := httptest.NewRequest(http.MethodPost, tc.scheme+"://nas"+path, nil)
				r.RemoteAddr = tc.peer
				r.Header.Set("Origin", tc.scheme+"://nas")
				r.Header.Set("X-PaNasMs-Request", "1")
				r.Header.Set("X-Forwarded-Proto", "https")
				r.Header.Set("X-Forwarded-For", "127.0.0.1")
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
