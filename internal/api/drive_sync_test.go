package api

import (
	"encoding/json"
	"errors"
	"io"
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
	r.Header.Set("Origin", "http://nas")
	r.Header.Set("X-PaNasMs-Request", "1")
	r.Header.Set("Authorization", testDriveAuthorization)
	r.Header.Set("Content-Type", "application/json")
	return r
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
			if calls != 1 || w.Code != tc.status || w.Body.String() != tc.body {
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
					if r.URL.Path != "/sync" {
						t.Fatalf("unexpected module request to %s", r.URL)
					}
					if tc.resp == nil {
						return nil, errors.New("socket unavailable")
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
	started := make(chan struct{}, driveSyncMaxActive)
	release := make(chan struct{}, driveSyncMaxActive)
	defer close(release)
	var calls atomic.Int32
	handler := (&Server{ModuleClient: func(string) (*http.Client, error) {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if calls.Add(1) > driveSyncMaxActive {
				return nil, errors.New("request escaped concurrency limit")
			}
			started <- struct{}{}
			<-release
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		})}, nil
	}}).Handler()
	done := make(chan int, driveSyncMaxActive)
	for range driveSyncMaxActive {
		go func() {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, driveRequest("/api/v1/drive/sync", "{}"))
			done <- w.Code
		}()
	}
	deadline := time.After(5 * time.Second)
	for range driveSyncMaxActive {
		select {
		case <-started:
		case <-deadline:
			t.Fatal("Drive sync calls did not reach the module")
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, driveRequest("/api/v1/drive/sync", "{}"))
	if w.Code != http.StatusTooManyRequests || !json.Valid(w.Body.Bytes()) {
		t.Errorf("got %d %q, want JSON with status 429", w.Code, w.Body)
	}
	for range driveSyncMaxActive {
		release <- struct{}{}
	}
	for range driveSyncMaxActive {
		select {
		case status := <-done:
			if status != http.StatusOK {
				t.Errorf("active request returned %d", status)
			}
		case <-deadline:
			t.Fatal("Drive sync calls did not finish")
		}
	}
}
