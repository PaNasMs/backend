package systemupdates

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestProtocolRestartFailureRestoresPriorState(t *testing.T) {
	s := fixture(t)
	marker := "/etc/panasms/https.enabled"
	put(t, s, marker, []byte("active"))
	put(t, s, "/etc/panasms/tls.key", []byte("prior key"))
	put(t, s, "/etc/panasms/tls.crt", []byte("prior cert"))
	attempts := 0
	failure := errors.New("restart failure")
	s.run = func(ctx context.Context, args []string, options commandOptions) ([]byte, error) {
		if strings.Join(args, " ") != "systemctl restart panasms-core" {
			t.Fatalf("unexpected command %v", args)
		}
		attempts++
		data, err := os.ReadFile(s.path(marker))
		if attempts == 1 {
			if !os.IsNotExist(err) {
				t.Fatal("TLS marker still present on restart")
			}
			return nil, failure
		}
		if string(data) != "active" || err != nil {
			t.Fatalf("protocol not restored before restarting: %q, %v", data, err)
		}
		return nil, nil
	}
	if err := s.changeTLS(context.Background(), []string{"disable"}); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if attempts != 2 {
		t.Fatalf("expected two restarts, got %d", attempts)
	}
	for path, value := range map[string]string{"tls.key": "prior key", "tls.crt": "prior cert"} {
		data, err := os.ReadFile(s.path("/etc/panasms/" + path))
		if err != nil || string(data) != value {
			t.Fatal(path, err)
		}
	}
}

func TestTLSDisableCancellationRestoresMarkerWithoutReadingCredentials(t *testing.T) {
	s := fixture(t)
	marker := s.path("/etc/panasms/https.enabled")
	put(t, s, "/etc/panasms/https.enabled", []byte("previous"))
	for _, name := range []string{"tls.crt", "tls.key"} {
		if err := os.Symlink("missing-managed-credential", s.path("/etc/panasms/"+name)); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	s.run = func(c context.Context, args []string, options commandOptions) ([]byte, error) {
		if strings.Join(args, " ") != "systemctl restart panasms-core" {
			t.Fatalf("unexpected command %v", args)
		}
		calls++
		switch calls {
		case 1:
			if _, err := os.Lstat(marker); !os.IsNotExist(err) {
				t.Fatalf("TLS marker present before restart: %v", err)
			}
			cancel() // An interrupt arrives between the HTTP restart and health check.
		case 2:
			if _, ok := c.Deadline(); !ok || c.Err() != nil {
				t.Fatalf("rollback context: deadline %t, error %v", ok, c.Err())
			}
			data, err := os.ReadFile(marker)
			if err != nil || string(data) != "previous" {
				t.Fatalf("restored marker %q, %v", data, err)
			}
		}
		return nil, nil
	}
	if err := s.changeTLS(ctx, []string{"disable"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if calls != 2 {
		t.Fatalf("restart calls: %d", calls)
	}
	for _, name := range []string{"tls.crt", "tls.key"} {
		dest, err := os.Readlink(s.path("/etc/panasms/" + name))
		if err != nil || dest != "missing-managed-credential" {
			t.Fatalf("%s changed: %q, %v", name, dest, err)
		}
	}
}
