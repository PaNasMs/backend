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
