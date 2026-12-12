package systemupdates

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Maintenance holds the same exclusive lock as a package update while the child runs.
func Maintenance(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 || len(args) == 0 {
		return errors.New("Usage: sudo panasms-maintenance COMMAND [ARGUMENTS...]")
	}
	s := defaults()
	unlock, err := s.maintenance(ctx, false)
	if err != nil {
		return err
	}
	defer unlock()
	if err = s.adminPreflight(ctx, false); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = append(os.Environ(), s.env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func (s *service) adminPreflight(ctx context.Context, required bool) error {
	if err := s.moduleIdle(ctx, false); err != nil {
		return err
	}
	versions, err := s.installed(ctx)
	if err != nil {
		return err
	}
	if versions[core] == "" {
		if required {
			return errors.New("PaNasMs core is not installed")
		}
		return nil
	}
	return s.preflight(ctx, versions[core], true)
}

func TLS(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 || !(len(args) == 1 && (args[0] == "enable" || args[0] == "disable") || len(args) == 3 && args[0] == "enable") {
		return errors.New("Usage: sudo panasms-tls enable [CERTIFICATE KEY] | disable")
	}
	s := defaults()
	unlock, err := s.maintenance(ctx, false)
	if err != nil {
		return err
	}
	defer unlock()
	if err = s.adminPreflight(ctx, true); err != nil {
		return err
	}
	return s.changeTLS(ctx, args)
}

func (s *service) changeTLS(ctx context.Context, args []string) error {
	dir := s.path("/etc/panasms")
	var cert, key []byte
	var gid int
	var err error
	if args[0] == "enable" {
		cert, key, err = s.certificate(ctx, dir, args)
		if err != nil {
			return err
		}
		group, err := user.LookupGroup("panasms")
		if err != nil {
			return err
		}
		gid, err = strconv.Atoi(group.Gid)
		if err != nil {
			return err
		}
	}
	type backup struct {
		path string
		data []byte
		info os.FileInfo
	}
	var previous []backup
	names := []string{"https.enabled"}
	if args[0] == "enable" {
		names = []string{"tls.crt", "tls.key", "https.enabled"}
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			previous = append(previous, backup{path: path})
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unexpected TLS file: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		previous = append(previous, backup{path, data, info})
	}
	marker := previous[len(previous)-1]
	restart := func(ctx context.Context) error {
		_, err := s.run(ctx, []string{"systemctl", "restart", "panasms-core"}, commandOptions{})
		return err
	}
	err = func() error {
		if args[0] == "enable" {
			if err := s.writeOwned(previous[0].path, cert, 0640, 0, gid); err != nil {
				return err
			}
			if err := s.writeOwned(previous[1].path, key, 0640, 0, gid); err != nil {
				return err
			}
			if marker.info == nil {
				if err := s.writeFile(marker.path, nil, 0644); err != nil {
					return err
				}
			}
		} else if err := os.Remove(marker.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := restart(ctx); err != nil {
			return err
		}
		return s.healthy(ctx)
	}()
	if err == nil {
		return nil
	}
	for _, old := range previous {
		if old.info == nil {
			if e := os.Remove(old.path); e != nil && !os.IsNotExist(e) {
				err = errors.Join(err, e)
			}
			continue
		}
		st := old.info.Sys().(*syscall.Stat_t)
		err = errors.Join(err, s.writeOwned(old.path, old.data, old.info.Mode().Perm(), int(st.Uid), int(st.Gid)))
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	return errors.Join(err, restart(cleanup))
}

func (s *service) certificate(ctx context.Context, dir string, args []string) ([]byte, []byte, error) {
	var certPath, keyPath string
	if len(args) == 3 {
		certPath, keyPath = args[1], args[2]
	} else {
		tmp, err := os.MkdirTemp(dir, "tls-")
		if err != nil {
			return nil, nil, err
		}
		defer os.RemoveAll(tmp)
		certPath, keyPath = filepath.Join(tmp, "tls.crt"), filepath.Join(tmp, "tls.key")
		host, err := os.Hostname()
		if err != nil {
			return nil, nil, err
		}
		if !regexp.MustCompile(`^[a-zA-Z0-9.-]+$`).MatchString(host) {
			return nil, nil, errors.New("Invalid hostname")
		}
		data, err := s.run(ctx, []string{"hostname", "-I"}, commandOptions{})
		if err != nil {
			return nil, nil, err
		}
		sans := []string{"DNS:" + host, "DNS:" + host + ".local", "IP:127.0.0.1"}
		for _, address := range strings.Fields(string(data)) {
			ip := net.ParseIP(address)
			if ip == nil {
				return nil, nil, errors.New("Invalid address")
			}
			sans = append(sans, "IP:"+ip.String())
		}
		_, err = s.run(ctx, []string{"openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "365", "-subj", "/CN=" + host, "-addext", "subjectAltName=" + strings.Join(sans, ","), "-keyout", keyPath, "-out", certPath}, commandOptions{})
		if err != nil {
			return nil, nil, err
		}
	}
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	if !time.Now().Before(leaf.NotAfter) {
		return nil, nil, errors.New("Expired certificate")
	}
	return cert, key, nil
}
