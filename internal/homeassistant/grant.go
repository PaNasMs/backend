package homeassistant

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"math/big"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"panasms.local/backend/internal/auth"
)

const Directory = "/etc/panasms/home-assistant"
const Port = 18444
const service = "/etc/avahi/services/panasms-ha.service"

type Grant struct {
	User             string
	UID              int
	Principal, Epoch string
	Power, Cooling   bool
	Backup           string
}

func (g Grant) Scopes() []string {
	scopes := []string{"monitor"}
	if g.Power {
		scopes = append(scopes, "power")
	}
	if g.Cooling {
		scopes = append(scopes, "cooling")
	}
	if g.Backup != "" {
		scopes = append(scopes, "backup")
	}
	return scopes
}

var digestPattern = regexp.MustCompile("^[0-9a-f]{64}$")

func Digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func Lookup(dir, header string) (Grant, error) {
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || !digestPattern.MatchString(token) {
		return Grant{}, errors.New("invalid credential")
	}
	data, err := os.ReadFile(filepath.Join(dir, Digest([]byte(token))+".json"))
	if err != nil {
		return Grant{}, err
	}
	var grant Grant
	err = json.Unmarshal(data, &grant)
	return grant, err
}

func save(path string, data []byte, gid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ha-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chown(os.Geteuid(), gid)
	}
	if err == nil {
		err = f.Chmod(0640)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func identity(dir string, gid int) (tls.Certificate, error) {
	path := filepath.Join(dir, "identity.pem")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		now := time.Now()
		spec := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		cert, err := x509.CreateCertificate(rand.Reader, spec, spec, pub, key)
		if err != nil {
			return tls.Certificate{}, err
		}
		pk, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return tls.Certificate{}, err
		}
		pair := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})...)
		if err = save(path, pair, gid); err != nil {
			return tls.Certificate{}, err
		}
	}
	return tls.LoadX509KeyPair(path, path)
}

func Admin(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("root access required")
	}
	if len(args) == 2 && args[0] == "revoke" && digestPattern.MatchString(args[1]) {
		return os.Remove(filepath.Join(Directory, args[1]+".json"))
	}
	if len(args) < 2 || args[0] != "pair" {
		return errors.New("use pair USER [power] [cooling] [backup=PLAN_ID] or revoke ID")
	}
	account, err := auth.LookupPanel(args[1], nil)
	if err != nil || account.Role != "admin" {
		return errors.New("select a NAS administrator")
	}
	g := Grant{User: account.Username, UID: account.UID, Principal: account.Principal, Epoch: account.Epoch}
	for _, arg := range args[2:] {
		switch arg {
		case "power":
			g.Power = true
		case "cooling":
			g.Cooling = true
		default:
			plan, ok := strings.CutPrefix(arg, "backup=")
			if !ok || !regexp.MustCompile("^[a-zA-Z0-9_-]{1,100}$").MatchString(plan) {
				return errors.New("invalid permission")
			}
			g.Backup = plan
		}
	}
	group, err := user.LookupGroup("panasms")
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(Directory, 0750); err != nil {
		return err
	}
	if err = os.Chown(Directory, 0, gid); err != nil {
		return err
	}
	if err = os.Chmod(Directory, 0750); err != nil {
		return err
	}
	dir, err := os.Open(Directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	cert, err := identity(Directory, gid)
	if err != nil {
		return err
	}
	fingerprint := Digest(cert.Certificate[0])
	ad := fmt.Sprintf(`<service-group><name replace-wildcards="yes">PaNasMs on %%h</name><service><type>_panasms._tcp</type><port>%d</port><txt-record>id=%s</txt-record></service></service-group>`, Port, fingerprint)
	if err = save(service, []byte(ad), gid); err != nil {
		return err
	}
	if err = os.Chmod(service, 0644); err != nil {
		return err
	}
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		return err
	}
	token := hex.EncodeToString(secret)
	id := Digest([]byte(token))
	data, err := json.Marshal(g)
	if err != nil {
		return err
	}
	if err = save(filepath.Join(Directory, id+".json"), data, gid); err != nil {
		return err
	}
	fmt.Printf("Grant ID %s\nPermissions %s\nPairing credential (shown once) %s.%s\n", id, strings.Join(g.Scopes(), ", "), fingerprint, token)
	return nil
}
