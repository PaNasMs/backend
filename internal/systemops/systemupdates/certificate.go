package systemupdates

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"syscall"
	"time"
)

type CertificateInfo struct {
	Enabled     bool   `json:"enabled"`
	Renewable   bool   `json:"renewable"`
	Subject     string `json:"subject"`
	Expires     string `json:"expires"`
	Fingerprint string `json:"fingerprint"`
}

func LocalCertificate() CertificateInfo { return defaults().localCertificate() }
func (s *service) localCertificate() CertificateInfo {
	_, err := os.Stat(s.path("/etc/panasms/https.enabled"))
	info := CertificateInfo{Enabled: err == nil}
	raw, err := os.ReadFile(s.path("/etc/panasms/tls.crt"))
	if err != nil {
		return info
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return info
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return info
	}
	info.Subject = c.Subject.String()
	info.Expires = c.NotAfter.UTC().Format(time.RFC3339)
	info.Fingerprint = fmt.Sprintf("%X", sha256.Sum256(c.Raw))
	info.Renewable = info.Enabled && len(rest) == 0 && c.Subject.String() == c.Issuer.String() && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
	return info
}
func RenewLocalCertificate(expected string) error { return defaults().renewLocalCertificate(expected) }
func (s *service) renewLocalCertificate(expected string) error {
	info := s.localCertificate()
	if !info.Renewable || info.Fingerprint != expected {
		return reject("Local certificate changed or unavailable")
	}
	path := s.path("/etc/panasms/tls.crt")
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(path, s.path("/etc/panasms/tls.key"))
	if err != nil {
		return err
	}
	c, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if fmt.Sprintf("%X", sha256.Sum256(c.Raw)) != expected {
		return reject("Local certificate changed")
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return reject("Unsupported certificate key")
	}
	c.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	c.NotBefore = now.Add(-5 * time.Minute)
	c.NotAfter = now.AddDate(1, 0, 0)
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		return err
	}
	if _, err = x509.ParseCertificate(der); err != nil {
		return err
	}
	owner := st.Sys().(*syscall.Stat_t)
	return s.writeOwned(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), st.Mode().Perm(), int(owner.Uid), int(owner.Gid))
}
