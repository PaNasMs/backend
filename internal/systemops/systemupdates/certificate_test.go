package systemupdates

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestLocalRenewal(t *testing.T) {
	s := fixture(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "nas"}, DNSNames: []string{"nas.local"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, s, "/etc/panasms/tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
	put(t, s, "/etc/panasms/tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if s.localCertificate().Renewable {
		t.Fatal("HTTP only")
	}
	put(t, s, "/etc/panasms/https.enabled", nil)
	orig := s.localCertificate()
	if err = s.renewLocalCertificate(orig.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if err = s.renewLocalCertificate(orig.Fingerprint); err == nil {
		t.Fatal("stale plan")
	}
	pair, err := tls.LoadX509KeyPair(s.path("/etc/panasms/tls.crt"), s.path("/etc/panasms/tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname("nas.local") != nil || leaf.NotAfter.Before(time.Now().AddDate(0, 11, 0)) {
		t.Fatal(err)
	}
}
