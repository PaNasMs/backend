package modulelifecycle

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOfficialCatalogFreshness(t *testing.T) {
	s, files, key := catalogFixture(t)
	src := officialSource()
	base := text(src, "url")
	keyPath := filepath.Join(s.keys, "panasms-ci.pem")
	if err := os.WriteFile(keyPath, files[fixtureBase+"keys/catalog.pem"], 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	check := func(issued, expires int64, valid bool) {
		t.Helper()
		raw := mustJSON(t, Manifest{"id": src["id"], "schemaVersion": 1, "modules": []any{}, "issuedAt": issued, "expiresAt": expires})
		var legacy struct {
			ID            string
			SchemaVersion int
			Modules       []Manifest
		}
		if json.Unmarshal(raw, &legacy) != nil || legacy.SchemaVersion != 1 || legacy.Modules == nil || legacy.ID != src["id"] {
			t.Fatal("old client cannot decode catalog")
		}
		files[base+"catalog.json"] = raw
		files[base+"catalog.sig"] = mustJSON(t, catalogEnvelope{Algorithm: "Ed25519", Signer: "panasms-ci", Signature: ed25519.Sign(key, raw)})
		_, err := s.readCatalog(context.Background(), src)
		if (err == nil) != valid {
			t.Fatalf("issued %d expires %d: %v", issued, expires, err)
		}
	}
	check(0, 0, false)
	check(now-120, now-1, false)
	check(now+600, now+700, false)
	check(now, now+31*86400, false)
	check(now-10, now+100, true)
	check(now-10, now+100, true)
	check(now-10, now+101, false)
	check(now-20, now+101, false)
	check(now, now+101, true)
	if err := os.Rename(keyPath, filepath.Join(s.keys, "panasms-local.pem")); err != nil {
		t.Fatal(err)
	}
	check(now+1, now+102, false)
	files[base+"catalog.sig"] = mustJSON(t, catalogEnvelope{Algorithm: "Ed25519", Signer: "panasms-local", Signature: ed25519.Sign(key, files[base+"catalog.json"])})
	if _, err := s.readCatalog(context.Background(), src); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogHistoryAfterSyncFailure(t *testing.T) {
	s, _, _ := catalogFixture(t)
	failSync(t, 1)
	if s.acceptCatalog([]byte("next"), 100, 200, 101) == nil {
		t.Fatal("failed directory sync accepted")
	}
	if s.acceptCatalog([]byte("old"), 99, 200, 101) == nil {
		t.Fatal("rollback accepted")
	}
	if err := s.acceptCatalog([]byte("next"), 100, 200, 101); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(s.keys), catalogWatermark), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if s.acceptCatalog([]byte("next"), 101, 200, 101) == nil {
		t.Fatal("corrupt history ignored")
	}
}

func TestRevocationFollowsKeyAcrossPublisherAliases(t *testing.T) {
	s, files, _ := catalogFixture(t)
	raw := files[fixtureBase+"keys/catalog.pem"]
	_, digest, err := sourcePublic(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"panasms-ci", "alternate"} {
		if err := os.WriteFile(filepath.Join(s.keys, name+".pem"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, line := range []string{digest + "\n", "invalid"} {
		if err := os.WriteFile(filepath.Join(s.keys, "revoked.sha256"), []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"panasms-ci", "alternate"} {
			if _, err := readPublicKey(s.keys, name, s.owner); err == nil {
				t.Fatal("revocation ignored")
			}
		}
	}
}

func TestRevokedPublisherCannotEnroll(t *testing.T) {
	s, files, key := catalogFixture(t)
	signCatalogFixture(t, files, key, []any{})
	_, digest, err := sourcePublic(files[fixtureBase+"keys/catalog.pem"])
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(s.keys, "revoked.sha256"), []byte(digest), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.prepare(context.Background(), "module.source-add", map[string]any{"url": fixtureBase}, "alice"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatal(err)
	}
	assertAbsent(t, filepath.Join(s.keys, "catalog.pem"))
	assertAbsent(t, filepath.Join(filepath.Dir(s.keys), sourceFile))
}
