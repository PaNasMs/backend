package modulelifecycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"panasms.local/backend/internal/systemops"
)

func TestWithdrawalPreservesReplacedSource(t *testing.T) {
	s, _, _ := catalogFixture(t)
	dir, e := s.configDir()
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	old := Manifest{"id": "demo", "url": "https://old.example/", "signers": []any{"old"}}
	if e = atomicAt(dir, sourceFile, mustJSON(t, []Manifest{old}), 0600, s.owner); e != nil {
		t.Fatal(e)
	}
	p, e := s.prepare(context.Background(), "module.source-remove", map[string]any{"target": "demo"}, "alice")
	if e != nil {
		t.Fatal(e)
	}
	if e = atomicAt(dir, sourceIntent, mustJSON(t, p.source), 0600, s.owner); e != nil {
		t.Fatal(e)
	}
	replacement := Manifest{"id": "demo", "url": "https://new.example/", "signers": []any{"new"}}
	if e = atomicAt(dir, sourceFile, mustJSON(t, []Manifest{replacement}), 0600, s.owner); e != nil {
		t.Fatal(e)
	}
	if e = s.recoverStartup(context.Background()); e != nil {
		t.Fatal(e)
	}
	rows, e := s.sources()
	if e != nil {
		t.Fatal(e)
	}
	if len(rows) != 1 || rows[0]["url"] != replacement["url"] {
		t.Fatalf("independent replacement lost: %v", rows)
	}
}

func TestReplayDoesNotReenrollWithdrawnKey(t *testing.T) {
	s, f, key := catalogFixture(t)
	ctx := context.Background()
	dir, e := s.configDir()
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	if e = atomicAt(dir, sourceFile, mustJSON(t, []Manifest{}), 0600, s.owner); e != nil {
		t.Fatal(e)
	}
	signCatalogFixture(t, f, key, []any{})
	p, e := s.prepare(ctx, "module.source-add", map[string]any{"url": fixtureBase}, "alice")
	if e != nil {
		t.Fatal(e)
	}
	if e = atomicAt(dir, sourceIntent, mustJSON(t, p.source), 0600, s.owner); e != nil {
		t.Fatal(e)
	}
	if e = atomicAt(dir, sourceFile, mustJSON(t, p.source.Sources), 0600, s.owner); e != nil {
		t.Fatal(e)
	}
	// The row was published before interruption; the administrator removed its key.
	if e = os.WriteFile(filepath.Join(s.keys, "catalog.pem"), p.source.Key, 0644); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(s.keys, "catalog.pem")); e != nil {
		t.Fatal(e)
	}
	if e = s.recoverStartup(ctx); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(s.keys, "catalog.pem")); !os.IsNotExist(e) {
		t.Fatalf("withdrawn key silently re-enrolled: %v", e)
	}
}

func TestCatalogPlanBindsOSPackages(t *testing.T) {
	s, f, priv := catalogFixture(t)
	ctx := context.Background()
	raw, key := archiveFixture(t, func(m Manifest, _ *[]archiveEntry) { m["packages"] = map[string]any{"libdemo": "1.0"} }, false)
	putUploadFixture(t, s, raw, key)
	b, e := inspectFixture(raw, key)
	if e != nil {
		t.Fatal(e)
	}
	dir, e := s.configDir()
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	src := Manifest{"id": "demo-repo", "url": fixtureBase, "signers": []any{"catalog", "fixture"}, "official": false}
	if e = atomicAt(dir, sourceFile, mustJSON(t, []Manifest{src}), 0600, s.owner); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(s.keys, "catalog.pem"), f[fixtureBase+"keys/catalog.pem"], 0644); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	url := fixtureBase + "example.zip"
	f[url] = raw
	entry := Manifest{"channel": "stable", "manifest": b.manifests["example"], "sha256": hex.EncodeToString(sum[:]), "size": len(raw), "url": url}
	signCatalogFixture(t, f, priv, []Manifest{{"id": "example", "releases": []Manifest{entry}}})
	missing := false
	simulation := "Inst libdemo (2.0 local)"
	s.compare = func(context.Context, string, string, string) (bool, error) { return true, nil }
	s.run = func(_ context.Context, argv []string, _ systemops.CommandOptions) ([]byte, error) {
		switch argv[0] {
		case "dpkg-query":
			if missing {
				return nil, nil
			}
			return []byte("installed 1.0"), nil
		case "apt-cache":
			return []byte("Candidate: 2.0"), nil
		case "apt-get":
			return []byte(simulation), nil
		}
		t.Fatalf("unexpected command %v", argv)
		return nil, nil
	}
	params := map[string]any{"target": "example", "version": "1.0.0"}
	p1, e := s.catalogPlan(ctx, params)
	if e != nil {
		t.Fatal(e)
	}
	missing = true
	p2, e := s.catalogPlan(ctx, params)
	if e != nil {
		t.Fatal(e)
	}
	rebuilt, e := s.catalogInstall(ctx, p2, "alice")
	if e != nil {
		t.Fatal(e)
	}
	defer rebuilt.archive.Close()
	t.Logf("confirmed plan=%s; execution packages=%v", p2.result, rebuilt.packages)
	if len(rebuilt.packages) != 1 {
		t.Fatal("fixture did not create package change")
	}
	if p1.fingerprint == p2.fingerprint || !strings.Contains(string(p2.result), "OS packages") {
		t.Fatal("OS package change absent from catalog preview and fingerprint")
	}
	simulation += "\nInst transitive (3.0 local)"
	p3, e := s.catalogPlan(ctx, params)
	if e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(p2.packages, p3.packages) || p2.fingerprint == p3.fingerprint {
		t.Fatal("simulation-only change absent from catalog fingerprint")
	}

}

func TestWithdrawalIdentityChanges(t *testing.T) {
	for _, field := range []string{"url", "signers", "fingerprint", "extra"} {
		t.Run(field, func(t *testing.T) {
			s, dir := withdrawalPending(t)
			rows, err := s.sources()
			if err != nil {
				t.Fatal(err)
			}
			replacement := maps.Clone(rows[1])
			if field == "signers" {
				replacement[field] = []any{"replacement"}
			} else {
				replacement[field] = "changed"
			}
			if field == "url" {
				replacement[field] = "https://replacement.example/"
			}
			rows[1] = replacement
			before := mustJSON(t, rows)
			if err = atomicAt(dir, sourceFile, before, 0600, s.owner); err != nil {
				t.Fatal(err)
			}
			key, err := os.ReadFile(filepath.Join(s.keys, "catalog.pem"))
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if err = s.recoverStartup(context.Background()); err != nil {
					t.Fatal(err)
				}
				after, err := os.ReadFile(filepath.Join(dir.Name(), sourceFile))
				if err != nil || !bytes.Equal(before, after) {
					t.Fatalf("replacement changed: %s %v", after, err)
				}
				after, err = os.ReadFile(filepath.Join(s.keys, "catalog.pem"))
				if err != nil || !bytes.Equal(key, after) {
					t.Fatalf("replacement key changed: %v", err)
				}
			}
		})
	}
}

func TestLegacyWithdrawalWithoutIdentityPreservesCurrentSource(t *testing.T) {
	s, dir := withdrawalPending(t)
	c, err := s.pendingSource()
	if err != nil {
		t.Fatal(err)
	}
	c.WithdrawSource = nil
	if err = atomicAt(dir, sourceIntent, mustJSON(t, c), 0600, s.owner); err != nil {
		t.Fatal(err)
	}
	before := snapshotState(t, s)
	for i := 0; i < 2; i++ {
		err = s.recoverStartup(context.Background())
		if err == nil || !strings.Contains(err.Error(), "Review a new operation plan") {
			t.Fatalf("expected legacy conflict: %v", err)
		}
		if !maps.Equal(before, snapshotState(t, s)) {
			t.Fatal("legacy recovery changed state")
		}
	}
}

func TestRecoveryNeverCreatesPublisherTrust(t *testing.T) {
	for _, published := range []bool{false, true} {
		for _, legacy := range []bool{false, true} {
			t.Run(fmt.Sprintf("row=%t/legacy=%t", published, legacy), func(t *testing.T) {
				s, dir, c := addPending(t)
				if published {
					if err := atomicAt(dir, sourceFile, mustJSON(t, c.Sources), 0600, s.owner); err != nil {
						t.Fatal(err)
					}
				}
				if legacy {
					c.Add = nil
					if err := atomicAt(dir, sourceIntent, mustJSON(t, c), 0600, s.owner); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Remove(filepath.Join(s.keys, "catalog.pem")); err != nil {
					t.Fatal(err)
				}
				before, err := os.ReadFile(filepath.Join(dir.Name(), sourceFile))
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 2; i++ {
					err = s.recoverStartup(context.Background())
					if legacy && !published {
						if err == nil {
							t.Fatal("legacy snapshot changed sources")
						}
					} else {
						if err != nil {
							t.Fatal(err)
						}
						assertAbsent(t, filepath.Join(dir.Name(), sourceIntent))
					}
					assertAbsent(t, filepath.Join(s.keys, "catalog.pem"))
					after, err := os.ReadFile(filepath.Join(dir.Name(), sourceFile))
					if err != nil || !bytes.Equal(before, after) {
						t.Fatalf("source changed after trust withdrawal: %s %v", after, err)
					}
				}
				if !legacy && !published {
					// A fresh user decision, rather than replay, can enroll the key again.
					p := map[string]any{"url": fixtureBase}
					plan, err := s.prepare(context.Background(), "module.source-add", p, "alice")
					if err != nil {
						t.Fatal(err)
					}
					p["keyFingerprint"] = text(plan.source.Add, "fingerprint")
					if _, err = s.execute(context.Background(), "module.source-add", p, "alice", plan.fingerprint, nil, func() error { return nil }); err != nil {
						t.Fatal(err)
					}
					if _, err = readPublicKey(s.keys, "catalog", s.owner); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

func TestSourceAdditionBindsExistingTrust(t *testing.T) {
	s, f, key := catalogFixture(t)
	signCatalogFixture(t, f, key, []any{})
	path := filepath.Join(s.keys, "catalog.pem")
	if err := os.WriteFile(path, f[fixtureBase+"keys/catalog.pem"], 0644); err != nil {
		t.Fatal(err)
	}
	p := map[string]any{"url": fixtureBase}
	plan, err := s.prepare(context.Background(), "module.source-add", p, "alice")
	if err != nil {
		t.Fatal(err)
	}
	p["keyFingerprint"] = text(plan.source.Add, "fingerprint")
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	before := snapshotState(t, s)
	_, err = s.execute(context.Background(), "module.source-add", p, "alice", plan.fingerprint, nil, func() error { return nil })
	if err == nil || !strings.Contains(err.Error(), "Review a new operation plan") {
		t.Fatalf("stale trust approved: %v", err)
	}
	if !maps.Equal(before, snapshotState(t, s)) {
		t.Fatal("stale addition mutated state")
	}
}

func TestCatalogRejectsPackageDriftDuringDownload(t *testing.T) {
	for _, drift := range []string{"requirement", "candidate", "transitive"} {
		t.Run(drift, func(t *testing.T) {
			s, f, priv := catalogFixture(t)
			raw, key := archiveFixture(t, func(m Manifest, _ *[]archiveEntry) { m["packages"] = map[string]any{"libdemo": "1.0"} }, false)
			putUploadFixture(t, s, raw, key)
			b, err := inspectFixture(raw, key)
			if err != nil {
				t.Fatal(err)
			}
			dir, err := s.configDir()
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			src := Manifest{"id": "demo-repo", "url": fixtureBase, "signers": []any{"catalog", "fixture"}, "official": false}
			if err = atomicAt(dir, sourceFile, mustJSON(t, []Manifest{src}), 0600, s.owner); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(s.keys, "catalog.pem"), f[fixtureBase+"keys/catalog.pem"], 0644); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			url := fixtureBase + "example.zip"
			f[url] = raw
			entry := Manifest{"channel": "stable", "manifest": b.manifests["example"], "sha256": hex.EncodeToString(sum[:]), "size": len(raw), "url": url}
			signCatalogFixture(t, f, priv, []Manifest{{"id": "example", "releases": []Manifest{entry}}})
			downloaded := false
			mutations := 0
			simulations := 0
			fetch := s.catalogFetch
			s.catalogFetch = func(ctx context.Context, u string, limit int64) ([]byte, error) {
				if u == url {
					downloaded = true
				}
				return fetch(ctx, u, limit)
			}
			s.compare = func(context.Context, string, string, string) (bool, error) { return true, nil }
			s.run = func(_ context.Context, argv []string, opts systemops.CommandOptions) ([]byte, error) {
				if opts.Operation {
					mutations++
					return nil, reject("unexpected mutation")
				}
				switch argv[0] {
				case "dpkg-query":
					if drift == "requirement" && !downloaded {
						return []byte("installed 1.0"), nil
					}
					return nil, nil
				case "apt-cache":
					if drift == "candidate" && downloaded {
						return []byte("Candidate: 3.0"), nil
					}
					return []byte("Candidate: 2.0"), nil
				case "apt-get":
					if !slices.Contains(argv, "--simulate") {
						t.Fatalf("unexpected apt command %v", argv)
					}
					simulations++
					if drift == "transitive" && downloaded {
						return []byte("Inst libdemo (2.0 local)\nInst extra (1.0 local)"), nil
					}
					return []byte("Inst libdemo (2.0 local)"), nil
				}
				t.Fatalf("unexpected command %v", argv)
				return nil, nil
			}
			p := map[string]any{"target": "example", "version": "1.0.0"}
			plan, err := s.prepare(context.Background(), "module.catalog-install", p, "alice")
			if err != nil {
				t.Fatal(err)
			}
			before := snapshotState(t, s)
			_, err = s.execute(context.Background(), "module.catalog-install", p, "alice", plan.fingerprint, nil, func() error { return nil })
			if !downloaded || simulations == 0 {
				t.Fatal("fixture did not reach archive package revalidation")
			}
			if err == nil || !strings.Contains(err.Error(), "Review a new operation plan") {
				t.Fatalf("package drift accepted: %v", err)
			}
			if mutations != 0 || !maps.Equal(before, snapshotState(t, s)) {
				t.Fatal("rejected plan mutated state")
			}
		})
	}
}

func TestLiveSourceChangesReportConcurrentConflicts(t *testing.T) {
	for _, operation := range []string{"add", "remove"} {
		t.Run(operation, func(t *testing.T) {
			s, f, priv := catalogFixture(t)
			dir, err := s.configDir()
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			signCatalogFixture(t, f, priv, []any{})
			keyPath := filepath.Join(s.keys, "catalog.pem")
			if err = os.WriteFile(keyPath, f[fixtureBase+"keys/catalog.pem"], 0644); err != nil {
				t.Fatal(err)
			}
			rows := []Manifest{}
			p := map[string]any{"url": fixtureBase}
			if operation == "remove" {
				rows = append(rows, Manifest{"id": "demo-repo", "url": fixtureBase, "signers": []any{"catalog"}})
				p = map[string]any{"target": "demo-repo"}
			}
			if err = atomicAt(dir, sourceFile, mustJSON(t, rows), 0600, s.owner); err != nil {
				t.Fatal(err)
			}
			plan, err := s.prepare(context.Background(), "module.source-"+operation, p, "alice")
			if err != nil {
				t.Fatal(err)
			}
			if operation == "add" {
				p["keyFingerprint"] = text(plan.source.Add, "fingerprint")
			}
			original := syncDir
			t.Cleanup(func() { syncDir = original })
			changed := false
			syncDir = func(d *os.File) error {
				if !changed {
					if _, e := os.Stat(filepath.Join(dir.Name(), sourceIntent)); e == nil {
						changed = true
						if operation == "add" {
							if e = os.Remove(keyPath); e != nil {
								t.Fatal(e)
							}
						} else {
							rows[0]["url"] = "https://replacement.example/"
							if e = os.WriteFile(filepath.Join(dir.Name(), sourceFile), mustJSON(t, rows), 0600); e != nil {
								t.Fatal(e)
							}
						}
					}
				}
				return original(d)
			}
			_, err = s.execute(context.Background(), "module.source-"+operation, p, "alice", plan.fingerprint, nil, func() error { return nil })
			if !changed || err == nil || !strings.Contains(err.Error(), "Review a new operation plan") {
				t.Fatalf("reported success after concurrent change: %v", err)
			}
			after, e := s.sources()
			if e != nil || !bytes.Equal(mustJSON(t, after), mustJSON(t, rows)) {
				t.Fatalf("source not preserved: %v %v", after, e)
			}
			if operation == "add" {
				assertAbsent(t, keyPath)
			}
			assertAbsent(t, filepath.Join(dir.Name(), sourceIntent))
		})
	}
}

func TestWithdrawalPreservesNumericIdentityThroughJournal(t *testing.T) {
	s, _, _ := catalogFixture(t)
	dir, err := s.configDir()
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	row := Manifest{"id": "demo", "url": "https://example.org/", "signers": []any{"catalog"}, "revision": 9007199254740993}
	if err = atomicAt(dir, sourceFile, mustJSON(t, []Manifest{row}), 0600, s.owner); err != nil {
		t.Fatal(err)
	}
	plan, err := s.prepare(context.Background(), "module.source-remove", map[string]any{"target": "demo"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err = atomicAt(dir, sourceIntent, mustJSON(t, plan.source), 0600, s.owner); err != nil {
		t.Fatal(err)
	}
	if err = s.recoverStartup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := sourceIDs(t, s); len(got) != 0 {
		t.Fatalf("unchanged source was not withdrawn: %v", got)
	}
}

func TestFailedAdditionDoesNotEnrollKey(t *testing.T) {
	for _, collision := range []string{"id", "url"} {
		t.Run(collision, func(t *testing.T) {
			s, f, priv := catalogFixture(t)
			signCatalogFixture(t, f, priv, []any{})
			dir, err := s.configDir()
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			p := map[string]any{"url": fixtureBase}
			plan, err := s.prepare(context.Background(), "module.source-add", p, "alice")
			if err != nil {
				t.Fatal(err)
			}
			p["keyFingerprint"] = text(plan.source.Add, "fingerprint")
			row := Manifest{"id": "independent", "url": "https://independent.example/", "signers": []any{"independent"}}
			row[collision] = plan.source.Add[collision]
			original := syncDir
			t.Cleanup(func() { syncDir = original })
			changed := false
			syncDir = func(d *os.File) error {
				if !changed {
					if _, e := os.Stat(filepath.Join(dir.Name(), sourceIntent)); e == nil {
						changed = true
						if e = os.WriteFile(filepath.Join(dir.Name(), sourceFile), mustJSON(t, []Manifest{row}), 0600); e != nil {
							t.Fatal(e)
						}
					}
				}
				return original(d)
			}
			_, err = s.execute(context.Background(), "module.source-add", p, "alice", plan.fingerprint, nil, func() error { return nil })
			if !changed || err == nil {
				t.Fatalf("collision accepted: %v", err)
			}
			assertAbsent(t, filepath.Join(s.keys, "catalog.pem"))
			assertAbsent(t, filepath.Join(dir.Name(), sourceIntent))
			rows, err := s.sources()
			if err != nil || !bytes.Equal(mustJSON(t, rows), mustJSON(t, []Manifest{row})) {
				t.Fatalf("independent source changed: %v %v", rows, err)
			}
		})
	}
}

func TestWithdrawalPreservesConflictingDuplicateRows(t *testing.T) {
	s, dir := withdrawalPending(t)
	rows, err := s.sources()
	if err != nil {
		t.Fatal(err)
	}
	replacement := maps.Clone(rows[1])
	replacement["url"] = "https://replacement.example/"
	rows = append(rows, replacement)
	before := mustJSON(t, rows)
	if err = atomicAt(dir, sourceFile, before, 0600, s.owner); err != nil {
		t.Fatal(err)
	}
	if err = s.recoverStartup(context.Background()); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(dir.Name(), sourceFile))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("partial withdrawal: %s %v", after, err)
	}
	if _, err = os.Stat(filepath.Join(s.keys, "catalog.pem")); err != nil {
		t.Fatal(err)
	}
}
