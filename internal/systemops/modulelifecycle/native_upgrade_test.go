package modulelifecycle

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeChecksInstalledModulesAndMigratesOnlyOwnedUnitLine(t *testing.T) {
	s := fixtureLifecycle(t)
	payload, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	m := fixtureManifest(t)
	m["service"] = "bin/server"
	m["enabled"] = false
	if err = os.MkdirAll(filepath.Join(s.root, "example", "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	install := func(raw []byte) {
		if err := os.WriteFile(filepath.Join(s.root, "example", "bin", "server"), raw, 0755); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		m["files"].(map[string]any)["bin/server"] = hex.EncodeToString(digest[:])
		if err := s.saveRegistry(Registry{"example": m}); err != nil {
			t.Fatal(err)
		}
	}
	install(payload)
	content, err := unitContent(s.root, m)
	if err != nil {
		t.Fatal(err)
	}
	content = bytes.Replace(content, []byte("Restart=on-failure"), []byte("Restart=always"), 1)
	legacy := bytes.Replace(content, []byte("ExecStart="), []byte(oldModulePythonPath+"\nExecStart="), 1)
	path := filepath.Join(s.units, unit("example"))
	if err = os.WriteFile(path, legacy, 0644); err != nil {
		t.Fatal(err)
	}
	if err = s.nativeUpgrade(false); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); !bytes.Equal(raw, legacy) {
		t.Fatal("preflight modified the unit")
	}
	for i := 0; i < 2; i++ {
		if err = s.nativeUpgrade(true); err != nil {
			t.Fatal(err)
		}
	}
	if raw, _ := os.ReadFile(path); !bytes.Equal(raw, content) {
		t.Fatal("migration changed custom settings", string(raw))
	}
	install([]byte("#!/usr/bin/env python3\nprint(0)\n"))
	if err = s.nativeUpgrade(false); err == nil || !strings.Contains(err.Error(), "native server") {
		t.Fatal(err)
	}
	foreignMachine := bytes.Clone(payload)
	binary.LittleEndian.PutUint16(foreignMachine[18:20], uint16(elf.EM_PPC64))
	install(foreignMachine)
	if err = s.nativeUpgrade(false); err == nil || !strings.Contains(err.Error(), "architecture") {
		t.Fatal(err)
	}
	install(payload)
	m["actions"] = []any{"example.run"}
	install(payload)
	if err = s.nativeUpgrade(false); err == nil || !strings.Contains(err.Error(), "native operations") {
		t.Fatal(err)
	}
	m["operations"] = "bin/server"
	install(payload)
	m["files"].(map[string]any)["backend/worker.py"] = strings.Repeat("a", 64)
	if err = s.checkNativeModule(m); err == nil || !strings.Contains(err.Error(), "native operations") {
		t.Fatal(err)
	}
	delete(m["files"].(map[string]any), "backend/worker.py")
	m["service"] = false
	if err = s.checkNativeModule(m); err != nil {
		t.Fatal(err)
	}
	m["service"] = "bin/server"
	foreign := bytes.Replace(legacy, []byte("ExecStart="), []byte("ExecStart=/usr/bin/python3 "), 1)
	if err = os.WriteFile(path, foreign, 0644); err != nil {
		t.Fatal(err)
	}
	if err = s.nativeUpgrade(true); err == nil || !strings.Contains(err.Error(), "service command") {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); !bytes.Equal(raw, foreign) {
		t.Fatal("foreign command overwritten")
	}
}
