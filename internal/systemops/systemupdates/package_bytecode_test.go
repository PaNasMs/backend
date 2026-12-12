package systemupdates

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCleanupRetiredBytecode(t *testing.T) {
	s := fixture(t)
	const lib = "/usr/lib/panasms"
	const modules = lib + "/management"
	cache := modules + "/__pycache__/"
	profile := lib + "/__pycache__/profile-keys.cpython-313.pyc"
	removed := []string{profile, cache + "common.cpython-313.pyc", cache + "web_access.cpython-311.opt-1.pyc", cache + "module_sources.cpython-313t.opt-2.pyc"}
	kept := []string{modules + "/sharing.py", cache + "sharing.cpython-313.pyc", cache + "accounts.cpython-313.pyc", cache + "operator.cpython-313.pyc", cache + "common.bad-tag.pyc", cache + "profile-keys.cpython-313.pyc", lib + "/__pycache__/common.cpython-313.pyc", updateRoot + "/worker/__pycache__/common.cpython-313.pyc"}
	for _, p := range append(append([]string{}, removed...), kept...) {
		put(t, s, p, []byte(p))
	}
	if err := os.Chmod(s.path(cache+"accounts.cpython-313.pyc"), 0666); err != nil {
		t.Fatal(err)
	}
	link := cache + "main.cpython-313.pyc"
	if err := os.Symlink(s.path(kept[0]), s.path(link)); err != nil {
		t.Fatal(err)
	}
	hardlink := cache + "storage.cpython-313.pyc"
	if err := os.Link(s.path(kept[0]), s.path(hardlink)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing-source", s.path(modules+"/host.py")); err != nil {
		t.Fatal(err)
	}
	hostCache := cache + "host.cpython-313.pyc"
	put(t, s, hostCache, []byte(hostCache))
	kept = append(kept, hostCache)
	if os.Geteuid() == 0 {
		foreign := cache + "module_catalog.cpython-313.pyc"
		put(t, s, foreign, []byte(foreign))
		if err := os.Chown(s.path(foreign), 65534, 65534); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, foreign)
	}
	for _, purge := range []bool{false, false, true} {
		if err := s.cleanRetiredBytecode(purge); err != nil {
			t.Fatal(err)
		}
		for _, p := range removed {
			if _, err := os.Lstat(s.path(p)); !os.IsNotExist(err) {
				t.Fatalf("retired bytecode remains at %s: %v", p, err)
			}
		}
		for _, p := range kept {
			if b, err := os.ReadFile(s.path(p)); err != nil || string(b) != p {
				t.Fatalf("changed %s: %v", p, err)
			}
		}
		for _, p := range []string{link, hardlink} {
			if _, err := os.Lstat(s.path(p)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestCleanupRetiredBytecodeDirectories(t *testing.T) {
	const lib = "/usr/lib/panasms"
	const management = lib + "/management"
	const cache = management + "/__pycache__"
	for _, tc := range []struct {
		name, path string
		symlink    bool
	}{
		{"untrusted package directory", lib, false}, {"untrusted management directory", management, false},
		{"untrusted cache", cache, false}, {"linked package directory", lib, true}, {"linked management directory", management, true}, {"linked cache", cache, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture(t)
			path := cache + "/common.cpython-313.pyc"
			put(t, s, path, []byte("retain"))
			if tc.symlink {
				other := s.path("/retained")
				if err := os.Rename(s.path(tc.path), other); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, s.path(tc.path)); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Chmod(s.path(tc.path), 0777); err != nil {
				t.Fatal(err)
			}
			if err := s.cleanRetiredBytecode(true); err != nil {
				t.Fatal(err)
			}
			if raw, err := os.ReadFile(s.path(path)); err != nil || string(raw) != "retain" {
				t.Fatal("untrusted cache changed", err)
			}
		})
	}
	s := fixture(t)
	put(t, s, cache+"/common.cpython-313.pyc", []byte("retired"))
	put(t, s, lib+"/__pycache__/profile-keys.cpython-313.pyc", []byte("retired"))
	for i := 0; i < 2; i++ {
		if err := s.cleanRetiredBytecode(false); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{management, lib + "/__pycache__"} {
		if _, err := os.Lstat(s.path(p)); !os.IsNotExist(err) {
			t.Fatalf("empty directory remains: %s", p)
		}
	}
	if _, err := os.Stat(s.path(lib)); err != nil {
		t.Fatal(err)
	}
	if err := s.cleanRetiredBytecode(true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.path(lib)); !os.IsNotExist(err) {
		t.Fatalf("empty library remains: %s", filepath.Base(lib))
	}
}
