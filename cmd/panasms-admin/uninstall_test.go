package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCleanInstallerPreservesUnexpectedEntries(t *testing.T) {
	for _, kind := range []string{"directory", "symlink", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "hardware.json")
			var err error
			switch kind {
			case "directory":
				err = os.Mkdir(file, 0700)
			case "symlink":
				err = os.Symlink("missing", file)
			case "unknown":
				file = filepath.Join(dir, "operator-note")
				err = os.WriteFile(file, []byte("keep"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = cleanInstaller(dir); !errors.Is(err, errRetained) {
				t.Fatal(err)
			}
			if _, err = os.Lstat(file); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCleanInstallerRemovesRegularFilesAndEmptyRoot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "installer")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hardware.json", "created-user", "generated-files"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := cleanInstaller(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := cleanInstaller(dir); err != nil {
		t.Fatal(err)
	}
}
