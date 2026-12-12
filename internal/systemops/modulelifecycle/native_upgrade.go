package modulelifecycle

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const oldModulePythonPath = "Environment=PYTHONPATH=/usr/lib/panasms/management"

// The new preinst runs from the control archive, including on hosts with an older helper.
func CheckNativeModules() error {
	return (lifecycle{store: store{root: "/var/lib/panasms-modules"}, units: "/etc/systemd/system"}).nativeUpgrade(false)
}

func MigrateNativeUnits() error {
	return (lifecycle{store: store{root: "/var/lib/panasms-modules"}, units: "/etc/systemd/system"}).nativeUpgrade(true)
}

func rejectPythonBackend(m Manifest) error {
	files, _ := object(m, "files")
	for path := range files {
		if !strings.HasPrefix(path, "backend/") && !strings.HasPrefix(path, "bin/") {
			continue
		}
		switch filepath.Ext(path) {
		case ".py", ".pyc", ".pyo":
			return reject("Update module " + text(m, "id") + " to a release with native operations")
		}
	}
	return nil
}

func (s lifecycle) checkNativeModule(m Manifest) error {
	id := text(m, "id")
	if err := rejectPythonBackend(m); err != nil {
		return err
	}
	for _, kind := range []string{"actions", "queries"} {
		if raw := m[kind]; raw != nil {
			handlers, ok := raw.([]any)
			if !ok || (len(handlers) > 0 && text(m, "operations") != "bin/server") {
				return reject("Update module " + id + " to a release with native operations")
			}
		}
	}
	needsServer := false
	for _, field := range []string{"service", "operations"} {
		if m[field] == nil || m[field] == "" || field == "service" && m[field] == false {
			continue
		}
		if text(m, field) != "bin/server" {
			return reject("Update module " + id + " to a release with a native server")
		}
		needsServer = true
	}
	if !needsServer {
		return nil
	}
	directory, err := trustedDirectory(filepath.Join(s.root, id, "bin"), s.owner)
	if err != nil {
		return err
	}
	defer directory.Close()
	raw, stat, err := readOwnedSnapshotAt(directory, "server", s.owner, maxExpandedArchive)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	files, _ := object(m, "files")
	if stat.Mode&0100 == 0 || files["bin/server"] != hex.EncodeToString(digest[:]) {
		return reject("Module server does not match the installed executable: " + id)
	}
	return requireNativeServer(id, raw)
}

func requireNativeServer(id string, raw []byte) error {
	executable, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil || executable.Type != elf.ET_EXEC && executable.Type != elf.ET_DYN {
		return reject("Update module " + id + " to a release with a native server")
	}
	machines := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}
	if executable.Machine != machines[runtime.GOARCH] || executable.Class != elf.ELFCLASS64 || executable.Data != elf.ELFDATA2LSB {
		return reject("Module server architecture does not match this host: " + id)
	}
	return nil
}

// systemd ignores comment lines inside continuations. A blank physical line,
// in contrast, completes the pending assignment. Keep the physical indices so
// migration can remove an owned line without serializing operator's settings.
func unitAssignments(lines []string) iter.Seq2[int, string] {
	return func(yield func(int, string) bool) {
		var pending strings.Builder
		for i, physical := range lines {
			line := strings.TrimRight(physical, "\r\n")
			if i == 0 {
				line = strings.TrimPrefix(line, "\uFEFF")
			}
			trimmed := strings.TrimLeft(line, " \t")
			if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			slashes := len(line) - len(strings.TrimRight(line, `\`))
			if slashes%2 == 1 {
				pending.WriteString(line[:len(line)-1])
				pending.WriteByte(' ')
				continue
			}
			pending.WriteString(line)
			if !yield(i, strings.TrimSpace(pending.String())) {
				return
			}
			pending.Reset()
		}
		if pending.Len() != 0 {
			yield(len(lines)-1, strings.TrimSpace(pending.String()))
		}
	}
}

// Match an interpreter word (including a versioned or absolute launcher),
// without treating module IDs and directory names as interpreters.
var pythonLauncher = regexp.MustCompile(`(^|[\s'"])[-+!:@|]*(?:[^\s'"]*/)?python(?:[23](?:[.][0-9]+)*)?($|[\s'"])`)

// Remove only the environment line owned by old package templates. An unknown
// launch command must be inspected before dropping the interpreter.
func (s lifecycle) migrateUnitFile(dir *os.File, name, id string, dropin, apply bool) error {
	raw, st, err := readOwnedSnapshotAt(dir, name, s.owner, 1<<20)
	if err != nil {
		return err
	}
	lines := strings.SplitAfter(string(raw), "\n")
	service, found, changed := false, false, false
	for i, field := range unitAssignments(lines) {
		if strings.HasPrefix(field, "[") {
			service = field == "[Service]"
		}
		if service {
			if !dropin && field == oldModulePythonPath && strings.TrimSpace(lines[i]) == oldModulePythonPath {
				lines[i] = ""
				changed = true
				continue
			}
			key, value, _ := strings.Cut(field, "=")
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			if key == "ExecStart" {
				if value != filepath.Join(s.root, id, "bin/server") && !(dropin && value == "") {
					return reject("Review the module service command before updating: " + name)
				}
				if value != "" {
					found = true
				}
				continue
			}
			oldManagement := strings.Contains(value, "/usr/lib/panasms/management")
			if strings.HasPrefix(key, "Exec") && (pythonLauncher.MatchString(value) || oldManagement) ||
				key == "Environment" && oldManagement {
				return reject("Review the module service hook before updating: " + name)
			}
		}
	}
	if !dropin && !found {
		return reject("Missing native module service command: " + name)
	}
	if changed && apply {
		return atomicAt(dir, name, []byte(strings.Join(lines, "")), st.Mode&0777, s.owner)
	}
	return nil
}

func (s lifecycle) nativeUpgrade(apply bool) error {
	registry, err := s.registry()
	if err != nil {
		return err
	}
	for _, id := range names(registry) {
		if err := s.checkNativeModule(registry[id]); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
	}
	dir, err := trustedDirectory(s.units, s.owner)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "panasms-module-") {
			continue
		}
		dropin := strings.HasSuffix(name, ".service.d")
		if !dropin && !strings.HasSuffix(name, ".service") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(name, "panasms-module-"), ".d"), ".service")
		if registry[id] == nil || text(registry[id], "service") != "bin/server" {
			return reject("Review the unregistered module service before updating: " + name)
		}
		if !dropin {
			if err = s.migrateUnitFile(dir, name, id, false, apply); err != nil {
				return err
			}
			continue
		}
		if err = s.checkNativeDropins(name, id); err != nil {
			return err
		}
	}
	return nil
}

func (s lifecycle) checkNativeDropins(name, id string) error {
	dir, err := trustedDirectory(filepath.Join(s.units, name), s.owner)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".conf") {
			if err = s.migrateUnitFile(dir, entry.Name(), id, true, false); err != nil {
				return err
			}
		}
	}
	return nil
}
