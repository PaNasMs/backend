package systemupdates

import (
	"os"
	"strings"
	"testing"
)

func TestPurgeRequiresCompleteMatchingEvidence(t *testing.T) {
	const version = "0.2.39"
	for _, test := range []struct {
		name, path, value string
	}{
		{"unrestored original Samba configuration", installerRoot + "/smb.conf.before-sharing", "different original"},
		{"native network rollback", "/var/lib/panasms-agent/network-native/pending.json", `{"status":"rollback-failed"}`},
		{"active home move", "/var/lib/panasms-agent/home-move.json", "{}"},
		{"unknown installer evidence", installerRoot + "/foreign", "operator note"},
		{"activation ticket", activationFiles[1], "{}"},
		{"package transition", packageState, "{}"},
		{"restore guard", sharingGuard, "{}"},
		{"sharing journal", "/var/lib/panasms-agent/sharing-transaction.json", "{}"},
		{"legacy journal", "/var/lib/panasms-agent/sharing-legacy-nfs-transaction.json", "{}"},
		{"module transaction", "/var/lib/panasms-modules/.transaction", "{}"},
		{"SMART transaction", "/var/lib/panasms-agent/smart/pending.json", "{}"},
		{"interrupted system update", updateRoot + "/state.json", `{"phase":"recovery-required"}`},
		{"unknown system update", updateRoot + "/state.json", `{"phase":"future"}`},
		{"corrupt update", updateRoot + "/state.json", "bad"},
		{"network transaction", "/var/lib/panasms-agent/network-sharing/pending.json", `{"status":"pending"}`},
		{"corrupt receipt", activationFiles[0], "{}"},
		{"foreign compat", compatMarker, "{}"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := fixture(t)
			files := map[string]string{}
			for _, name := range evidencePaths(true) {
				files[name] = strings.Repeat("a", 64)
			}
			if err := s.putJSON(compatMarker, packageMarker{1, version, files, true}); err != nil {
				t.Fatal(err)
			}
			if err := s.putJSON(activationFiles[0], activationReceipt{1, version, strings.Repeat("d", 32), activationSource{Fresh: true}}); err != nil {
				t.Fatal(err)
			}
			put(t, s, installerRoot+"/smb.conf.before-sharing", []byte("restored original"))
			put(t, s, "/etc/samba/smb.conf", []byte("restored original"))
			save(t, s, "state.json", state{Phase: "complete"})
			if err := s.checkPurge(version); err != nil {
				t.Fatal(err)
			}
			if err := s.checkPurge("0.2.40"); err == nil {
				t.Fatal("accepted foreign version")
			}
			put(t, s, test.path, []byte(test.value))
			if err := s.checkPurge(version); err == nil {
				t.Fatal("accepted unresolved evidence")
			}
			got, err := os.ReadFile(s.path(test.path))
			if err != nil || string(got) != test.value {
				t.Fatal("changed recovery evidence")
			}
		})
	}
}

func TestPurgeResumesAfterDeletingReceipts(t *testing.T) {
	s := fixture(t)
	const version = "0.2.39"
	files := map[string]string{}
	for _, name := range evidencePaths(true) {
		files[name] = strings.Repeat("a", 64)
	}
	if err := s.putJSON(compatMarker, packageMarker{1, version, files, true}); err != nil {
		t.Fatal(err)
	}
	if err := s.putJSON(activationFiles[0], activationReceipt{1, version, strings.Repeat("d", 32), activationSource{Fresh: true}}); err != nil {
		t.Fatal(err)
	}
	put(t, s, sharingFiles[0], []byte("existing policy"))
	if err := s.checkPurge(version); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{compatMarker, activationFiles[0]} {
		if err := s.removeRecord(path); err != nil {
			t.Fatal(err)
		}
		if err := s.checkPurge(version); err != nil {
			t.Fatalf("resume after %s: %v", path, err)
		}
	}
	if err := s.finishPurge(version); err == nil {
		t.Fatal("discarded evidence before removing the policy")
	}
	put(t, s, sharingFiles[0], []byte("operator policy"))
	if err := s.checkPurge(version); err == nil {
		t.Fatal("authorized changed policy")
	}
	item, err := s.snapshot(sharingFiles[0])
	if err != nil || string(item.Data) != "operator policy" {
		t.Fatal("changed operator policy", err)
	}
	put(t, s, sharingFiles[0], []byte("existing policy"))
	if err := s.checkPurge(version); err != nil {
		t.Fatal(err)
	}
	if err := s.removeRecord(sharingFiles[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.finishPurge(version); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.path(purgeProgressPath)); !os.IsNotExist(err) {
		t.Fatal("purge evidence remained", err)
	}
	if err := s.checkPurge(version); err != nil {
		t.Fatal(err)
	}
	if err := s.finishPurge(version); err != nil {
		t.Fatal(err)
	}
}
