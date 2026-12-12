package systemupdates

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestPackageRemovalChecksRunningJobs(t *testing.T) {
	s := fixture(t)
	db, e := sql.Open("sqlite3", s.path("/var/lib/panasms-agent/jobs.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if _, e = db.Exec("CREATE TABLE jobs(status TEXT); INSERT INTO jobs VALUES ('running')"); e != nil {
		t.Fatal(e)
	}
	if e = s.removalCheck(context.Background()); e == nil {
		t.Fatal("accepted running job")
	}
	if _, e = db.Exec("UPDATE jobs SET status='complete'"); e != nil {
		t.Fatal(e)
	}
	if e = s.removalCheck(context.Background()); e != nil {
		t.Fatal(e)
	}
	put(t, s, updateRoot+"/state.json", []byte(`{"phase":"recovery-required","id":"owner"}`))
	if e = s.removalCheck(context.Background()); e == nil {
		t.Fatal("ignored recovery owner")
	}
	t.Setenv("PANASMS_UPDATE_TRANSACTION", "owner")
	if e = s.removalCheck(context.Background()); e != nil {
		t.Fatal(e)
	}
	put(t, s, "/var/lib/panasms-agent/web-access.json", []byte(`{"phase":"applying"}`))
	if e = s.removalCheck(context.Background()); e == nil {
		t.Fatal("accepted applying web access change")
	}
}
func TestPackageTransitionClearsOnlyProvenLegacyRecord(t *testing.T) {
	s := fixture(t)
	active := true
	v := transition{1, "1.0", "0.9", &active}
	if e := s.putJSON(packageState, v); e != nil {
		t.Fatal(e)
	}
	declared := ""
	version := "1.0"
	s.run = func(_ context.Context, args []string, _ commandOptions) ([]byte, error) {
		if args[0] != "dpkg-query" {
			t.Fatal(args)
		}
		if args[1] == "-L" {
			return []byte(declared), nil
		}
		return []byte(version), nil
	}
	check := func(reject bool) {
		t.Helper()
		err := s.clearFinishedLegacyTransition(context.Background(), "0.9")
		if (err != nil) != reject {
			t.Fatalf("reject=%v err=%v", reject, err)
		}
		r, exists, err := s.transitionRecord()
		if err != nil || exists != reject || exists && !reflect.DeepEqual(r, v) {
			t.Fatal(r, exists, err)
		}
	}
	check(true)
	version = "0.9"
	declared = legacyHelper
	check(true)
	declared = ""
	put(t, s, sharingGuard, []byte("pending"))
	check(true)
	if e := os.Remove(s.path(sharingGuard)); e != nil {
		t.Fatal(e)
	}
	check(false)
	check(false)
}
func TestPackageFreshActivationKeepsNonceAndRefusesDrift(t *testing.T) {
	s := fixture(t)
	put(t, s, installMarker, []byte("install\n"))
	if e := s.prepareFresh("1.2.3"); e != nil {
		t.Fatal(e)
	}
	one, e := s.snapshot(activationFiles[1])
	if e != nil {
		t.Fatal(e)
	}
	if e = s.prepareFresh("1.2.3"); e != nil {
		t.Fatal(e)
	}
	two, _ := s.snapshot(activationFiles[1])
	if !reflect.DeepEqual(one, two) {
		t.Fatal("changed activation ticket")
	}
	if e = s.prepareFresh("1.2.4"); e == nil {
		t.Fatal("accepted different target")
	}
	put(t, s, sharingFiles[1], []byte("operator publication"))
	if e = s.prepareFresh("1.2.3"); e == nil {
		t.Fatal("overwrote operator publication")
	}
}
func TestPackagePrepareChecksAttestationAndNativeWitness(t *testing.T) {
	s := fixture(t)
	for _, p := range evidencePaths(false) {
		put(t, s, p, []byte(p))
	}
	hashes, e := s.attest(false)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.putJSON(compatMarker, packageMarker{1, "0.2.39", hashes, true}); e != nil {
		t.Fatal(e)
	}
	id := strings.Repeat("a", 32)
	if e = s.putJSON(activationFiles[0], activationReceipt{1, "0.2.39", id, activationSource{Fresh: true}}); e != nil {
		t.Fatal(e)
	}
	source, _ := s.capture(sharingFiles)
	s.run = func(_ context.Context, args []string, _ commandOptions) ([]byte, error) {
		if args[0] == "dpkg-query" {
			return []byte("installed 0.2.39"), nil
		}
		return json.Marshal(map[string]any{"schema": 1, "journalsAbsent": true, "files": source})
	}
	if e = s.prepareUpgrade(context.Background(), "0.2.40"); e != nil {
		t.Fatal(e)
	}
	var v activationTicket
	s.readPath(activationFiles[1], &v)
	if !v.Source.Native || v.Target != "0.2.40" || !transactionID.MatchString(v.Nonce) {
		t.Fatal(v)
	}
	if err := s.removeRecord(activationFiles[1]); err != nil {
		t.Fatal(err)
	}
	put(t, s, legacyHelper, []byte("tampered"))
	if e = s.prepareUpgrade(context.Background(), "0.2.41"); e == nil || e.Error() != "Sharing compatibility preparation changed" {
		t.Fatalf("expected a compatibility digest mismatch, got %v", e)
	}
}
