package homeassistant

import (
	"os"
	"testing"
)

func TestStableIndependentIdentities(t *testing.T) {
	first := t.TempDir()
	a, e := identity(first, os.Getgid())
	if e != nil {
		t.Fatal(e)
	}
	b, e := identity(first, os.Getgid())
	if e != nil {
		t.Fatal(e)
	}
	c, e := identity(t.TempDir(), os.Getgid())
	if e != nil {
		t.Fatal(e)
	}
	if Digest(a.Certificate[0]) != Digest(b.Certificate[0]) || Digest(a.Certificate[0]) == Digest(c.Certificate[0]) {
		t.Fatal("wrong NAS identity")
	}
}
