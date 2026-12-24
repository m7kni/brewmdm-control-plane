package flatpkg_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// Apple's tools can store a member's attributes after its data and declare
// them inside another member. SAP's Privileges 2.7.0 package is one. Every
// byte is still accounted for, and still has to match a signed checksum.
func TestVerifyPlacesMisdeclaredAttributes(t *testing.T) {
	a := defaultAuthority(t)
	background := []byte("inert background picture")
	first, second := []byte("first attribute"), []byte("the second one")
	p := flatpkgtest.Default()
	p.Product = true
	p.Files = []flatpkgtest.File{
		{Path: []string{"Resources", "background"}, Data: background},
		{Path: []string{"Resources", "last"}, Data: []byte("inert last member")},
	}
	p.MisdeclaredAttributes = map[string][]flatpkgtest.ExtendedAttribute{
		"Resources/background": {{Name: "test.example.one", Data: first}, {Name: "test.example.two", Data: second}},
	}
	raw, _ := build(t, a, p)
	verify := func(raw []byte) error {
		_, err := flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), a.Policy(), shortTarget, time.Now())
		return err
	}
	if err := verify(raw); err != nil {
		t.Fatalf("misdeclared attributes: %v", err)
	}

	at := bytes.Index(raw, append(bytes.Clone(background), first...))
	if at < 0 {
		t.Fatal("fixture setup: the attributes do not follow their member")
	}
	at += len(background)
	for name, tamper := range map[string]func([]byte){
		"a changed attribute byte": func(raw []byte) { raw[at] ^= 1 },
		"attributes in another order": func(raw []byte) {
			copy(raw[at:], append(bytes.Clone(second), first...))
		},
	} {
		changed := bytes.Clone(raw)
		tamper(changed)
		if err := verify(changed); flatpkg.ReasonOf(err) != flatpkg.ReasonIntegrity {
			t.Errorf("%s: verify = %v, want an integrity refusal", name, err)
		}
	}

	p.Trailing = []byte("x")
	if raw, _ = build(t, a, p); flatpkg.ReasonOf(verify(raw)) != flatpkg.ReasonIntegrity {
		t.Error("an unaccounted byte after misdeclared attributes was accepted")
	}
}
