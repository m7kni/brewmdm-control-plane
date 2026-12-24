package flatpkg_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// Adding declared, checksummed metadata must not change the verdict for an
// otherwise identical synthetic product archive.
func TestVerifyAccountsForDeclaredEA(t *testing.T) {
	a := defaultAuthority(t)
	p := flatpkgtest.Default()
	p.Product, p.Checksum = true, "sha256"
	policy, now := a.Policy(), time.Now()
	plain, plainLayout := build(t, a, p)
	want, err := flatpkg.Verify(bytes.NewReader(plain), int64(len(plain)), policy, shortTarget, now)
	if err != nil {
		t.Fatalf("plain signed comparison fixture: %v", err)
	}

	p.ExtendedAttributes = map[string]flatpkgtest.ExtendedAttribute{
		"Distribution":            {Name: "test.example.control.one", Data: []byte("blue")},
		"Example.pkg/PackageInfo": {Name: "test.example.control.two", Data: []byte("green")},
		"Example.pkg/Payload":     {Name: "test.example.control.three", Data: []byte("orange")},
	}
	raw, layout := build(t, a, p)
	extra := len(raw) - layout.HeapStart - (len(plain) - plainLayout.HeapStart)
	if extra != len("bluegreenorange") {
		t.Fatalf("EA fixture setup: added heap bytes = %d, want %d", extra, len("bluegreenorange"))
	}

	// Check the EA arm's TOC checksum and signature independently: the
	// verifier can stop at layout without looking at the signature bytes.
	compressed := raw[layout.TOCStart : layout.TOCStart+layout.TOCLength]
	sigStart := layout.HeapStart + layout.SignatureOffset
	if sum := sha256.Sum256(compressed); !bytes.Equal(sum[:], raw[layout.HeapStart:sigStart]) {
		t.Fatal("EA fixture setup: compressed TOC checksum does not match")
	}
	if err := a.Leaf.CheckSignature(x509.SHA256WithRSA, compressed, raw[sigStart:sigStart+layout.SignatureLength]); err != nil {
		t.Fatalf("EA fixture setup: synthetic TOC signature: %v", err)
	}

	spy := &readSpy{inner: bytes.NewReader(raw)}
	got, err := flatpkg.Verify(spy, int64(len(raw)), policy, shortTarget, now)
	if err != nil {
		// Match this red only when the intact TOC made it to layout and
		// nothing past its checksum was read. A later integrity refusal
		// (for example a bad data digest) is not this reproduction.
		if errors.Is(err, flatpkg.ErrRefused) && flatpkg.ReasonOf(err) == flatpkg.ReasonIntegrity &&
			slices.Contains(spy.reads, [2]int64{int64(layout.HeapStart), sha256.Size}) &&
			!slices.ContainsFunc(spy.reads, func(r [2]int64) bool { return r[0]+r[1] > int64(sigStart) }) {
			t.Fatalf("EA exact-coverage red: %v before reading signature or members; want the plain fixture verdict", err)
		}
		t.Fatalf("EA fixture did not reproduce the exact-coverage refusal: %v", err)
	}
	if got != want {
		t.Fatal("EA fixture changed the positive verdict")
	}
}

func TestVerifyRefusesTamperedArchivedEA(t *testing.T) {
	a := defaultAuthority(t)
	p := flatpkgtest.Default()
	attribute := flatpkgtest.ExtendedAttribute{Name: "test.example.control.payload", Data: []byte("inert metadata")}
	p.ExtendedAttributes = map[string]flatpkgtest.ExtendedAttribute{"Payload": attribute}
	policy, now := a.Policy(), time.Now()
	raw, layout := build(t, a, p)
	if _, err := flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), policy, shortTarget, now); err != nil {
		t.Fatalf("intact EA fixture: %v", err)
	}

	// Change a stored EA byte without touching the TOC, signature or data.
	payloadStart := layout.HeapStart + layout.PayloadOffset
	eaStart := payloadStart - len(attribute.Data)
	if !bytes.Equal(raw[eaStart:payloadStart], attribute.Data) {
		t.Fatal("EA fixture setup: payload is not preceded by the attribute bytes")
	}
	raw[eaStart] ^= 1
	if _, err := flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), policy, shortTarget, now); flatpkg.ReasonOf(err) != flatpkg.ReasonIntegrity {
		t.Fatalf("tampered EA: verify = %v, want integrity refusal", err)
	}
}

func TestVerifyRefusesOverlappingEA(t *testing.T) {
	a := defaultAuthority(t)
	p := flatpkgtest.Default()
	p.ExtendedAttributes = map[string]flatpkgtest.ExtendedAttribute{
		"Payload": {Name: "test.example.control.payload", Data: []byte("inert metadata")},
	}
	// Declare one byte of the EA as part of the payload as well, without
	// leaving a gap at the end of the payload.
	p.PayloadOffsetShift, p.PayloadLengthShift = -1, 1
	raw, layout := build(t, a, p)
	spy := &readSpy{inner: bytes.NewReader(raw)}
	if _, err := flatpkg.Verify(spy, int64(len(raw)), a.Policy(), shortTarget, time.Now()); flatpkg.ReasonOf(err) != flatpkg.ReasonIntegrity {
		t.Fatalf("overlapping EA: verify = %v, want integrity refusal", err)
	}
	sigStart := int64(layout.HeapStart + layout.SignatureOffset)
	if slices.ContainsFunc(spy.reads, func(r [2]int64) bool { return r[0]+r[1] > sigStart }) {
		t.Fatal("overlapping EA reached signature or member reads")
	}
}
