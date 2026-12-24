package pkgcatalogue_test

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

const (
	inertSource     = `{"bundleId":"com.example.tool","shortVersion":"1.2.3","bundleVersion":"123"}`
	inertSourceNext = `{"bundleId":"com.example.tool","shortVersion":"1.2.4","bundleVersion":"124"}`
)

var (
	firstSourceBundle = fixtureBundle{ID: "com.example.tool", ShortVersion: "1.2.3", Version: "123"}
	nextSourceBundle  = fixtureBundle{ID: "com.example.tool", ShortVersion: "1.2.4", Version: "124"}
)

func sourceFixture(t *testing.T, signer *flatpkgtest.Authority, body string, bundle fixtureBundle) (signedSourceFixture, sourceFixtureSpec) {
	t.Helper()
	signature, err := signer.SignSourceFixture(body)
	if err != nil {
		t.Fatal(err)
	}
	return signedSourceFixture{body: body, signature: string(signature)}, sourceFixtureSpec{
		size: len(body), digest: sha256.Sum256([]byte(body)), signer: signer, bundle: bundle,
	}
}

// storedFixturePayload reads the one raw, top-level Payload from an already
// admitted sandbox archive. It uses only the read-back bytes, not the builder
// or its layout, and is not a general xar reader or a trust check.
func storedFixturePayload(t *testing.T, raw []byte) []byte {
	t.Helper()
	const headerSize = 28 // fixed xar header for the component fixtures
	if len(raw) < headerSize || string(raw[:4]) != "xar!" || binary.BigEndian.Uint16(raw[4:6]) != headerSize {
		t.Fatal("stored fixture has no fixed xar header")
	}
	tocSize := binary.BigEndian.Uint64(raw[8:16])
	if tocSize > uint64(len(raw))-headerSize {
		t.Fatal("stored fixture TOC extends past archive")
	}
	heapStart := headerSize + tocSize
	reader, err := zlib.NewReader(bytes.NewReader(raw[headerSize:heapStart]))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	var document struct {
		XMLName xml.Name `xml:"xar"`
		Files   []struct {
			Name     string `xml:"name"`
			Type     string `xml:"type"`
			Encoding struct {
				Style string `xml:"style,attr"`
			} `xml:"data>encoding"`
			Offset uint64 `xml:"data>offset"`
			Length uint64 `xml:"data>length"`
		} `xml:"toc>file"`
	}
	if err := xml.NewDecoder(reader).Decode(&document); err != nil {
		t.Fatal(err)
	}
	heap := raw[heapStart:]
	var payload []byte
	for _, member := range document.Files {
		if member.Name != "Payload" {
			continue
		}
		if payload != nil || member.Type != "file" || member.Encoding.Style != "application/octet-stream" ||
			member.Length == 0 || member.Offset > uint64(len(heap)) || member.Length > uint64(len(heap))-member.Offset {
			t.Fatal("stored fixture has an ambiguous or invalid raw Payload")
		}
		payload = heap[member.Offset : member.Offset+member.Length]
	}
	if payload == nil {
		t.Fatal("stored fixture has no top-level Payload")
	}
	return payload
}

func TestSourceFixturePipelineAdmission(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	item := f.item(t)
	signer, installer := f.signers["second"], f.signers["trusted"]
	wantLeaf := sha256.Sum256(installer.Leaf.Raw)
	var admitted []pkgcatalogue.Revision
	var artifacts []signedFixturePackage
	for _, tc := range []struct {
		body   string
		bundle fixtureBundle
	}{
		{inertSource, firstSourceBundle},
		{inertSourceNext, nextSourceBundle},
	} {
		source, expected := sourceFixture(t, signer, tc.body, tc.bundle)
		var artifact signedFixturePackage
		pack := func(verified verifiedSourceFixture) (signedFixturePackage, error) {
			var err error
			artifact, err = packSourceFixture(verified, toolItem.InstallerIdentifier, installer)
			return artifact, err
		}
		revision, created, err := admitSourceFixture(f.ctx, f.service, f.owner, item, source, expected, pack)
		if err != nil || !created {
			t.Fatalf("admit fixture %s = %v, created=%t", tc.bundle.ShortVersion, err, created)
		}
		digest := sha256.Sum256([]byte(artifact))
		if revision.ItemID != item.String() || revision.Number != int64(len(admitted)+1) ||
			revision.PackageSHA256 != hex.EncodeToString(digest[:]) || revision.PackageSize != int64(len(artifact)) ||
			revision.TargetVersion != tc.bundle.ShortVersion || revision.InstallerVersion != tc.bundle.ShortVersion ||
			revision.Signer.TeamID != flatpkgtest.DefaultTeam || revision.Signer.LeafSHA256 != hex.EncodeToString(wantLeaf[:]) ||
			revision.Active || revision.Approval != nil || revision.SourceURL != nil {
			t.Fatalf("unexpected fixture revision: %+v", revision)
		}
		stored := f.readBack(t, item, revision.ID)
		if string(stored) != string(artifact) {
			t.Fatal("stored package differs from the signed output sent to admission")
		}
		if got := storedFixturePayload(t, stored); !bytes.Equal(got, []byte(tc.body)) {
			t.Fatalf("stored fixture %s Payload differs from the literal verified source", tc.bundle.ShortVersion)
		}
		admitted = append(admitted, revision)
		artifacts = append(artifacts, artifact)

		replay, created, err := admitSourceFixture(f.ctx, f.service, f.owner, item, source, expected, pack)
		if err != nil || created || replay.ID != revision.ID {
			t.Fatalf("replay = (%s, %t, %v), want (%s, false, nil)", replay.ID, created, err, revision.ID)
		}
	}
	first, next := admitted[0], admitted[1]
	before, err := f.service.ReadItem(f.ctx, f.auditor, item, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == next.ID || first.PackageSHA256 == next.PackageSHA256 || len(before.Revisions) != 2 ||
		before.Revisions[0].ID != next.ID || before.Revisions[0].PackageSHA256 != next.PackageSHA256 ||
		before.Revisions[1].ID != first.ID || before.Revisions[1].PackageSHA256 != first.PackageSHA256 ||
		before.Item.ActiveRevision != nil {
		t.Fatalf("expected two distinct inactive revisions after replay: %+v", before)
	}
	objects := f.objects(t)
	wantObjects := []string{first.PackageSHA256, next.PackageSHA256}
	slices.Sort(wantObjects)
	if !slices.Equal(objects, wantObjects) {
		t.Fatalf("private store = %v, want %v", objects, wantObjects)
	}

	source, expected := sourceFixture(t, signer, inertSourceNext, nextSourceBundle)
	_, created, err := admitSourceFixture(f.ctx, f.service, f.owner, item, source, expected,
		func(verified verifiedSourceFixture) (signedFixturePackage, error) {
			// The source is valid; only the synthetic installer root is untrusted.
			return packSourceFixture(verified, toolItem.InstallerIdentifier, f.signers["untrusted"])
		})
	var refused pkgcatalogue.RefusedError
	if created || !errors.As(err, &refused) || refused.Reason != "trust" {
		t.Fatalf("untrusted package admission = (%t, %v), want normal trust refusal", created, err)
	}
	after, err := f.service.ReadItem(f.ctx, f.auditor, item, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("refusal changed the revision history: before %+v, after %+v", before, after)
	}
	if got := f.objects(t); !slices.Equal(got, objects) {
		t.Fatalf("refusal changed the private store: got %v, want %v", got, objects)
	}
	for i, r := range admitted {
		if got := f.readBack(t, item, r.ID); string(got) != string(artifacts[i]) {
			t.Fatalf("refusal changed the stored bytes of revision %s", r.ID)
		}
	}
}

func TestSourceFixturePipelineStopsBeforePackaging(t *testing.T) {
	t.Parallel()
	keys := signers(t)
	source, want := sourceFixture(t, keys["second"], inertSource, firstSourceBundle)
	other, _ := sourceFixture(t, keys["second"], inertSourceNext, nextSourceBundle)
	const extraField = `{"bundleId":"com.example.tool","shortVersion":"1.2.3","bundleVersion":"123","note":"fixture"}`
	extraSignature, err := keys["second"].SignSourceFixture(extraField)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*signedSourceFixture, *sourceFixtureSpec)
	}{
		{"different valid source", func(f *signedSourceFixture, _ *sourceFixtureSpec) { *f = other }},
		{"size", func(_ *signedSourceFixture, s *sourceFixtureSpec) { s.size++ }},
		{"digest", func(_ *signedSourceFixture, s *sourceFixtureSpec) { s.digest[0] ^= 1 }},
		{"bundle id", func(_ *signedSourceFixture, s *sourceFixtureSpec) { s.bundle.ID = "com.example.other" }},
		{"short version", func(_ *signedSourceFixture, s *sourceFixtureSpec) { s.bundle.ShortVersion = "1.2.4" }},
		{"bundle version", func(_ *signedSourceFixture, s *sourceFixtureSpec) { s.bundle.Version = "124" }},
		{"source signer", func(_ *signedSourceFixture, s *sourceFixtureSpec) { s.signer = keys["trusted"] }},
		{"extra field", func(f *signedSourceFixture, s *sourceFixtureSpec) {
			f.body, f.signature = extraField, string(extraSignature)
			s.size, s.digest = len(extraField), sha256.Sum256([]byte(extraField))
		}},
		{"signature for different bytes", func(f *signedSourceFixture, s *sourceFixtureSpec) {
			// The metadata and digest agree with the new body, but its detached
			// signature is still for the original body.
			f.body = `{"bundleId":"com.example.tool","shortVersion":"1.2.4","bundleVersion":"123"}`
			s.digest = sha256.Sum256([]byte(f.body))
			s.bundle.ShortVersion = "1.2.4"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate, expected := source, want
			tc.change(&candidate, &expected)
			// No service exists here: a source mismatch must return its own
			// error rather than calling either downstream step.
			_, created, err := admitSourceFixture(t.Context(), nil, auth.Session{}, uuid.Nil, candidate, expected,
				func(verifiedSourceFixture) (signedFixturePackage, error) {
					t.Fatal("packager received a mismatched source")
					return "", nil
				})
			if created || !errors.Is(err, errSourceFixtureMismatch) {
				t.Fatalf("mismatched source = (%t, %v), want source mismatch", created, err)
			}
		})
	}
}
