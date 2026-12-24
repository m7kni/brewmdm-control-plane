package pkgcatalogue_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

type zipMember struct {
	name string
	body []byte
}

func packageZIP(t *testing.T, members ...zipMember) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, member := range members {
		file, err := writer.Create(member.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(member.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func servePackageZIP(t *testing.T, f deliveryFixture, archive []byte) string {
	t.Helper()
	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(archive)
	}))
	t.Cleanup(vendor.Close)
	f.service.WithSourceClient(vendor.Client())
	return vendor.URL + "/downloads/1.2.4/tool.zip"
}

func TestVendorZIPDeliversOnlyTheAdmittedInnerPackage(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	inner := f.build(t, "trusted", func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = "1.2.4", "1.2.4" })
	archive := packageZIP(t, zipMember{"readme.txt", []byte("Inert fixture archive")}, zipMember{"release/tool.pkg", inner})
	source := servePackageZIP(t, f, archive)
	digest := sha256.Sum256(inner)
	revision, created, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, &digest)
	if err != nil || !created {
		t.Fatalf("ZIP import: created=%t, %v", created, err)
	}
	leaf := sha256.Sum256(f.signers["trusted"].Leaf.Raw)
	if revision.SourceURL != nil || revision.PackageSHA256 != hex.EncodeToString(digest[:]) || revision.PackageSize != int64(len(inner)) ||
		revision.TargetVersion != "1.2.4" || revision.Signer.LeafSHA256 != hex.EncodeToString(leaf[:]) || revision.Active || revision.Approval != nil {
		t.Fatalf("ZIP import did not stage a hosted revision of the verified inner package: %+v", revision)
	}
	outer := sha256.Sum256(archive)
	if slices.Contains(f.objects(t), hex.EncodeToString(outer[:])) {
		t.Fatal("outer ZIP was published to the package store")
	}
	var refusal pkgcatalogue.RefusedError
	if _, created, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, &outer); created || !errors.As(err, &refusal) || refusal.Reason != "declared-digest" {
		t.Fatalf("import declaring the outer digest = (%t, %v), want an inner digest refusal", created, err)
	}
	if f.first, err = f.service.ApproveRevision(f.ctx, f.owner, f.item, uuid.MustParse(revision.ID), digest); err != nil {
		t.Fatal(err)
	}
	enrolment, _ := f.queuedInstall(t)
	_, manifestURL := f.sent(t, enrolment)
	_, got := f.fetched(t, manifestURL, revision)
	if !bytes.Equal(got, inner) {
		t.Fatal("hosted delivery did not serve the original inner package bytes")
	}
}

func TestVendorZIPRecordsOuterProvenanceOnTheAdmittedRevision(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	item := f.item(t)
	inner := f.build(t, "trusted", nil)
	archive := packageZIP(t, zipMember{"release/tool.pkg", inner})
	mirror := packageZIP(t, zipMember{"renamed/tool.pkg", inner})
	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/downloads/tool.zip":
			http.Redirect(w, r, "/cdn/tool.zip?token=fixture-only", http.StatusFound)
		case "/cdn/tool.zip":
			_, _ = w.Write(archive)
		case "/downloads/mirror.zip":
			_, _ = w.Write(mirror)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(vendor.Close)
	f.service.WithSourceClient(vendor.Client())

	source := vendor.URL + "/downloads/tool.zip"
	innerDigest := sha256.Sum256(inner)
	outerDigest := sha256.Sum256(archive)
	requestedDigest := sha256.Sum256([]byte(source))
	want := map[string]string{
		"downloadOrigin":     vendor.URL,
		"requestedUrlSha256": hex.EncodeToString(requestedDigest[:]),
		"archiveSha256":      hex.EncodeToString(outerDigest[:]),
	}
	assertProvenance := func(revision pkgcatalogue.Revision) {
		t.Helper()
		if revision.SourceURL != nil || revision.PackageSHA256 != hex.EncodeToString(innerDigest[:]) {
			t.Fatalf("ZIP provenance changed inner delivery identity: %+v", revision)
		}
		// Check the public revision shape without depending on new Go fields on the red ref.
		raw, err := json.Marshal(revision)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			ArchiveSource map[string]string `json:"archiveSource"`
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(got.ArchiveSource, want) || bytes.Contains(raw, []byte("fixture-only")) {
			t.Fatalf("archive provenance = %v; want only the origin and outer fingerprints %v", got.ArchiveSource, want)
		}
	}

	revision, created, err := f.service.ImportRevision(f.ctx, f.owner, item, source, &innerDigest)
	if err != nil || !created {
		t.Fatalf("ZIP import = (%t, %v), want a new revision", created, err)
	}
	assertProvenance(revision)

	again, created, err := f.service.ImportRevision(f.ctx, f.owner, item, vendor.URL+"/downloads/mirror.zip", &innerDigest)
	if err != nil || created || again.ID != revision.ID {
		t.Fatalf("import of same inner bytes = (%s, %t, %v), want the existing revision", again.ID, created, err)
	}
	assertProvenance(again)
	detail, err := f.service.ReadItem(f.ctx, f.auditor, item, nil)
	if err != nil || len(detail.Revisions) != 1 || detail.Revisions[0].ID != revision.ID {
		t.Fatalf("recorded ZIP revisions = %+v, %v", detail.Revisions, err)
	}
	assertProvenance(detail.Revisions[0])
	if !bytes.Equal(f.readBack(t, item, revision.ID), inner) {
		t.Fatal("the stored object is not the unchanged inner package")
	}
}

func TestInterruptedVendorZIPIsAuditedAsSourceUnavailable(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	item := f.item(t)
	archive := packageZIP(t, zipMember{"tool.pkg", []byte("inert fixture text")})
	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Supply the complete ZIP but end the response before its declared length.
		w.Header().Set("Content-Length", strconv.Itoa(len(archive)+1))
		_, _ = w.Write(archive)
	}))
	t.Cleanup(vendor.Close)
	f.service.WithSourceClient(vendor.Client())

	_, created, err := f.service.ImportRevision(f.ctx, f.owner, item, vendor.URL+"/downloads/tool.zip", nil)
	if created || !errors.Is(err, pkgcatalogue.ErrSourceUnavailable) {
		t.Fatalf("interrupted ZIP import = (%t, %v), want source unavailable", created, err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND subject_id=$1 AND data->>'reason'='source-unavailable'`, item); n != 1 {
		t.Fatalf("source-unavailable refusals = %d, want 1", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE item_id=$1`, item); n != 0 {
		t.Fatalf("revisions = %d, want none", n)
	}
	if objects := f.objects(t); len(objects) != 0 {
		t.Fatalf("stored objects = %v, want none", objects)
	}
}

func TestRefusedVendorZIPLeavesActiveRevisionInService(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.promote(t, f.first)
	enrolment, _ := f.queuedInstall(t)
	_, manifestURL := f.sent(t, enrolment)
	active, err := f.service.ReadItem(f.ctx, f.auditor, f.item, nil)
	if err != nil || active.Item.ActiveRevision == nil {
		t.Fatalf("fixture has no active revision: %v", err)
	}
	original := f.readBack(t, f.item, f.first.ID)
	objects := f.objects(t)
	trusted := f.build(t, "trusted", nil)
	wrongTitle := f.build(t, "trusted", func(p *flatpkgtest.Package) { p.Identifier = "com.example.other.pkg" })
	wrongSigner := f.build(t, "untrusted", nil)
	for _, tc := range []struct {
		name, reason string
		members      []zipMember
	}{
		{"ambiguous", "format", []zipMember{{"tool.pkg", trusted}, {"copy/TOOL.PKG", trusted}}},
		{"duplicate", "format", []zipMember{{"tool.pkg", trusted}, {"tool.pkg", trusted}}},
		{"missing package", "format", []zipMember{{"readme.txt", []byte("inert text")}}},
		{"traversal path", "format", []zipMember{{"../tool.pkg", trusted}}},
		{"invalid package", "format", []zipMember{{"tool.pkg", []byte("inert text, not a package")}}},
		{"wrong title", "identity", []zipMember{{"tool.pkg", wrongTitle}}},
		{"wrong signer", "trust", []zipMember{{"tool.pkg", wrongSigner}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := servePackageZIP(t, f, packageZIP(t, tc.members...))
			_, created, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, nil)
			var refusal pkgcatalogue.RefusedError
			if created || !errors.As(err, &refusal) || refusal.Reason != tc.reason {
				t.Fatalf("ZIP import = (%t, %v), want %s refusal", created, err, tc.reason)
			}
			after, err := f.service.ReadItem(f.ctx, f.auditor, f.item, nil)
			if err != nil || after.Item.ActiveRevision == nil || *after.Item.ActiveRevision != *active.Item.ActiveRevision || len(after.Revisions) != len(active.Revisions) {
				t.Fatalf("ZIP refusal changed catalogue state: %+v, %v", after, err)
			}
			if !slices.Equal(f.objects(t), objects) {
				t.Fatal("ZIP refusal changed the private package store")
			}
			_, got := f.fetched(t, manifestURL, f.first)
			if !bytes.Equal(got, original) {
				t.Fatal("ZIP refusal changed the active delivery bytes")
			}
		})
	}
}
