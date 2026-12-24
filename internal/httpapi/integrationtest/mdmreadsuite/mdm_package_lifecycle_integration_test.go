package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

const catalogueLifecyclePath = "/api/v1/mdm/package-catalogue/items"

func TestMDMPackageCatalogueVerifiedPreview(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	raw, layout, err := f.signer.Build(flatpkgtest.Default())
	if err != nil {
		t.Fatal(err)
	}
	path := catalogueLifecyclePath + "/inspection"
	inspect := func(c catalogueCaller, data []byte) (int, []byte) {
		r := f.do(c, http.MethodPost, path, "application/octet-stream", data, nil)
		return r.Code, r.Body.Bytes()
	}
	if code, _ := inspect(f.auditor, raw); code != http.StatusForbidden {
		t.Fatalf("auditor preview = %d, want 403", code)
	}
	code, body := inspect(f.admin, raw)
	var preview struct {
		InstallerIdentifier string
		PublisherTeamID     string `json:"publisherTeamId"`
		PackageSHA256       string `json:"packageSha256"`
		Bundles             []struct{ BundleIdentifier, ShortVersion, BuildVersion string }
	}
	digest := sha256.Sum256(raw)
	if code != http.StatusOK || json.Unmarshal(body, &preview) != nil || preview.InstallerIdentifier != "com.example.tool.pkg" || preview.PublisherTeamID != flatpkgtest.DefaultTeam || preview.PackageSHA256 != hex.EncodeToString(digest[:]) || len(preview.Bundles) != 1 || preview.Bundles[0].BundleIdentifier != "com.example.tool" || preview.Bundles[0].ShortVersion != "1.2.3" || preview.Bundles[0].BuildVersion == "" {
		t.Fatalf("verified preview = %d %s", code, body)
	}
	tampered := bytes.Clone(raw)
	tampered[layout.HeapStart+layout.PayloadOffset+1] ^= 4
	noMetadata := flatpkgtest.Default()
	noMetadata.OmitBundle = true
	signedWithoutBundle, _, err := f.signer.Build(noMetadata)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		data   []byte
		reason string
	}{{tampered, "integrity"}, {[]byte("not a flat package"), "format"}, {signedWithoutBundle, "target"}} {
		if code, body := inspect(f.admin, tc.data); code != 422 || !bytes.Contains(body, []byte(`"reason":"`+tc.reason+`"`)) {
			t.Fatalf("refusal = %d %s, want %s", code, body, tc.reason)
		}
	}
	var count int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_package_catalogue_items`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("preview created an item: %d, %v", count, err)
	}
	confirm := func(sha string) (int, []byte) {
		var b bytes.Buffer
		parts := multipart.NewWriter(&b)
		if err := parts.WriteField("metadata", `{"displayName":"Example Tool","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleVersion","packageSha256":"`+sha+`"}`); err != nil {
			t.Fatal(err)
		}
		part, err := parts.CreateFormFile("package", "example.pkg")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := parts.Close(); err != nil {
			t.Fatal(err)
		}
		r := f.do(f.admin, http.MethodPost, catalogueLifecyclePath+"/from-package", parts.FormDataContentType(), b.Bytes(), nil)
		return r.Code, r.Body.Bytes()
	}
	changed := sha256.Sum256(tampered)
	if code, body := confirm(hex.EncodeToString(changed[:])); code != 422 || !bytes.Contains(body, []byte(`"reason":"declared-digest"`)) {
		t.Fatalf("changed preview bytes = %d %s", code, body)
	}
	code, body = confirm(preview.PackageSHA256)
	var item pkgcatalogue.Item
	if code != 201 || json.Unmarshal(body, &item) != nil || item.PublisherTeamID != preview.PublisherTeamID || item.TargetVersionField != "CFBundleVersion" {
		t.Fatalf("confirmed item = %d %s", code, body)
	}
	detail := f.do(f.operator, http.MethodGet, catalogueLifecyclePath+"/"+item.ID, "", nil, nil)
	read := decodeBody[pkgcatalogue.ItemDetail](t, detail)
	if detail.Code != 200 || len(read.Revisions) != 1 || read.Revisions[0].TargetVersion != preview.Bundles[0].BuildVersion || read.Revisions[0].Approval != nil {
		t.Fatalf("confirmed revision = %d %s", detail.Code, detail.Body.Bytes())
	}
}
