package mdmreadsuite

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestMDMPackageCatalogueRetirementChecksConfirmedDigest(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	const base = "/api/v1/mdm/package-catalogue/items"
	itemBody := []byte(`{"displayName":"Example Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":"` + flatpkgtest.DefaultTeam + `","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`)
	created := f.do(f.admin, http.MethodPost, base, "application/json", itemBody, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("fixture create = %d %s, want 201", created.Code, created.Body.String())
	}
	item := decodeBody[pkgcatalogue.Item](t, created)
	pkg, _, err := f.signer.Build(flatpkgtest.Default())
	if err != nil {
		t.Fatal(err)
	}
	revisions := base + "/" + item.ID + "/revisions"
	upload := f.do(f.admin, http.MethodPost, revisions, "application/octet-stream", pkg, nil)
	if upload.Code != http.StatusCreated {
		t.Fatalf("fixture admit = %d %s, want 201", upload.Code, upload.Body.String())
	}
	rev := decodeBody[pkgcatalogue.Revision](t, upload)
	path := revisions + "/" + rev.ID
	digest := sha256.Sum256(pkg)
	correct := hex.EncodeToString(digest[:])
	if rev.PackageSHA256 != correct || rev.ItemID != item.ID {
		t.Fatal("fixture did not admit the exact synthetic revision under the requested item")
	}
	approval := f.do(f.admin, http.MethodPost, path+"/approval", "application/json", []byte(`{"packageSha256":"`+correct+`"}`), nil)
	if approval.Code != http.StatusOK || decodeBody[pkgcatalogue.Revision](t, approval).Approval == nil {
		t.Fatalf("fixture operator approval = %d %s, want 200 with approval", approval.Code, approval.Body.String())
	}

	// Keep the actor and target unchanged. The confirmed digest is the only
	// wrong value, and its body still has valid digest syntax.
	digest[0] ^= 1
	wrong := hex.EncodeToString(digest[:])
	response := f.do(f.operator, http.MethodPost, path+"/retirement", "application/json", []byte(`{"packageSha256":"`+wrong+`"}`), nil)
	if response.Code != http.StatusConflict {
		t.Fatalf("mounted revision retirement with a different digest = %d, want 409: %s", response.Code, response.Body.String())
	}
}
