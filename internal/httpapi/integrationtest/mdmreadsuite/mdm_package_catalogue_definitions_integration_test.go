package mdmreadsuite

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

const catalogueDefinitionsPath = "/api/v1/mdm/package-catalogue/definitions"

// The reviewed bytes are not kept in this repository, so the service tests admit
// a synthetic review. This one checks the served routes against the real review.
func TestMDMPackageCatalogueDefinitionsRoutes(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	read := f.do(f.auditor, http.MethodGet, catalogueDefinitionsPath, "", nil, nil)
	var listed struct {
		Files []struct {
			Path   string `json:"path"`
			Size   int    `json:"size"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
		Packages []json.RawMessage `json:"packages"`
	}
	if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &listed) != nil {
		t.Fatalf("definitions = %d %s, want 200", read.Code, read.Body.Bytes())
	}
	const root = "/Library/Application Support/AppAutoPatch/Installomator/"
	want := []struct {
		path string
		size int
	}{
		{"Installomator.sh", 677099},
		{"fragments/functions.sh", 43023},
		{"fragments/labels/audacity3.sh", 503},
		{"fragments/labels/firefoxpkg.sh", 390},
		{"fragments/labels/googlechromepkg.sh", 978},
		{"fragments/labels/microsoftedge.sh", 368},
		{"fragments/labels/nextcloud.sh", 255},
	}
	if len(listed.Files) != len(want) || listed.Packages == nil || len(listed.Packages) != 0 {
		t.Fatalf("definitions = %+v", listed)
	}
	for i, file := range listed.Files {
		if file.Path != root+want[i].path || file.Size != want[i].size || len(file.SHA256) != 64 {
			t.Fatalf("unexpected definition at %d: %+v", i, file)
		}
	}

	p := flatpkgtest.Default()
	p.OmitBundle = true
	p.Payload = flatpkgtest.FilesPayload(flatpkgtest.PayloadEntry{Name: "." + listed.Files[0].Path, Mode: 0o755, Data: []byte("# not the reviewed script\n")})
	raw, _, err := f.signer.Build(p)
	if err != nil {
		t.Fatal(err)
	}
	if response := f.do(f.auditor, http.MethodPost, catalogueDefinitionsPath, "application/octet-stream", raw, nil); response.Code != http.StatusForbidden {
		t.Fatalf("auditor upload = %d, want 403", response.Code)
	}
	if response := f.do(f.admin, http.MethodPost, catalogueDefinitionsPath, "application/json", []byte("{}"), nil); response.Code != http.StatusBadRequest {
		t.Fatalf("JSON upload = %d, want 400", response.Code)
	}
	if response := f.do(f.admin, http.MethodPost, catalogueDefinitionsPath, "application/octet-stream", raw, nil); response.Code != http.StatusUnprocessableEntity || !bytes.Contains(response.Body.Bytes(), []byte(`"reason":"target"`)) {
		t.Fatalf("different files = %d %s, want 422 target", response.Code, response.Body.Bytes())
	}
	approval := catalogueDefinitionsPath + "/" + uuid.NewString() + "/revisions/" + uuid.NewString() + "/approval"
	digest := []byte(`{"packageSha256":"` + listed.Files[0].SHA256 + `"}`)
	if response := f.do(f.admin, http.MethodPost, approval, "application/json", digest, nil); response.Code != http.StatusNotFound {
		t.Fatalf("approval of an unknown package = %d, want 404", response.Code)
	}
	if response := f.do(f.admin, http.MethodPost, approval, "application/json", []byte("{}"), nil); response.Code != http.StatusBadRequest {
		t.Fatalf("approval without a digest = %d, want 400", response.Code)
	}
}
