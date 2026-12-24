package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

type catalogueImportService struct {
	MDMPackageCatalogueService
	calls        int
	source       string
	curatedTitle string
	declared     *[sha256.Size]byte
	err          error
}

func (s *catalogueImportService) ImportRevision(_ context.Context, _ auth.Session, _ uuid.UUID, source string, declared *[sha256.Size]byte) (pkgcatalogue.Revision, bool, error) {
	s.calls++
	s.source, s.declared = source, declared
	if s.err != nil {
		return pkgcatalogue.Revision{}, false, s.err
	}
	return pkgcatalogue.Revision{ID: "44444444-4444-4444-8444-444444444444", SourceURL: &source}, true, nil
}

func (s *catalogueImportService) ImportCuratedRevision(_ context.Context, _ auth.Session, _ uuid.UUID, title string) (pkgcatalogue.Revision, bool, error) {
	s.calls++
	s.curatedTitle = title
	return pkgcatalogue.Revision{ID: "44444444-4444-4444-8444-444444444444", TargetVersion: "1.2.3"}, true, nil
}

// A JSON body on the revisions route imports from the named vendor URL: the
// service gets the URL and optional digest exactly, a malformed body never
// reaches it, and an unavailable source is 422 source-unavailable.
func TestMDMPackageCatalogueImportRoute(t *testing.T) {
	t.Parallel()
	const source = "https://vendor.example.test/downloads/1.2.3/Example-1.2.3.pkg"
	digest := sha256.Sum256([]byte("package"))
	path := "/api/v1/mdm/package-catalogue/items/11111111-1111-4111-8111-111111111111/revisions"
	for _, tc := range []struct {
		name       string
		body       string
		header     map[string]string
		err        error
		wantStatus int
		wantCalls  int
		wantBody   string
	}{
		{"url only", `{"sourceUrl":"` + source + `"}`, nil, nil, http.StatusCreated, 1, `"sourceUrl":"` + source + `"`},
		{"url and digest", `{"sourceUrl":"` + source + `","packageSha256":"` + hex.EncodeToString(digest[:]) + `"}`, nil, nil, http.StatusCreated, 1, ""},
		{"curated", `{"curatedTitleId":"example-tool"}`, nil, nil, http.StatusCreated, 1, `"targetVersion":"1.2.3"`},
		{"ambiguous source", `{"curatedTitleId":"example-tool","sourceUrl":"` + source + `"}`, nil, nil, http.StatusBadRequest, 0, ""},
		{"curated and caller digest", `{"curatedTitleId":"example-tool","packageSha256":"` + hex.EncodeToString(digest[:]) + `"}`, nil, nil, http.StatusBadRequest, 0, ""},
		{"unknown field", `{"sourceUrl":"` + source + `","extra":1}`, nil, nil, http.StatusBadRequest, 0, ""},
		{"no url", `{"packageSha256":"` + hex.EncodeToString(digest[:]) + `"}`, nil, nil, http.StatusBadRequest, 0, ""},
		{"upper-case digest", `{"sourceUrl":"` + source + `","packageSha256":"` + strings.ToUpper(hex.EncodeToString(digest[:])) + `"}`, nil, nil, http.StatusBadRequest, 0, ""},
		{"content digest header", `{"sourceUrl":"` + source + `"}`, map[string]string{"Content-Digest": "sha-256=:AAAA:"}, nil, http.StatusBadRequest, 0, ""},
		{"source unavailable", `{"sourceUrl":"` + source + `"}`, nil, pkgcatalogue.ErrSourceUnavailable, http.StatusUnprocessableEntity, 1, `"error":"source-unavailable"`},
		{"refused package", `{"sourceUrl":"` + source + `"}`, nil, pkgcatalogue.RefusedError{Reason: "declared-digest"}, http.StatusUnprocessableEntity, 1, `"reason":"declared-digest"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &catalogueImportService{err: tc.err}
			router := chi.NewRouter()
			if err := MountMDMPackageCatalogueRoutes(router, MDMPackageCatalogueRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
				t.Fatal(err)
			}
			request := ownerEnrollmentRequest(http.MethodPost, path, tc.body, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
			for key, value := range tc.header {
				request.Header.Set(key, value)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != tc.wantStatus || service.calls != tc.wantCalls || !strings.Contains(response.Body.String(), tc.wantBody) {
				t.Fatalf("import = %d %s (service calls %d); want %d with %q, %d calls", response.Code, response.Body.String(), service.calls, tc.wantStatus, tc.wantBody, tc.wantCalls)
			}
			if tc.name == "curated" {
				if service.curatedTitle != "example-tool" || service.source != "" {
					t.Fatalf("curated request reached wrong source: %q, %q", service.curatedTitle, service.source)
				}
			} else if tc.wantCalls == 1 && service.source != source {
				t.Fatalf("service got %q, want %q", service.source, source)
			}
			if tc.name == "url and digest" && (service.declared == nil || *service.declared != digest) {
				t.Fatalf("declared digest = %v", service.declared)
			}
		})
	}
}
