package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

func TestPackageWriteFailuresStayActionableAndPrivate(t *testing.T) {
	upload := func(w http.ResponseWriter, failure error) {
		service := catalogueUploadService{admit: func(io.Reader) (bool, error) { return false, failure }}
		router := chi.NewRouter()
		if err := MountMDMPackageCatalogueRoutes(router, MDMPackageCatalogueRoutesConfig{
			Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin,
		}); err != nil {
			t.Fatal(err)
		}
		const path = "/api/v1/mdm/package-catalogue/items/11111111-1111-4111-8111-111111111111/revisions"
		req := ownerEnrollmentRequest(http.MethodPost, path, "inert package", bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
		req.Header.Set("Content-Type", "application/octet-stream")
		router.ServeHTTP(w, req)
	}
	for _, route := range []struct {
		write       func(http.ResponseWriter, error)
		unavailable error
	}{{upload, pkgcatalogue.ErrAdmissionUnavailable}, {writeOwnerEndpointUpdateFailure, update.ErrUnavailable}} {
		for _, tc := range []struct {
			err          error
			code, action string
		}{
			{syscall.ENOSPC, "package-store-full", "no room"},
			{syscall.EDQUOT, "package-store-full", "no room"},
			{syscall.EROFS, "package-store-unwritable", "cannot be written"},
			{packagebucket.ErrUnavailable, "package-store-unwritable", "cannot be written"},
		} {
			w := httptest.NewRecorder()
			route.write(w, packagebucket.WriteFailure(route.unavailable, &os.PathError{Op: "write", Path: "private-directory", Err: tc.err}))
			var got struct {
				Error, Cause string
				Retryable    bool
			}
			if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Error != tc.code || !strings.Contains(got.Cause, tc.action) || !got.Retryable || strings.Contains(w.Body.String(), "private-directory") {
				t.Errorf("response for %v = %d %s", tc.err, w.Code, w.Body)
			}
		}
	}
}
