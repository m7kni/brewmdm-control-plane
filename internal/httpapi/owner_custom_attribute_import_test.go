package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type customAttributeImportFixture struct {
	ownerCustomAttributeServiceStub
	importCSV func(string) error
}

func (s customAttributeImportFixture) ImportAdminValues(_ context.Context, _ auth.Session, document string) error {
	return s.importCSV(document)
}

func TestOwnerCustomAttributeCSVImportIsMounted(t *testing.T) {
	t.Parallel()
	csv := "subjectKind,deviceId,definitionId,operation,value\nenrolment,11111111-1111-4111-8111-111111111111,33333333-3333-4333-8333-333333333333,clear,\n"
	var got string
	router := chi.NewRouter()
	if err := MountOwnerCustomAttributeRoutes(router, OwnerCustomAttributeRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
		}),
		Service: customAttributeImportFixture{importCSV: func(document string) error {
			got = document
			return nil
		}},
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"csv": csv})
	if err != nil {
		t.Fatal(err)
	}
	for _, withCredentials := range []bool{false, true} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/custom-attributes/values/import", strings.NewReader(string(body)))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		want := http.StatusUnauthorized
		if withCredentials {
			addOwnerWaveTwoCredentials(request)
			want = http.StatusNoContent
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != want || (want == http.StatusNoContent && response.Body.Len() != 0) {
			t.Fatalf("import status=%d, body length=%d; want %d (an accepted import has no body)", response.Code, response.Body.Len(), want)
		}
		if !withCredentials && got != "" {
			t.Fatal("import without credentials reached the service")
		}
	}
	if got != csv {
		t.Fatal("the service did not receive the original CSV document")
	}
}
