package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
)

type emptyBrewfileService struct{}

func (emptyBrewfileService) Revise(context.Context, auth.Session, brewfile.ReviseInput) (brewfile.Set, error) {
	panic("unexpected revise")
}

func (emptyBrewfileService) Create(context.Context, auth.Session, brewfile.CreateInput) (brewfile.Set, error) {
	panic("unexpected Create call")
}

func (emptyBrewfileService) List(context.Context, auth.Session) ([]brewfile.Set, error) {
	return nil, nil
}

func (emptyBrewfileService) SearchNames(context.Context, auth.Session, string, adminapi.Limits) (brewfile.SearchPage, error) {
	panic("unexpected SearchNames call")
}

func (emptyBrewfileService) Activate(context.Context, auth.Session, brewfile.ActivateInput) (brewfile.ActivationReceipt, error) {
	panic("unexpected Activate call")
}

func (emptyBrewfileService) History(context.Context, auth.Session, string) ([]brewfile.History, error) {
	panic("unexpected History call")
}

func TestBrewfileSelectorConflictNamesDeviceAndBothGroups(t *testing.T) {
	t.Parallel()
	recorder := httptest.NewRecorder()
	brewfileRoutes{}.failure(recorder, &brewfile.SelectorConflictError{
		DeviceID:     "11111111-1111-4111-8111-111111111111",
		FirstGroupID: "22222222-2222-4222-8222-222222222222", FirstGroupName: "Engineering",
		SecondGroupID: "33333333-3333-4333-8333-333333333333", SecondGroupName: "London",
	})
	if recorder.Code != http.StatusConflict {
		t.Fatalf("status = %d", recorder.Code)
	}
	body := recorder.Body.String()
	for _, wanted := range []string{"selector-conflict", "11111111-1111-4111-8111-111111111111", "Engineering", "22222222-2222-4222-8222-222222222222", "London", "33333333-3333-4333-8333-333333333333"} {
		if !strings.Contains(body, wanted) {
			t.Fatalf("response %q does not expose %q", body, wanted)
		}
	}
}

func TestBrewfileListEmptyReturnsArray(t *testing.T) {
	t.Parallel()

	router := chi.NewRouter()
	if err := MountBrewfileRoutes(router, &BrewfileRoutesConfig{
		Sessions:       endpointSecretSessions{},
		Service:        emptyBrewfileService{},
		ExpectedOrigin: endpointTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	request := endpointSecretOwnerRequest(http.MethodGet, "/api/v1/brewfiles", "")
	request.Body = nil
	request.Header.Del("Content-Type")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != `{"items":[]}`+"\n" {
		t.Fatalf("response = %d %s", response.Code, response.Body.String())
	}
}
