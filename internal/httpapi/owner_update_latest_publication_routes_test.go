package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

type updateLatestPublicationService struct {
	err   error
	calls [][2]string
}

func (s *updateLatestPublicationService) PrepareLatestPublication(_ context.Context, _ auth.Session, role, groupKey string) (cohort.LatestPublication, error) {
	s.calls = append(s.calls, [2]string{role, groupKey})
	return cohort.LatestPublication{Role: role, GroupKey: groupKey, LinkID: "l", WorkloadID: "w", DeclarationID: "d", Preview: cohort.Preview{ID: "p", Publishable: true}}, s.err
}

func updateLatestPublicationRouter(t *testing.T, service *updateLatestRouteService, publications MDMUpdateLatestPublications) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	user, session := uuid.NewString(), uuid.NewString()
	if err := MountMDMUpdateLatestRoutes(router, MDMUpdateLatestRoutesConfig{
		ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service, Publications: publications,
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{ID: session, UserID: user, Scope: auth.GeneralSession}, nil
		}),
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

// BMC-0404 AC3: the prepare route takes an empty object, no Idempotency-Key and
// the owner headers, passes the role and group key through, and returns the
// cohort preview the owner then publishes through the cohort publish route.
// The withdrawal route is a compare-and-set with an exact device list.
func TestUpdateLatestGroupRoutesContract(t *testing.T) {
	t.Parallel()
	service, publications := &updateLatestRouteService{}, &updateLatestPublicationService{}
	router := updateLatestPublicationRouter(t, service, publications)
	prepare := "/api/v1/mdm/update-latest/server/groups/28.0.1/publications"
	response := updateLatestServe(router, updateLatestRequest(http.MethodPost, prepare, `{}`, true))
	var body struct {
		SchemaVersion int    `json:"schemaVersion"`
		WorkloadID    string `json:"workloadId"`
		Preview       struct {
			ID          string `json:"id"`
			Publishable bool   `json:"publishable"`
		} `json:"preview"`
	}
	if response.Code != http.StatusOK || len(publications.calls) != 1 || publications.calls[0] != [2]string{"server", "28.0.1"} || json.Unmarshal(response.Body.Bytes(), &body) != nil ||
		body.SchemaVersion != 1 || body.WorkloadID != "w" || body.Preview.ID != "p" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("prepare: %d %s %v", response.Code, response.Body.String(), publications.calls)
	}
	for name, request := range map[string]*http.Request{
		"no csrf":   updateLatestRequest(http.MethodPost, prepare, `{}`, false),
		"with body": updateLatestRequest(http.MethodPost, prepare, `{"version":"28.0.1"}`, true),
		"key": func() *http.Request {
			r := updateLatestRequest(http.MethodPost, prepare, `{}`, true)
			r.Header.Set("Idempotency-Key", updateLatestKey)
			return r
		}(),
	} {
		if r := updateLatestServe(router, request); (r.Code != http.StatusBadRequest && r.Code != http.StatusUnauthorized) || len(publications.calls) != 1 {
			t.Fatalf("prepare %s: %d calls=%d", name, r.Code, len(publications.calls))
		}
	}
	for err, want := range map[error]int{cohort.ErrLatestGroupHeld: http.StatusConflict, softwareupdate.ErrLatestGroupNotFound: http.StatusConflict, cohort.ErrForbidden: http.StatusForbidden, cohort.ErrInvalid: http.StatusBadRequest} {
		publications.err = err
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, prepare, `{}`, true)); r.Code != want {
			t.Fatalf("prepare refused with %v: %d, want %d", err, r.Code, want)
		}
	}

	withdraw := "/api/v1/mdm/update-latest/server/groups/28.0.1/major-withdrawals"
	device := uuid.NewString()
	good := `{"deviceIds":["` + device + `"],"expectedResolutionRevision":4}`
	response = updateLatestServe(router, updateLatestRequest(http.MethodPost, withdraw, good, true))
	if response.Code != http.StatusOK || len(service.withdrawals) != 1 || service.withdrawals[0].Role != "server" || service.withdrawals[0].GroupKey != "28.0.1" ||
		len(service.withdrawals[0].DeviceIDs) != 1 || service.withdrawals[0].DeviceIDs[0] != device || service.withdrawals[0].ExpectedResolutionRevision != 4 {
		t.Fatalf("withdraw: %d %s %+v", response.Code, response.Body.String(), service.withdrawals)
	}
	for name, bad := range map[string]string{
		"missing revision": `{"deviceIds":["` + device + `"]}`,
		"negative":         `{"deviceIds":["` + device + `"],"expectedResolutionRevision":-1}`,
		"not strings":      `{"deviceIds":[1],"expectedResolutionRevision":4}`,
		"extra":            `{"deviceIds":["` + device + `"],"expectedResolutionRevision":4,"reason":"x"}`,
	} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, withdraw, bad, true)); r.Code != http.StatusBadRequest || len(service.withdrawals) != 1 {
			t.Fatalf("withdraw %s: %d", name, r.Code)
		}
	}
	keyed := updateLatestRequest(http.MethodPost, withdraw, good, true)
	keyed.Header.Set("Idempotency-Key", updateLatestKey)
	if r := updateLatestServe(router, keyed); r.Code != http.StatusBadRequest || len(service.withdrawals) != 1 {
		t.Fatalf("withdraw with a key: %d", r.Code)
	}
	service.err = softwareupdate.ErrLatestConflict
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, withdraw, good, true)); r.Code != http.StatusConflict {
		t.Fatalf("withdraw conflict: %d", r.Code)
	}

	// Without a publications service the prepare route is not mounted.
	bare := updateLatestRouter(t, &updateLatestRouteService{})
	if r := updateLatestServe(bare, updateLatestRequest(http.MethodPost, prepare, `{}`, true)); r.Code != http.StatusNotFound && r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unmounted prepare: %d", r.Code)
	}
}
