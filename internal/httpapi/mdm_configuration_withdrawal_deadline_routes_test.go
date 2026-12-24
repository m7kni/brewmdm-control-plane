package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type withdrawalDeadlineSessions struct{}

func (withdrawalDeadlineSessions) AuthorizeSession(_ context.Context, _, _ []byte, scope authz.SessionScope) (auth.Session, error) {
	return auth.Session{ID: "22222222-2222-4222-8222-222222222222", UserID: "33333333-3333-4333-8333-333333333333", Scope: scope}, nil
}

type withdrawalDeadlineService struct {
	got      cohort.WithdrawalRequest
	err      error
	previews cohort.WithdrawalPreview
}

func (s *withdrawalDeadlineService) WithdrawAll(_ context.Context, _ auth.Session, request cohort.WithdrawalRequest, _ string) (cohort.WithdrawalResult, error) {
	s.got = request
	return cohort.WithdrawalResult{ReceiptID: uuid.NewString()}, s.err
}

func (s *withdrawalDeadlineService) PreviewWithdrawal(context.Context, auth.Session, cohort.WithdrawalRequest) (cohort.WithdrawalPreview, error) {
	return s.previews, s.err
}

// The withdrawal route takes the inline acknowledgement array the other
// deadline-bearing routes take, and a refusal names what to acknowledge.
func TestMDMConfigurationWithdrawalRouteCarriesDeadlineAcknowledgements(t *testing.T) {
	t.Parallel()
	service := &withdrawalDeadlineService{}
	router := chi.NewRouter()
	if err := MountMDMConfigurationWithdrawalRoutes(router, MDMConfigurationWithdrawalRoutesConfig{Sessions: withdrawalDeadlineSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, MDMConfigurationWithdrawalPath, bytes.NewReader([]byte(body)))
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		request.Header.Set("Idempotency-Key", "route-deadline-ack-key-1")
		csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
		session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
		request.Header.Set("Cookie", "__Host-brewmdm-session="+session+"; __Host-brewmdm-csrf="+csrf)
		request.Header.Set("X-CSRF-Token", csrf)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	declaration, preview := uuid.NewString(), uuid.NewString()
	token := strings.Repeat("a", 64)
	fingerprint := strings.Repeat("b", 64)
	device := uuid.NewString()
	base := `"declarationId":"` + declaration + `","previewId":"` + preview + `","setToken":"` + token + `"`
	ack := `{"enrolmentId":"` + device + `","version":"27.1","beforeDeadline":"2026-12-01T18:00:00","afterDeadline":"2026-12-20T18:00:00","reason":"Maintenance window","mutationFingerprint":"` + fingerprint + `"}`

	if response := post(`{` + base + `,"deadlineAcknowledgements":[` + ack + `]}`); response.Code != http.StatusOK {
		t.Fatalf("acknowledged request status=%d body=%s", response.Code, response.Body.String())
	}
	if len(service.got.DeadlineAcknowledgements) != 1 || service.got.DeadlineAcknowledgements[0].Reason != "Maintenance window" || service.got.DeadlineAcknowledgements[0].EnrolmentID != device || service.got.DeadlineAcknowledgements[0].MutationFingerprint != fingerprint {
		t.Fatalf("service saw %+v", service.got)
	}
	// Without the array the service sees none: the request is unchanged.
	if response := post(`{` + base + `}`); response.Code != http.StatusOK || len(service.got.DeadlineAcknowledgements) != 0 {
		t.Fatalf("plain request status=%d got=%+v", response.Code, service.got)
	}
	// The array is closed: unknown members, null and a non-array are refused
	// before the service runs.
	service.got = cohort.WithdrawalRequest{DeclarationID: "untouched"}
	for name, body := range map[string]string{
		"unknown member": `{` + base + `,"deadlineAcknowledgements":[` + strings.Replace(ack, `"reason"`, `"extra":1,"reason"`, 1) + `]}`,
		"null":           `{` + base + `,"deadlineAcknowledgements":null}`,
		"not an array":   `{` + base + `,"deadlineAcknowledgements":{}}`,
		"duplicate key":  `{` + base + `,"deadlineAcknowledgements":[],"deadlineAcknowledgements":[]}`,
	} {
		if response := post(body); response.Code < 400 || response.Code >= 500 || service.got.DeclarationID != "untouched" {
			t.Errorf("%s: status=%d body=%s reached=%+v", name, response.Code, response.Body.String(), service.got)
		}
	}

	// The refusal is the challenge: extensions and the fingerprint to bind to.
	extension := updateenforcement.Extension{EnrolmentID: device, Version: "27.1", Before: "2026-12-01T18:00:00", After: "2026-12-20T18:00:00"}
	service.err = &updateenforcement.Conflict{Required: []updateenforcement.Extension{extension}, MutationFingerprint: fingerprint}
	response := post(`{` + base + `}`)
	var challenge struct {
		Error       string                        `json:"error"`
		Extensions  []updateenforcement.Extension `json:"deadlineExtensions"`
		Fingerprint string                        `json:"deadlineMutationFingerprint"`
	}
	if response.Code != http.StatusConflict || json.Unmarshal(response.Body.Bytes(), &challenge) != nil || challenge.Error != "withdrawal-blocked-by-update-deadline" || len(challenge.Extensions) != 1 || challenge.Extensions[0] != extension || challenge.Fingerprint != fingerprint {
		t.Fatalf("challenge status=%d body=%s", response.Code, response.Body.String())
	}
	// An empty requirement list is still an array, never null.
	service.err = &updateenforcement.Conflict{MutationFingerprint: fingerprint}
	if response = post(`{` + base + `}`); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"deadlineExtensions":[]`) {
		t.Fatalf("empty challenge status=%d body=%s", response.Code, response.Body.String())
	}
	// A different refusal carries no challenge fields.
	service.err = cohort.ErrConflict
	if response = post(`{` + base + `}`); response.Code != http.StatusConflict || strings.Contains(response.Body.String(), "deadline") {
		t.Fatalf("stale status=%d body=%s", response.Code, response.Body.String())
	}
}

// The OpenAPI document gives the request the acknowledgement array, the read
// the extension list and the refusal the challenge fields.
func TestMDMConfigurationWithdrawalOpenAPIDocumentsTheDeadlineAcknowledgement(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{}}
	AddMDMConfigurationWithdrawalOpenAPI(document)
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{`"deadlineAcknowledgements":{`, `"updateDeadlines":{`, `"deadlineExtensions":{`, `"deadlineMutationFingerprint":{`, `"MDMUpdateDeadlineAcknowledgement"`, `"MDMUpdateDeadlineExtension"`} {
		if !strings.Contains(text, want) {
			t.Errorf("OpenAPI lacks %s", want)
		}
	}
	var parsed struct {
		Components struct {
			Schemas map[string]struct {
				Required []string `json:"required"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err = json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	required := strings.Join(parsed.Components.Schemas["MDMConfigurationWithdrawalPreview"].Required, ",")
	if !strings.Contains(required, "updateDeadlines") {
		t.Errorf("the preview does not require updateDeadlines: %s", required)
	}
	if strings.Contains(strings.Join(parsed.Components.Schemas["MDMConfigurationWithdrawalRequest"].Required, ","), "deadlineAcknowledgements") {
		t.Error("the acknowledgement array must stay optional")
	}
}
