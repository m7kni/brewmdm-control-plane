package httpapi

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type metadataSessionStub struct{}

func (metadataSessionStub) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{ID: "64be9a43-5ed1-445a-89f2-71e164158a84", UserID: "ccf586f4-51df-4a1d-9159-7a998cf73f33", Scope: auth.GeneralSession}, nil
}

type metadataServiceStub struct {
	listed         bool
	directoryInput devicemeta.DirectoryInput
	directoryKey   string
	directoryErr   error
	// directoryUsersInput is nil until a directory user read reaches the service.
	directoryUsersInput *devicemeta.PageInput
	directoryUserID     string
}

func (service *metadataServiceStub) SetDirectoryAssignment(_ context.Context, _ auth.Session, deviceID, key string, input devicemeta.DirectoryInput) (devicemeta.MutationReceipt, error) {
	service.directoryInput, service.directoryKey = input, key
	if service.directoryErr != nil {
		return devicemeta.MutationReceipt{}, service.directoryErr
	}
	return devicemeta.MutationReceipt{Action: "directory.assign", DeviceID: deviceID, SubjectID: "5d6f7a4e-6d5c-4f3c-9c9b-1d2e3f405162", RecordedAt: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}, nil
}

func (service *metadataServiceStub) ListCustodians(context.Context, auth.Session, string, devicemeta.PageInput) (devicemeta.CustodianPage, error) {
	service.listed = true
	return devicemeta.CustodianPage{DeviceID: "ef1c79cc-1c42-484a-9dc0-a63e133a2e32", Items: []devicemeta.CustodianAssignment{}}, nil
}
func (service *metadataServiceStub) ListNotes(context.Context, auth.Session, string, devicemeta.PageInput) (devicemeta.NotePage, error) {
	return devicemeta.NotePage{}, devicemeta.ErrForbidden
}
func (service *metadataServiceStub) AssignCustodian(context.Context, auth.Session, string, string, devicemeta.CustodianInput) (devicemeta.MutationReceipt, error) {
	return devicemeta.MutationReceipt{}, devicemeta.ErrForbidden
}
func (service *metadataServiceStub) CreateNote(context.Context, auth.Session, string, string, devicemeta.NoteCreateInput) (devicemeta.MutationReceipt, error) {
	return devicemeta.MutationReceipt{}, devicemeta.ErrForbidden
}
func (service *metadataServiceStub) SupersedeNote(context.Context, auth.Session, string, string, string, devicemeta.NoteSupersedeInput) (devicemeta.MutationReceipt, error) {
	return devicemeta.MutationReceipt{}, devicemeta.ErrForbidden
}
func (service *metadataServiceStub) RedactNote(context.Context, auth.Session, string, string, string) (devicemeta.MutationReceipt, error) {
	return devicemeta.MutationReceipt{}, devicemeta.ErrForbidden
}

func TestDeviceMetadataCustodianReadUsesSessionNotRoleHeader(t *testing.T) {
	t.Parallel()
	service := &metadataServiceStub{}
	router := chi.NewRouter()
	if err := MountDeviceMetadataRoutes(router, DeviceMetadataRoutesConfig{
		Sessions: metadataSessionStub{}, Service: service, ExpectedOrigin: "https://console.example.test",
		Limits: devicemeta.Limits{PageItems: 2, CursorUTF8Bytes: 1000, ResponseBytes: 1000, CustodianLabelUTF8Bytes: 100, NoteBodyUTF8Bytes: 100},
	}); err != nil {
		t.Fatalf("MountDeviceMetadataRoutes() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices/ef1c79cc-1c42-484a-9dc0-a63e133a2e32/custodians", nil)
	request.Header.Set("Origin", "https://console.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-Role", "owner")
	metadataCookies(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	if !service.listed {
		t.Fatal("ListCustodians was not called")
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestDeviceMetadataNotesForbiddenResponseNeverReflectsBody(t *testing.T) {
	t.Parallel()
	service := &metadataServiceStub{}
	router := chi.NewRouter()
	if err := MountDeviceMetadataRoutes(router, DeviceMetadataRoutesConfig{
		Sessions: metadataSessionStub{}, Service: service, ExpectedOrigin: "https://console.example.test",
		Limits: devicemeta.Limits{PageItems: 2, CursorUTF8Bytes: 1000, ResponseBytes: 1000, CustodianLabelUTF8Bytes: 100, NoteBodyUTF8Bytes: 100},
	}); err != nil {
		t.Fatalf("MountDeviceMetadataRoutes() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/devices/ef1c79cc-1c42-484a-9dc0-a63e133a2e32/notes", strings.NewReader(`{"body":"confidential text"}`))
	request.Header.Set("Origin", "https://console.example.test")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "safe-key")
	metadataCookies(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusForbidden)
	}
	if strings.Contains(response.Body.String(), "confidential text") {
		t.Fatalf("forbidden response reflected note body: %s", response.Body.String())
	}
}

func TestDeviceMetadataNoteSearchAcceptsBodyAndRejectsURLSearch(t *testing.T) {
	t.Parallel()
	service := &metadataServiceStub{}
	router := chi.NewRouter()
	if err := MountDeviceMetadataRoutes(router, DeviceMetadataRoutesConfig{
		Sessions: metadataSessionStub{}, Service: service, ExpectedOrigin: "https://console.example.test",
		Limits: devicemeta.Limits{PageItems: 2, CursorUTF8Bytes: 1000, ResponseBytes: 1000, CustodianLabelUTF8Bytes: 100, NoteBodyUTF8Bytes: 100},
	}); err != nil {
		t.Fatalf("MountDeviceMetadataRoutes() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/devices/ef1c79cc-1c42-484a-9dc0-a63e133a2e32/notes/search", strings.NewReader(`{"search":"private search"}`))
	request.Header.Set("Origin", "https://console.example.test")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	metadataCookies(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || strings.Contains(response.Body.String(), "private search") {
		t.Fatalf("body search response status/body = %d/%q", response.Code, response.Body.String())
	}
	urlSearch := httptest.NewRequest(http.MethodGet, "/api/v1/devices/ef1c79cc-1c42-484a-9dc0-a63e133a2e32/notes?search=private+search", nil)
	urlSearch.Header.Set("Origin", "https://console.example.test")
	urlSearch.Header.Set("Sec-Fetch-Site", "same-origin")
	urlSearch.Header.Set("Sec-Fetch-Mode", "cors")
	metadataCookies(urlSearch)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, urlSearch)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("URL search status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}

func TestDeviceMetadataDirectoryAssignmentRoute(t *testing.T) {
	t.Parallel()
	const device = "ef1c79cc-1c42-484a-9dc0-a63e133a2e32"
	for _, test := range []struct {
		name   string
		body   string
		key    string
		err    error
		status int
		want   devicemeta.DirectoryInput
	}{
		{name: "assign a directory user", body: `{"action":"assign","userName":"alice@example.test"}`, key: "assign-key", status: http.StatusOK, want: devicemeta.DirectoryInput{Action: "assign", UserName: "alice@example.test"}},
		{name: "mark shared", body: `{"action":"shared"}`, key: "shared-key", status: http.StatusOK, want: devicemeta.DirectoryInput{Action: "shared"}},
		{name: "clear", body: `{"action":"clear"}`, key: "clear-key", status: http.StatusOK, want: devicemeta.DirectoryInput{Action: "clear"}},
		{name: "unresolved user is 422", body: `{"action":"assign","userName":"nobody@example.test"}`, key: "unresolved-key", err: devicemeta.ErrUnresolved, status: http.StatusUnprocessableEntity},
		{name: "unknown field refused", body: `{"action":"clear","label":"x"}`, key: "field-key", status: http.StatusBadRequest},
		{name: "missing idempotency key refused", body: `{"action":"clear"}`, key: "", status: http.StatusBadRequest},
		{name: "authority refusal is 403", body: `{"action":"clear"}`, key: "forbidden-key", err: devicemeta.ErrForbidden, status: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &metadataServiceStub{directoryErr: test.err}
			router := chi.NewRouter()
			if err := MountDeviceMetadataRoutes(router, DeviceMetadataRoutesConfig{
				Sessions: metadataSessionStub{}, Service: service, ExpectedOrigin: "https://console.example.test",
				Limits: devicemeta.Limits{PageItems: 2, CursorUTF8Bytes: 1000, ResponseBytes: 1000, CustodianLabelUTF8Bytes: 100, NoteBodyUTF8Bytes: 100},
			}); err != nil {
				t.Fatalf("MountDeviceMetadataRoutes() error = %v", err)
			}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+device+"/directory", strings.NewReader(test.body))
			request.Header.Set("Origin", "https://console.example.test")
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			if test.key != "" {
				request.Header.Set("Idempotency-Key", test.key)
			}
			metadataCookies(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if test.status == http.StatusOK && (service.directoryInput != test.want || service.directoryKey != test.key) {
				t.Fatalf("service saw %#v key %q, want %#v key %q", service.directoryInput, service.directoryKey, test.want, test.key)
			}
			if test.status == http.StatusUnprocessableEntity && !strings.Contains(response.Body.String(), "device-metadata-unresolved") {
				t.Fatalf("422 body = %s, want the unresolved cause", response.Body.String())
			}
		})
	}
}

func metadataCookies(request *http.Request) {
	session := make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)
	csrf := make([]byte, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	for index := range csrf {
		csrf[index] = 1
	}
	sessionValue := base64.RawURLEncoding.EncodeToString(session)
	csrfValue := base64.RawURLEncoding.EncodeToString(csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: sessionValue, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrfValue, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrfValue)
}
