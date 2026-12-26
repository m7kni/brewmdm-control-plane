package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	fileVaultContractEnrolment = "33333333-3333-4333-8333-333333333333"
	fileVaultContractDocument  = "44444444-4444-4444-8444-444444444444"
	fileVaultContractAnomaly   = "55555555-5555-4555-8555-555555555555"
)

// unreachableFileVaultPool is a pool whose first use fails fast: the anomaly
// resolution route is published only when a pool is configured, and its
// dependency failure is the one body a test can drive without a database.
func unreachableFileVaultPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig("postgres://contract:contract@127.0.0.1:1/contract?connect_timeout=1&sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func fileVaultContractRouter(t *testing.T, serviceErr error, authenticated bool) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		if !authenticated {
			return auth.Session{}, auth.ErrSessionUnavailable
		}
		return profileSessionForRoute(), nil
	})
	service := mdmEditorRefusalService{mdmProfileServiceStub: &mdmProfileServiceStub{}, saveErr: serviceErr}
	if err := MountMDMProfileRoutes(router, MDMProfileRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096, FileVaultEscrowEnabled: true, FileVaultPool: unreachableFileVaultPool(t)}); err != nil {
		t.Fatal(err)
	}
	return router
}

type fileVaultContractOperation struct {
	name      string
	method    string
	published string // the path as the OpenAPI document spells it
	actual    string // the path a request takes
	body      string
	// serviceErrors is whether the operation reaches the service, so the error
	// the service returns is what the route writes.
	serviceErrors bool
}

func fileVaultContractOperations() []fileVaultContractOperation {
	save := `{"enrolmentId":"` + fileVaultContractEnrolment + `","displayName":"FileVault","profileIdentifier":"com.example.filevault","payload":{"mode":"enforce","location":"/var/escrow"}}`
	return []fileVaultContractOperation{
		{"save", http.MethodPost, "/api/v1/mdm/profile-editors/filevault", "/api/v1/mdm/profile-editors/filevault", save, true},
		{"document", http.MethodGet, "/api/v1/mdm/profile-editors/filevault/{documentId}", "/api/v1/mdm/profile-editors/filevault/" + fileVaultContractDocument, "", true},
		{"schema", http.MethodGet, "/api/v1/mdm/profile-editors/filevault/schema", "/api/v1/mdm/profile-editors/filevault/schema?enrolmentId=" + fileVaultContractEnrolment, "", true},
		{"anomalies", http.MethodGet, "/api/v1/mdm/filevault/enrolments/{enrolmentId}/anomalies", "/api/v1/mdm/filevault/enrolments/" + fileVaultContractEnrolment + "/anomalies", "", true},
		{"resolve", http.MethodPost, "/api/v1/mdm/filevault/devices/{deviceChannelId}/anomalies/{anomalyAuditId}/resolve", "/api/v1/mdm/filevault/devices/channel-1/anomalies/" + fileVaultContractAnomaly + "/resolve", `{"heldCount":0}`, false},
		{"rotate", http.MethodPost, mdmFileVaultRotationPath, "/api/v1/mdm/filevault/devices/channel-1/recovery-key/rotations", `{}`, false},
		{"schedule", http.MethodPut, mdmFileVaultRotationSchedulePath, "/api/v1/mdm/profile-editors/filevault/" + fileVaultContractDocument + "/rotation-schedule", `{"intervalMonths":3}`, true},
	}
}

func (operation fileVaultContractOperation) request(authenticated bool) *http.Request {
	request := httptest.NewRequest(operation.method, operation.actual, bytes.NewBufferString(operation.body))
	if operation.method == http.MethodPost || operation.method == http.MethodPut {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	}
	// Only the creating save takes an Idempotency-Key; the schedule PUT refuses one.
	if operation.method == http.MethodPost {
		request.Header.Set("Idempotency-Key", "0123456789abcdef")
	}
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if authenticated {
		addOnboardingBrowserCredentials(request)
	}
	return request
}

// Every body a FileVault editor route can write for a failure the test can
// drive through the real router must satisfy the schema the live OpenAPI
// document publishes for that operation and status. The service errors cover the
// editor's own typed errors beside the generic classes; the request-level
// failures cover the browser checks before the service is reached.
func TestMDMFileVaultEditorErrorBodiesMatchPublishedContract(t *testing.T) {
	type served struct {
		name       string
		err        error
		status     int
		code       string
		only       string // restrict to one operation when the error can come from no other
		parameter  string // "" means the body must carry none
		identifier string
	}
	serviceCases := []served{
		{name: "forbidden field", err: &profiles.ErrFileVaultParameter{Key: "exportKey"}, status: 400, code: "invalid-request", parameter: "exportKey"},
		{name: "forbidden empty field name", err: &profiles.ErrFileVaultParameter{Key: ""}, status: 400, code: "invalid-request"},
		{name: "forbidden field with an unsafe name", err: &profiles.ErrFileVaultParameter{Key: "bad key\n{\"x\":1}"}, status: 400, code: "invalid-request"},
		{name: "forbidden field with a long name", err: &profiles.ErrFileVaultParameter{Key: strings.Repeat("k", 200)}, status: 400, code: "invalid-request"},
		{name: "invalid profile", err: profiles.ErrInvalidProfile, status: 400, code: "invalid-request"},
		{name: "forbidden", err: profiles.ErrForbidden, status: 403, code: "forbidden"},
		{name: "not found", err: profiles.ErrNotFound, status: 409, code: "invalid-state"},
		{name: "conflict", err: profiles.ErrConflict, status: 409, code: "invalid-state"},
		{name: "competing profile", err: &profiles.ErrCompetingFileVaultProfile{Identifier: "com.example.other-filevault"}, status: 409, code: "invalid-state", only: "save", identifier: "com.example.other-filevault"},
		{name: "dependency failure", err: errors.New("database unavailable"), status: 503, code: "unavailable"},
	}
	schemas := map[string]*jsonschema.Schema{}
	schemaFor := func(t *testing.T, operation fileVaultContractOperation, status int) *jsonschema.Schema {
		key := operation.name + strconv.Itoa(status)
		if compiled, ok := schemas[key]; ok {
			return compiled
		}
		compiled := compilePublishedResponseSchema(t, operation.method, operation.published, strconv.Itoa(status), true)
		schemas[key] = compiled
		return compiled
	}
	check := func(t *testing.T, operation fileVaultContractOperation, response *httptest.ResponseRecorder, status int, code string) map[string]any {
		t.Helper()
		var value map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
			t.Fatalf("%d %s: %v", response.Code, response.Body, err)
		}
		if response.Code != status || value["error"] != code {
			t.Fatalf("response %d %s, want %d %s", response.Code, response.Body, status, code)
		}
		if err := schemaFor(t, operation, status).Validate(value); err != nil {
			t.Fatalf("actual %d body %s violates the published contract: %v", status, response.Body, err)
		}
		return value
	}
	for _, operation := range fileVaultContractOperations() {
		if operation.serviceErrors {
			for _, tc := range serviceCases {
				if tc.only != "" && tc.only != operation.name {
					continue
				}
				t.Run(operation.name+"/"+tc.name, func(t *testing.T) {
					response := httptest.NewRecorder()
					fileVaultContractRouter(t, tc.err, true).ServeHTTP(response, operation.request(true))
					wantStatus, wantCode := tc.status, tc.code
					// Issue #93 AC6: saved document GET denies unrelated or missing
					// documents with 404 Not Found.
					if operation.name == "document" && errors.Is(tc.err, profiles.ErrNotFound) {
						wantStatus, wantCode = http.StatusNotFound, "not-found"
					}
					value := check(t, operation, response, wantStatus, wantCode)
					if tc.parameter == "" {
						if _, present := value["parameter"]; present {
							t.Fatalf("parameter present for an unnamed or unsafe field: %s", response.Body)
						}
					} else if value["parameter"] != tc.parameter {
						t.Fatalf("parameter lost: %s", response.Body)
					}
					if tc.identifier != "" && value["profileIdentifier"] != tc.identifier {
						t.Fatalf("competing profile identifier lost: %s", response.Body)
					}
				})
			}
		}
		t.Run(operation.name+"/unauthenticated", func(t *testing.T) {
			response := httptest.NewRecorder()
			fileVaultContractRouter(t, nil, false).ServeHTTP(response, operation.request(false))
			check(t, operation, response, http.StatusUnauthorized, "unauthorized")
		})
		t.Run(operation.name+"/rejected request", func(t *testing.T) {
			request := operation.request(true)
			request.Header.Del("Sec-Fetch-Site")
			response := httptest.NewRecorder()
			fileVaultContractRouter(t, nil, true).ServeHTTP(response, request)
			check(t, operation, response, http.StatusBadRequest, "invalid-request")
		})
	}
	for _, index := range []int{4, 5} {
		operation := fileVaultContractOperations()[index]
		t.Run(operation.name+"/dependency failure", func(t *testing.T) {
			response := httptest.NewRecorder()
			fileVaultContractRouter(t, nil, true).ServeHTTP(response, operation.request(true))
			check(t, operation, response, http.StatusServiceUnavailable, "unavailable")
		})
	}
}

// The competing-profile identifier is published beside the conflict, on the
// save route only, and only as a string.
func TestMDMFileVaultEditorConflictContractPinsCompetingIdentifier(t *testing.T) {
	compiled := compilePublishedResponseSchema(t, http.MethodPost, "/api/v1/mdm/profile-editors/filevault", "409", true)
	base := map[string]any{"error": "invalid-state", "cause": "The request conflicts with current state.", "retryable": false, "requestId": "req-1"}
	with := func(key string, value any) map[string]any {
		altered := map[string]any{}
		for name, item := range base {
			altered[name] = item
		}
		altered[key] = value
		return altered
	}
	if err := compiled.Validate(base); err != nil {
		t.Fatalf("ordinary conflict rejected: %v", err)
	}
	if err := compiled.Validate(with("profileIdentifier", "com.example.other")); err != nil {
		t.Fatalf("competing identifier rejected: %v", err)
	}
	for name, altered := range map[string]map[string]any{
		"identifier wrong type": with("profileIdentifier", 7),
		"identifier empty":      with("profileIdentifier", ""),
		"identifier too long":   with("profileIdentifier", strings.Repeat("a", 1025)),
		"unknown property":      with("diagnostic", "internal"),
		"wrong error":           with("error", "invalid-request"),
	} {
		if compiled.Validate(altered) == nil {
			t.Errorf("contract accepted %s", name)
		}
	}
	other := compilePublishedResponseSchema(t, http.MethodGet, "/api/v1/mdm/profile-editors/filevault/{documentId}", "409", true)
	if other.Validate(with("profileIdentifier", "com.example.other")) == nil {
		t.Error("a read route's conflict published the competing identifier")
	}
}
