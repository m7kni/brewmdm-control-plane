package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness/businesslimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/migrationwave"
)

const migrationWaveTestID = "123e4567-e89b-42d3-a456-426614174090"

// migrationWaveStub records the one call a request makes.
type migrationWaveStub struct {
	err  error
	call []any
}

func (stub *migrationWaveStub) List(_ context.Context, _ auth.Session, closed bool, after string) (migrationwave.Page, error) {
	stub.call = []any{"list", closed, after}
	return migrationwave.Page{Waves: []migrationwave.Summary{}}, stub.err
}

func (stub *migrationWaveStub) Read(_ context.Context, _ auth.Session, wave string) (migrationwave.Detail, error) {
	stub.call = []any{"read", wave}
	return migrationwave.Detail{}, stub.err
}

func (stub *migrationWaveStub) Devices(_ context.Context, _ auth.Session, wave string, filter migrationwave.DeviceFilter) (migrationwave.DevicePage, error) {
	stub.call = []any{"devices", wave, filter}
	return migrationwave.DevicePage{Devices: []migrationwave.Device{}}, stub.err
}

func (stub *migrationWaveStub) AppleDevices(_ context.Context, _ auth.Session, search, after string) (migrationwave.AppleDevicePage, error) {
	stub.call = []any{"apple", search, after}
	return migrationwave.AppleDevicePage{Devices: []migrationwave.AppleDevice{}}, stub.err
}

func (stub *migrationWaveStub) Create(_ context.Context, _ auth.Session, details migrationwave.Details) (migrationwave.Wave, error) {
	stub.call = []any{"create", details}
	return migrationwave.Wave{}, stub.err
}

func (stub *migrationWaveStub) Update(_ context.Context, _ auth.Session, wave string, revision int64, details migrationwave.Details) (migrationwave.Wave, error) {
	stub.call = []any{"update", wave, revision, details}
	return migrationwave.Wave{}, stub.err
}

func (stub *migrationWaveStub) Close(_ context.Context, _ auth.Session, wave string) (migrationwave.Wave, error) {
	stub.call = []any{"close", wave}
	return migrationwave.Wave{}, stub.err
}

func (stub *migrationWaveStub) AddDevices(_ context.Context, _ auth.Session, wave string, entries []migrationwave.Entry, skipInvalid bool) (migrationwave.AddResult, error) {
	stub.call = []any{"add", wave, entries, skipInvalid}
	return migrationwave.AddResult{}, stub.err
}

func (stub *migrationWaveStub) RemoveDevices(_ context.Context, _ auth.Session, wave string, serials []string) (migrationwave.RemoveResult, error) {
	stub.call = []any{"remove", wave, serials}
	return migrationwave.RemoveResult{}, stub.err
}

func (stub *migrationWaveStub) SubmitActivity(_ context.Context, _ auth.Session, wave string, request migrationwave.ActivityRequest) (migrationwave.ActivityResult, error) {
	stub.call = []any{"activity", wave, request}
	result := migrationwave.ActivityResult{Skipped: []migrationwave.SkippedCount{}}
	switch request.ConfirmedServer {
	case "server-1":
		result.Activity = &migrationwave.Activity{Outcome: applebusiness.ActivitySubmitted}
	case "server-refuses":
		result.Activity = &migrationwave.Activity{Outcome: applebusiness.ActivityRefused}
	}
	return result, stub.err
}

func migrationWaveTestSend(t *testing.T, stub *migrationWaveStub, method, target, contentType, body string, alter func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	if err := MountMigrationWaveRoutes(router, &MigrationWaveRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Service: stub, ExpectedOrigin: "https://control.example.test"}); err != nil {
		t.Fatal(err)
	}
	var request *http.Request
	if method == http.MethodGet {
		request = httptest.NewRequest(method, target, nil)
		addOwnerWaveTwoCredentials(request)
	} else {
		request = httptest.NewRequest(method, target, strings.NewReader(body))
		addDeviceGroupRuleCredentials(request)
		request.Header.Set("Content-Type", contentType)
	}
	if alter != nil {
		alter(request)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestMigrationWaveRoutesReachTheService(t *testing.T) {
	t.Parallel()
	const wave = migrationWavesPath + "/" + migrationWaveTestID
	const jsonType = "application/json"
	note, deadline := "Finance", time.Date(2026, 9, 1, 9, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name, method, target, contentType, body string
		status                                  int
		call                                    []any
	}{
		{"list", "GET", migrationWavesPath, "", "", 200, []any{"list", false, ""}},
		{"list closed", "GET", migrationWavesPath + "?closed=true&cursor=" + migrationWaveTestID, "", "", 200, []any{"list", true, migrationWaveTestID}},
		{"list with another parameter", "GET", migrationWavesPath + "?state=moved", "", "", 400, nil},
		{"read", "GET", wave, "", "", 200, []any{"read", migrationWaveTestID}},
		{"devices", "GET", wave + "/devices?state=failed&reason=deadline-passed&cursor=SYN1", "", "", 200, []any{"devices", migrationWaveTestID, migrationwave.DeviceFilter{State: "failed", Reason: "deadline-passed", After: "SYN1"}}},
		{"devices with a repeated filter", "GET", wave + "/devices?state=failed&state=moved", "", "", 400, nil},
		{"Apple Business devices", "GET", migrationWavesPath + "/apple-business-devices?search=syn&cursor=SYN1", "", "", 200, []any{"apple", "syn", "SYN1"}},
		{"Apple Business devices of a wave", "GET", migrationWavesPath + "/apple-business-devices?waveId=" + migrationWaveTestID, "", "", 400, nil},
		{"create", "POST", migrationWavesPath, jsonType, `{"name":"Pilot"}`, 201, []any{"create", migrationwave.Details{Name: "Pilot"}}},
		{"create without a name", "POST", migrationWavesPath, jsonType, `{"note":null}`, 400, nil},
		{"create with another member", "POST", migrationWavesPath, jsonType, `{"name":"Pilot","owner":"someone"}`, 400, nil},
		{"create with a date only", "POST", migrationWavesPath, jsonType, `{"name":"Pilot","plannedDeadline":"2026-09-01"}`, 400, nil},
		{"update", "PUT", wave, jsonType, `{"name":"Pilot","note":"Finance","plannedDeadline":"2026-09-01T09:00:00Z","expectedRevision":3}`, 200, []any{"update", migrationWaveTestID, int64(3), migrationwave.Details{Name: "Pilot", Note: &note, PlannedDeadline: &deadline}}},
		{"update without the note", "PUT", wave, jsonType, `{"name":"Pilot","plannedDeadline":null,"expectedRevision":3}`, 400, nil},
		{"update at revision zero", "PUT", wave, jsonType, `{"name":"Pilot","note":null,"plannedDeadline":null,"expectedRevision":0}`, 400, nil},
		{"close", "POST", wave + "/close", jsonType, `{}`, 200, []any{"close", migrationWaveTestID}},
		{"add as JSON", "POST", wave + "/devices", jsonType, `{"devices":[{"serialNumber":"SYN1","note":"Desk"},{"serialNumber":"SYN2","note":null}],"skipInvalid":true}`, 200, []any{"add", migrationWaveTestID, []migrationwave.Entry{{Line: 1, SerialNumber: "SYN1", Note: "Desk"}, {Line: 2, SerialNumber: "SYN2"}}, true}},
		{"add as text", "POST", wave + "/devices?skipInvalid=true", "text/csv", "serial_number,note\nSYN1,Desk\n", 200, []any{"add", migrationWaveTestID, []migrationwave.Entry{{Line: 2, SerialNumber: "SYN1", Note: "Desk"}}, true}},
		{"add as text in full", "POST", wave + "/devices", "text/plain; charset=utf-8", "SYN1", 200, []any{"add", migrationWaveTestID, []migrationwave.Entry{{Line: 1, SerialNumber: "SYN1"}}, false}},
		{"add as another type", "POST", wave + "/devices", "application/xml", "SYN1", 400, nil},
		{"add too much text", "POST", wave + "/devices", "text/plain", strings.Repeat("SYN1\n", 60000), 413, nil},
		{"schedule", "POST", wave + "/apple-business-activities", jsonType, `{"type":"schedule","deadline":"2026-09-01T09:00:00Z","confirmedServerId":"server-1","expectedRevision":3}`, 202, []any{"activity", migrationWaveTestID, migrationwave.ActivityRequest{Type: "schedule", Deadline: &deadline, ConfirmedServer: "server-1", ExpectedRevision: 3}}},
		{"cancel, refused by Apple", "POST", wave + "/apple-business-activities", jsonType, `{"type":"cancel","deadline":null,"confirmedServerId":"server-refuses","expectedRevision":3}`, 200, []any{"activity", migrationWaveTestID, migrationwave.ActivityRequest{Type: "cancel", ConfirmedServer: "server-refuses", ExpectedRevision: 3}}},
		{"cancel with nothing to ask", "POST", wave + "/apple-business-activities", jsonType, `{"type":"cancel","confirmedServerId":"server-idle","expectedRevision":3}`, 200, []any{"activity", migrationWaveTestID, migrationwave.ActivityRequest{Type: "cancel", ConfirmedServer: "server-idle", ExpectedRevision: 3}}},
		{"schedule without the service", "POST", wave + "/apple-business-activities", jsonType, `{"type":"schedule","deadline":"2026-09-01T09:00:00Z","expectedRevision":3}`, 400, nil},
		{"schedule for a date only", "POST", wave + "/apple-business-activities", jsonType, `{"type":"schedule","deadline":"2026-09-01","confirmedServerId":"server-1","expectedRevision":3}`, 400, nil},
		{"schedule naming devices", "POST", wave + "/apple-business-activities", jsonType, `{"type":"cancel","confirmedServerId":"server-1","expectedRevision":3,"serialNumbers":["SYN1"]}`, 400, nil},
		{"remove", "POST", wave + "/devices/remove", jsonType, `{"serialNumbers":["SYN1"]}`, 200, []any{"remove", migrationWaveTestID, []string{"SYN1"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			stub := &migrationWaveStub{}
			response := migrationWaveTestSend(t, stub, test.method, test.target, test.contentType, test.body, nil)
			if response.Code != test.status || !reflect.DeepEqual(stub.call, test.call) {
				t.Fatalf("status %d %s with call %#v, want %d with %#v", response.Code, response.Body, stub.call, test.status, test.call)
			}
		})
	}
}

// A text import is a simple request a page elsewhere could send, so it must
// carry the same proof of origin and CSRF token as a JSON one.
func TestMigrationWaveTextImportNeedsTheBrowserBoundary(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		alter  func(*http.Request)
		status int
	}{
		"foreign origin":  {func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, 400},
		"cross-site":      {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 400},
		"no CSRF token":   {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 401},
		"no session":      {func(r *http.Request) { r.Header.Del("Cookie") }, 401},
		"encoded content": {func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 400},
	} {
		stub := &migrationWaveStub{}
		response := migrationWaveTestSend(t, stub, http.MethodPost, migrationWavesPath+"/"+migrationWaveTestID+"/devices", "text/csv", "SYN1", test.alter)
		if response.Code != test.status || stub.call != nil {
			t.Errorf("%s: status %d with call %v, want %d and none", name, response.Code, stub.call, test.status)
		}
	}
}

func TestMigrationWaveRefusalsHaveTheirOwnCodes(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		err    error
		status int
		code   string
	}{
		{migrationwave.ErrForbidden, 403, ""},
		{migrationwave.ErrNotFound, 404, ""},
		{migrationwave.ErrInvalid, 400, ""},
		{migrationwave.ErrNameTaken, 409, "migration-wave-name-taken"},
		{migrationwave.ErrChanged, 409, "migration-wave-changed"},
		{migrationwave.ErrClosed, 409, "migration-wave-closed"},
		{migrationwave.ErrTooManyWaves, 409, "too-many-open-migration-waves"},
		{migrationwave.ErrTooManyDevices, 409, "too-many-migration-wave-devices"},
		{migrationwave.ErrNotConnected, 409, "apple-business-not-connected"},
		{migrationwave.ErrDestinationChanged, 409, "apple-business-service-changed"},
		{migrationwave.ErrDeadline, 409, "migration-deadline-out-of-bounds"},
		{migrationwave.ErrNotReady, 409, "migration-wave-not-ready"},
		{errors.Join(migrationwave.ErrUnavailable, errors.New("synthetic database detail")), 503, ""},
	} {
		response := migrationWaveTestSend(t, &migrationWaveStub{err: test.err}, http.MethodPost, migrationWavesPath, "application/json", `{"name":"Pilot"}`, nil)
		if response.Code != test.status || !strings.Contains(response.Body.String(), test.code) || strings.Contains(response.Body.String(), "synthetic") {
			t.Errorf("%v = %d %s, want %d %s", test.err, response.Code, response.Body, test.status, test.code)
		}
		if errors.Is(test.err, migrationwave.ErrDeadline) {
			limits, err := adminapi.MigrationWaveLimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			bounds := fmt.Sprintf("at least %d hours and at most %d days", limits.ScheduleMinimumLeadHours, businesslimits.Current().MigrationDeadlineMaxDays)
			if !strings.Contains(response.Body.String(), bounds) {
				t.Errorf("deadline refusal %s does not state %q", response.Body, bounds)
			}
		}
	}
}

func TestMigrationWaveOpenAPIPublishesTheClosedReasons(t *testing.T) {
	t.Parallel()
	document := completeOpenAPIDocumentForTest()
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	reasons := schemas["MigrationWaveReasonV1"].(map[string]any)["enum"].([]string)
	want := []string{
		"several-enrolments", "managed-migration", "automated-enrolment", "enrolled-by-hand", "apple-reported-failure", "enrolment-refused",
		"apple-refused-request", "apple-request-unconfirmed", "profile-assignment-failed", "deadline-passed", "apple-state-unknown", "not-in-apple-business",
		"migrating", "scheduled", "no-enrolment-profile", "assigned-awaiting-enrolment", "not-eligible-for-managed-migration", "not-scheduled",
	}
	if !reflect.DeepEqual(reasons, want) {
		t.Fatalf("reasons = %q, want %q", reasons, want)
	}
	paths := document["paths"].(map[string]any)
	for path, methods := range map[string][]string{
		migrationWavesPath: {"get", "post"}, migrationWaveAppleDevicesPath: {"get"}, migrationWavePath: {"get", "put"}, migrationWaveClosePath: {"post"},
		migrationWaveDevicesPath: {"get", "post"}, migrationWaveDevicesRemovePath: {"post"}, migrationWaveActivitiesPath: {"post"},
	} {
		for _, method := range methods {
			if _, ok := paths[path].(map[string]any)[method]; !ok {
				t.Errorf("OpenAPI omits %s %s", method, path)
			}
		}
	}
}
