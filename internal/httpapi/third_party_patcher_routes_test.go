package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

type thirdPartyPatcherStub struct {
	calls     []string
	settings  thirdpartypatcher.Settings
	expected  int64
	previewed thirdpartypatcher.ProfileDigests
	err       error
}

func (stub *thirdPartyPatcherStub) Assignments(context.Context, auth.Session) (thirdpartypatcher.AssignmentSnapshot, error) {
	return thirdpartypatcher.AssignmentSnapshot{}, stub.err
}

func (stub *thirdPartyPatcherStub) DeviceStatus(context.Context, auth.Session, string) (thirdpartypatcher.DeviceStatus, error) {
	return thirdpartypatcher.DeviceStatus{}, stub.err
}

func (stub *thirdPartyPatcherStub) ChangeAssignment(context.Context, auth.Session, thirdpartypatcher.AssignmentChange) (string, error) {
	return "", stub.err
}

func (stub *thirdPartyPatcherStub) View(context.Context, auth.Session) (thirdpartypatcher.View, error) {
	stub.calls = append(stub.calls, "view")
	return thirdpartypatcher.View{}, stub.err
}

func (stub *thirdPartyPatcherStub) Revision(context.Context, auth.Session, int64) (thirdpartypatcher.Revision, error) {
	stub.calls = append(stub.calls, "revision")
	return thirdpartypatcher.Revision{}, stub.err
}

func (stub *thirdPartyPatcherStub) Preview(_ context.Context, _ auth.Session, _ string, settings thirdpartypatcher.Settings) (thirdpartypatcher.Preview, error) {
	stub.calls, stub.settings = append(stub.calls, "preview"), settings
	return thirdpartypatcher.Preview{}, stub.err
}

func (stub *thirdPartyPatcherStub) PreviewAppAutoPatch(context.Context, auth.Session, thirdpartypatcher.AppAutoPatchPreviewInput) (thirdpartypatcher.AppAutoPatchPreview, error) {
	return thirdpartypatcher.AppAutoPatchPreview{}, stub.err
}

func (stub *thirdPartyPatcherStub) Save(_ context.Context, _ auth.Session, _ string, settings thirdpartypatcher.Settings, expected int64) (thirdpartypatcher.Revision, error) {
	stub.calls, stub.settings, stub.expected = append(stub.calls, "save"), settings, expected
	return thirdpartypatcher.Revision{}, stub.err
}

func (stub *thirdPartyPatcherStub) Publish(_ context.Context, _ auth.Session, _, expected int64, previewed thirdpartypatcher.ProfileDigests) (thirdpartypatcher.Publication, error) {
	stub.calls, stub.expected, stub.previewed = append(stub.calls, "publish"), expected, previewed
	return thirdpartypatcher.Publication{}, stub.err
}

func serveThirdPartyPatcher(t *testing.T, stub *thirdPartyPatcherStub, method, path, body string, change func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	limits, err := thirdpartypatcher.LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountThirdPartyPatcherRoutes(router, ThirdPartyPatcherRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: "general"}},
		Service:  stub, Limits: limits, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, "/api/v1/settings/third-party-patcher"+path, strings.NewReader(body))
	if method == http.MethodGet {
		request = httptest.NewRequest(method, "/api/v1/settings/third-party-patcher"+path, nil)
	}
	addOwnerWaveTwoCredentials(request)
	if method == http.MethodPost {
		request.Header.Set("Origin", "https://control.example.test")
		request.Header.Set("Content-Type", "application/json")
	}
	if change != nil {
		change(request)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

const thirdPartyPatcherSettings = `{"preset":"patch-selected-titles","openWork":"preserve","titles":[],"values":{"ScanIntervalDays":30},"notifierProfile":true,"availableSoftwareAccess":false}`

// thirdPartyPatcherPublish is a publication of revision 2 with the digests of the
// preview its caller read.
var thirdPartyPatcherPublish = `{"revision":2,"expectedPublication":7,"preferencesSha256":"` + strings.Repeat("a", 64) + `","notificationsSha256":"` + strings.Repeat("b", 64) + `","accessSha256":""}`

func TestThirdPartyPatcherRoutesPassTypedRequestsToTheService(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		method, path, body, call string
		status                   int
		expected                 int64
	}{
		{http.MethodGet, "", "", "view", http.StatusOK, 0},
		{http.MethodGet, "/revisions/3", "", "revision", http.StatusOK, 0},
		{http.MethodPost, "/preview", `{"release":"1.5.5","settings":` + thirdPartyPatcherSettings + `}`, "preview", http.StatusOK, 0},
		{http.MethodPost, "/revisions", `{"release":"1.5.5","settings":` + thirdPartyPatcherSettings + `,"expectedRevision":4}`, "save", http.StatusCreated, 4},
		{http.MethodPost, "/publications", thirdPartyPatcherPublish, "publish", http.StatusCreated, 7},
	} {
		stub := &thirdPartyPatcherStub{}
		response := serveThirdPartyPatcher(t, stub, tc.method, tc.path, tc.body, nil)
		if response.Code != tc.status || len(stub.calls) != 1 || stub.calls[0] != tc.call || stub.expected != tc.expected || response.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s = %d %v %d: %s", tc.method, tc.path, response.Code, stub.calls, stub.expected, response.Body.String())
		}
		if strings.Contains(tc.body, "settings") && stub.settings.Values["ScanIntervalDays"] != int64(30) {
			t.Errorf("%s settings = %v", tc.path, stub.settings)
		}
		if want := (thirdpartypatcher.ProfileDigests{Preferences: strings.Repeat("a", 64), Notifications: strings.Repeat("b", 64)}); tc.call == "publish" && stub.previewed != want {
			t.Errorf("previewed digests = %+v", stub.previewed)
		}
	}
}

func TestThirdPartyPatcherRoutesRefuseMalformedRequestsBeforeTheService(t *testing.T) {
	t.Parallel()
	save := `{"release":"1.5.5","settings":` + thirdPartyPatcherSettings + `,"expectedRevision":0}`
	for name, tc := range map[string]struct {
		method, path, body string
		change             func(*http.Request)
		status             int
	}{
		"another origin":                  {http.MethodPost, "/revisions", save, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.test") }, http.StatusBadRequest},
		"an idempotency key":              {http.MethodPost, "/revisions", save, func(r *http.Request) { r.Header.Set("Idempotency-Key", "0123456789abcdef") }, http.StatusBadRequest},
		"an unknown member":               {http.MethodPost, "/revisions", strings.Replace(save, "{", `{"extra":1,`, 1), nil, http.StatusBadRequest},
		"a fraction":                      {http.MethodPost, "/revisions", strings.Replace(save, ":30}", ":30.5}", 1), nil, http.StatusBadRequest},
		"no expected revision":            {http.MethodPost, "/revisions", strings.Replace(save, `,"expectedRevision":0`, "", 1), nil, http.StatusBadRequest},
		"a negative revision":             {http.MethodPost, "/revisions", strings.Replace(save, `"expectedRevision":0`, `"expectedRevision":-1`, 1), nil, http.StatusBadRequest},
		"trailing content":                {http.MethodPost, "/revisions", save + "{}", nil, http.StatusBadRequest},
		"an oversized body":               {http.MethodPost, "/revisions", strings.Repeat(" ", 1<<20) + save, nil, http.StatusBadRequest},
		"no settings":                     {http.MethodPost, "/preview", `{"release":"1.5.5"}`, nil, http.StatusBadRequest},
		"publish with no revision":        {http.MethodPost, "/publications", strings.Replace(thirdPartyPatcherPublish, `"revision":2,`, "", 1), nil, http.StatusBadRequest},
		"publish with no expectation":     {http.MethodPost, "/publications", strings.Replace(thirdPartyPatcherPublish, `"expectedPublication":7,`, "", 1), nil, http.StatusBadRequest},
		"publish with no preview":         {http.MethodPost, "/publications", `{"revision":2,"expectedPublication":7}`, nil, http.StatusBadRequest},
		"publish with one digest missing": {http.MethodPost, "/publications", strings.Replace(thirdPartyPatcherPublish, `,"accessSha256":""`, "", 1), nil, http.StatusBadRequest},
		"publish with a short digest":     {http.MethodPost, "/publications", strings.Replace(thirdPartyPatcherPublish, strings.Repeat("a", 64), strings.Repeat("a", 63), 1), nil, http.StatusBadRequest},
		"a read with a query":             {http.MethodGet, "", "", func(r *http.Request) { r.URL.RawQuery = "x=1" }, http.StatusBadRequest},
		"a read with a body type":         {http.MethodGet, "", "", func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, http.StatusBadRequest},
		"a revision that is not a number": {http.MethodGet, "/revisions/01", "", nil, http.StatusNotFound},
		"no CSRF token":                   {http.MethodPost, "/publications", thirdPartyPatcherPublish, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized},
	} {
		stub := &thirdPartyPatcherStub{}
		response := serveThirdPartyPatcher(t, stub, tc.method, tc.path, tc.body, tc.change)
		if response.Code != tc.status || len(stub.calls) != 0 {
			t.Errorf("%s = %d, calls %v", name, response.Code, stub.calls)
		}
	}
}

// A read is held to the read shape and a write to the write shape, each only
// to its own: a read carrying a write header, or a write carrying a header the
// write shape refuses, never reaches the service.
func TestThirdPartyPatcherRoutesHoldEachRequestToItsOwnShape(t *testing.T) {
	t.Parallel()
	save := `{"release":"1.5.5","settings":` + thirdPartyPatcherSettings + `,"expectedRevision":0}`
	for name, tc := range map[string]struct {
		method, path, body string
		change             func(*http.Request)
	}{
		"a read with an idempotency key":        {http.MethodGet, "", "", func(r *http.Request) { r.Header.Set("Idempotency-Key", "0123456789abcdef") }},
		"a read with a content encoding":        {http.MethodGet, "", "", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		"a preview with a content encoding":     {http.MethodPost, "/preview", `{"release":"1.5.5","settings":` + thirdPartyPatcherSettings + `}`, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		"a save with a query":                   {http.MethodPost, "/revisions", save, func(r *http.Request) { r.URL.RawQuery = "x=1" }},
		"a publication with a content encoding": {http.MethodPost, "/publications", thirdPartyPatcherPublish, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
	} {
		stub := &thirdPartyPatcherStub{}
		response := serveThirdPartyPatcher(t, stub, tc.method, tc.path, tc.body, tc.change)
		if response.Code != http.StatusBadRequest || len(stub.calls) != 0 {
			t.Errorf("%s = %d, calls %v", name, response.Code, stub.calls)
		}
	}
	// A write is not held to the read shape: it carries a body and a content type.
	stub := &thirdPartyPatcherStub{}
	if response := serveThirdPartyPatcher(t, stub, http.MethodPost, "/revisions", save, nil); response.Code != http.StatusCreated || len(stub.calls) != 1 {
		t.Errorf("a well-formed save = %d, calls %v", response.Code, stub.calls)
	}
}

func TestThirdPartyPatcherRoutesMapRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{thirdpartypatcher.ErrForbidden, http.StatusForbidden, "forbidden"},
		{thirdpartypatcher.ErrNotFound, http.StatusNotFound, "not-found"},
		{thirdpartypatcher.ErrConflict, http.StatusConflict, "invalid-state"},
		{thirdpartypatcher.ErrPreviewChanged, http.StatusConflict, "preview-changed"},
		{thirdpartypatcher.ErrInvalid, http.StatusBadRequest, "invalid-request"},
		{errors.New("boom"), http.StatusServiceUnavailable, "unavailable"},
		{&thirdpartypatcher.IssuesError{Issues: []thirdpartypatcher.Issue{{Code: "unsupported-preference", Severity: thirdpartypatcher.SeverityInvalid, Field: "AppTitle", Message: "m"}}}, http.StatusUnprocessableEntity, "invalid-settings"},
	} {
		response := serveThirdPartyPatcher(t, &thirdPartyPatcherStub{err: tc.err}, http.MethodPost, "/publications", thirdPartyPatcherPublish, nil)
		var body struct {
			Error  string                    `json:"error"`
			Issues []thirdpartypatcher.Issue `json:"issues"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != tc.status || body.Error != tc.code || (tc.status == http.StatusUnprocessableEntity) != (len(body.Issues) == 1) {
			t.Errorf("%v = %d %s", tc.err, response.Code, response.Body.String())
		}
	}
}

// The served view and a preview have exactly the members the document states.
func TestThirdPartyPatcherOpenAPIMatchesTheServedShapes(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}}}
	addThirdPartyPatcherOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for path, method := range map[string]string{"": "get", "/revisions/{revision}": "get", "/preview": "post", "/revisions": "post", "/publications": "post"} {
		item, _ := paths["/api/v1/settings/third-party-patcher"+path].(map[string]any)
		if item[method] == nil {
			t.Errorf("%s %s is not documented", method, path)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	release := thirdpartypatcher.ReleaseView{}
	for name, value := range map[string]any{
		"ThirdPartyPatcherViewV1": thirdpartypatcher.View{}, "ThirdPartyPatcherReleaseV1": release,
		"ThirdPartyPatcherControlV1": thirdpartypatcher.Control{}, "ThirdPartyPatcherSettingsV1": thirdpartypatcher.Settings{},
		"ThirdPartyPatcherTitleV1": thirdpartypatcher.Title{}, "ThirdPartyPatcherIssueV1": thirdpartypatcher.Issue{},
		"ThirdPartyPatcherPreviewV1": thirdpartypatcher.Preview{}, "ThirdPartyPatcherProfileV1": thirdpartypatcher.Profile{},
		"ThirdPartyPatcherRevisionV1": thirdpartypatcher.Revision{}, "ThirdPartyPatcherPublicationV1": thirdpartypatcher.Publication{},
		"AppAutoPatchAssignmentsV1": thirdpartypatcher.AssignmentSnapshot{}, "AppAutoPatchDeviceV1": thirdpartypatcher.DeviceStatus{},
	} {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var served map[string]any
		if err := json.Unmarshal(raw, &served); err != nil {
			t.Fatal(err)
		}
		documented := schemas[name].(map[string]any)["properties"].(map[string]any)
		for member := range served {
			if documented[member] == nil {
				t.Errorf("%s serves %s, which is not documented", name, member)
			}
		}
		for member := range documented {
			if _, found := served[member]; !found {
				t.Errorf("%s documents %s, which is not served", name, member)
			}
		}
	}
	assignmentProperties := schemas["AppAutoPatchAssignmentsV1"].(map[string]any)["properties"].(map[string]any)
	for label, pair := range map[string]struct {
		value      any
		documented map[string]any
	}{
		"AssignmentSummary": {
			value:      thirdpartypatcher.AssignmentSummary{},
			documented: assignmentProperties["assignments"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any),
		},
		"AssignmentMac": {
			value:      thirdpartypatcher.AssignmentMac{},
			documented: assignmentProperties["macs"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any),
		},
	} {
		raw, err := json.Marshal(pair.value)
		if err != nil {
			t.Fatal(err)
		}
		var served map[string]any
		if err := json.Unmarshal(raw, &served); err != nil {
			t.Fatal(err)
		}
		for member := range served {
			if pair.documented[member] == nil {
				t.Errorf("%s serves %s, which is not documented", label, member)
			}
		}
		for member := range pair.documented {
			if _, found := served[member]; !found {
				t.Errorf("%s documents %s, which is not served", label, member)
			}
		}
	}
}
