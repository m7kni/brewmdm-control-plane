package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
)

const libraryGroupUnit = "abf603d3-3d1c-4902-aa11-e07852d95653"
const libraryGroupA = "33333333-3333-4333-8333-333333333333"

func libraryGroupSessions() ownerEnrollmentSessionAuthorizerFunc {
	return func(_ context.Context, _, _ []byte, scope authz.SessionScope) (auth.Session, error) {
		if scope != auth.GeneralSession {
			return auth.Session{}, auth.ErrSessionUnavailable
		}
		return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
	}
}

func libraryGroupWrite(method, target, body string) *http.Request {
	request := mdmDeviceRouteRequestWithBody(method, target, body)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", appsCatalogueTestOrigin)
	return request
}

type fakeAppsAssignments struct {
	read   appsbooks.AssignmentRead
	err    error
	edits  [][]string
	reads  int
	lastID [3]string
}

func (f *fakeAppsAssignments) ReadAssignmentView(context.Context, auth.Session, bool) (appsbooks.AssignmentRead, error) {
	f.reads++
	return f.read, f.err
}

func (f *fakeAppsAssignments) ReadAssignmentDevicePage(context.Context, auth.Session, uuid.UUID, appsbooks.Asset, uuid.UUID, *uuid.UUID) (appsbooks.AssignmentDeviceRead, error) {
	return appsbooks.AssignmentDeviceRead{}, appsbooks.ErrAssignmentUnavailable
}

func (f *fakeAppsAssignments) ReadDeviceInstalls(context.Context, auth.Session, uuid.UUID) (appsbooks.DeviceInstallRead, error) {
	return appsbooks.DeviceInstallRead{}, appsbooks.ErrAssignmentUnavailable
}

func (f *fakeAppsAssignments) ReplaceInstallAssignment(_ context.Context, _ auth.Session, unit, adam, pricing string, groups []string, _ *bool, _ string, _, _ []string, _ map[string]string, _ ...appsbooks.GroupConfiguration) error {
	f.lastID = [3]string{unit, adam, pricing}
	f.edits = append(f.edits, groups)
	return f.err
}

func (f *fakeAppsAssignments) EditDeviceAssignment(context.Context, auth.Session, uuid.UUID, appsbooks.Asset, uuid.UUID, appsbooks.DeviceAssignmentEdit) (appsbooks.DeviceAssignmentResult, error) {
	return appsbooks.DeviceAssignmentResult{}, f.err
}

func appsAssignmentRouter(t *testing.T, fake *fakeAppsAssignments) chi.Router {
	t.Helper()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAppsCatalogueRoutes(router, AppsCatalogueRoutesConfig{
		Sessions: libraryGroupSessions(), ExpectedOrigin: appsCatalogueTestOrigin, Limits: limits,
		Service:     appsCatalogueServiceFunc(appsCatalogueMissingRead),
		Assignments: fake,
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

func TestAppsAssignmentReadCarriesGroupsAndCounts(t *testing.T) {
	t.Parallel()
	fake := &fakeAppsAssignments{read: appsbooks.AssignmentRead{AsOf: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC), Items: []appsbooks.AssetAssignment{{
		UnitID: libraryGroupUnit, AdamID: "123", PricingParam: "STDQ",
		Groups: []appsbooks.AssignedGroup{{GroupID: libraryGroupA, InstallMode: "required", AssignedAt: time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)}},
		Counts: appsbooks.AssetCounts{Deployed: 3, Pending: 2, Failed: 1},
	}}}}
	router := appsAssignmentRouter(t, fake)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, appsCataloguePath+"/assignments"))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d headers=%v body=%s", response.Code, response.Header(), response.Body)
	}
	var wire struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &wire); err != nil || len(wire.Items) != 1 {
		t.Fatalf("body=%s err=%v", response.Body, err)
	}
	if got := wire.Items[0]["counts"]; !reflect.DeepEqual(got, map[string]any{"deployed": 3.0, "pending": 2.0, "failed": 1.0}) {
		t.Fatalf("counts on the wire = %v", got)
	}
	for name, edit := range map[string]func(*http.Request){
		"content-type": func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		"query":        func(r *http.Request) { r.URL.RawQuery = "x=1" },
		"cross-site":   func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
	} {
		request := mdmDeviceRouteRequest(http.MethodGet, appsCataloguePath+"/assignments")
		edit(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("%s: status=%d", name, response.Code)
		}
	}
}

func TestAppsAssignmentEditRouteContract(t *testing.T) {
	t.Parallel()
	valid := `{"unitId":"` + libraryGroupUnit + `","adamId":"123","pricingParam":"STDQ","groupIds":["` + libraryGroupA + `"]}`
	cases := map[string]struct {
		body   string
		edit   func(*http.Request)
		err    error
		status int
		edited bool
	}{
		"valid":            {valid, nil, nil, http.StatusNoContent, true},
		"optional":         {strings.Replace(valid, `"groupIds"`, `"installMode":"optional","groupIds"`, 1), nil, nil, http.StatusNoContent, true},
		"wrong-case":       {strings.Replace(valid, `"groupIds"`, `"installMode":"Optional","groupIds"`, 1), nil, nil, http.StatusBadRequest, false},
		"withdraw":         {strings.Replace(valid, `"`+libraryGroupA+`"`, "", 1), nil, nil, http.StatusNoContent, true},
		"unknown-field":    {strings.Replace(valid, `"groupIds"`, `"extra":1,"groupIds"`, 1), nil, nil, http.StatusBadRequest, false},
		"missing-groupIds": {`{"unitId":"` + libraryGroupUnit + `","adamId":"123","pricingParam":"STDQ"}`, nil, nil, http.StatusBadRequest, false},
		"null-groupIds":    {strings.Replace(valid, `["`+libraryGroupA+`"]`, "null", 1), nil, nil, http.StatusBadRequest, false},
		"group-not-uuid":   {strings.Replace(valid, libraryGroupA, "nope", 1), nil, nil, http.StatusBadRequest, false},
		"unit-not-uuid":    {strings.Replace(valid, libraryGroupUnit, "nope", 1), nil, nil, http.StatusBadRequest, false},
		"no-content-type":  {valid, func(r *http.Request) { r.Header.Del("Content-Type") }, nil, http.StatusBadRequest, false},
		"query":            {valid, func(r *http.Request) { r.URL.RawQuery = "x=1" }, nil, http.StatusBadRequest, false},
		"idempotency-key":  {valid, func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("k", 16)) }, nil, http.StatusBadRequest, false},
		"foreign-origin":   {valid, func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, nil, http.StatusBadRequest, false},
		"missing-csrf":     {valid, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, nil, http.StatusUnauthorized, false},
		"forbidden":        {valid, nil, appsbooks.ErrAssignmentForbidden, http.StatusForbidden, true},
		"not-found":        {valid, nil, appsbooks.ErrAssignmentNotFound, http.StatusNotFound, true},
		"invalid":          {valid, nil, appsbooks.ErrInvalid, http.StatusBadRequest, true},
		"unavailable":      {valid, nil, context.DeadlineExceeded, http.StatusServiceUnavailable, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeAppsAssignments{err: c.err}
			router := appsAssignmentRouter(t, fake)
			request := libraryGroupWrite(http.MethodPut, appsCataloguePath+"/assignments", c.body)
			if c.edit != nil {
				c.edit(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != c.status {
				t.Fatalf("status=%d want %d body=%s", response.Code, c.status, response.Body)
			}
			if (len(fake.edits) == 1) != c.edited {
				t.Fatalf("service edits=%d, want edited=%v", len(fake.edits), c.edited)
			}
			if name == "valid" && (fake.lastID != [3]string{libraryGroupUnit, "123", "STDQ"} || !reflect.DeepEqual(fake.edits[0], []string{libraryGroupA})) {
				t.Fatalf("service received %v %v", fake.lastID, fake.edits)
			}
			if name == "withdraw" && len(fake.edits[0]) != 0 {
				t.Fatalf("withdraw sent groups %v", fake.edits[0])
			}
		})
	}
}

// A refusal by the installation-wide row cap names the cap and its size.
func TestAppsAssignmentEditCapRefusalNamesTheCap(t *testing.T) {
	t.Parallel()
	valid := `{"unitId":"` + libraryGroupUnit + `","adamId":"123","pricingParam":"STDQ","groupIds":["` + libraryGroupA + `"]}`
	limits, err := adminapi.LibraryAssignmentLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	router := appsAssignmentRouter(t, &fakeAppsAssignments{err: appsbooks.ErrAssignmentCapReached})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, libraryGroupWrite(http.MethodPut, appsCataloguePath+"/assignments", valid))
	if response.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	var wire map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &wire); err != nil {
		t.Fatal(err)
	}
	cause, _ := wire["cause"].(string)
	if wire["error"] != "invalid-state" || !strings.Contains(cause, strconv.Itoa(limits.AssignmentRows)) || !strings.Contains(cause, "limit") {
		t.Fatalf("cap refusal = %v", wire)
	}
}

func TestAppsAssignmentRoutesAreAbsentWithoutTheService(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAppsCatalogueRoutes(router, AppsCatalogueRoutesConfig{Sessions: libraryGroupSessions(), ExpectedOrigin: appsCatalogueTestOrigin, Limits: limits, Service: appsCatalogueServiceFunc(appsCatalogueMissingRead)}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, appsCataloguePath+"/assignments"))
	if response.Code != http.StatusNotFound {
		t.Fatalf("status=%d", response.Code)
	}
}

type fakeVettedService struct {
	err    error
	checks string
	groups []string
}

func (f *fakeVettedService) List(context.Context, auth.Session) ([]vettedcommand.Check, error) {
	return nil, nil
}
func (f *fakeVettedService) Save(context.Context, auth.Session, vettedcommand.SaveInput) (vettedcommand.Check, error) {
	return vettedcommand.Check{}, nil
}
func (f *fakeVettedService) Start(context.Context, auth.Session, string) (vettedcommand.Run, error) {
	return vettedcommand.Run{}, nil
}
func (f *fakeVettedService) AssociateSchedule(context.Context, auth.Session, string, string) error {
	return nil
}
func (f *fakeVettedService) SetGroups(_ context.Context, _ auth.Session, check string, groups []string) ([]vettedcommand.GroupTarget, error) {
	f.checks, f.groups = check, groups
	if f.err != nil {
		return nil, f.err
	}
	out := []vettedcommand.GroupTarget{}
	for _, group := range groups {
		out = append(out, vettedcommand.GroupTarget{GroupID: group, Revision: 4})
	}
	return out, nil
}

func TestVettedCommandGroupEditRouteContract(t *testing.T) {
	t.Parallel()
	check := "44444444-4444-4444-8444-444444444444"
	valid := `{"groupIds":["` + libraryGroupA + `"]}`
	cases := map[string]struct {
		body   string
		path   string
		edit   func(*http.Request)
		err    error
		status int
		called bool
	}{
		"valid":           {valid, check, nil, nil, http.StatusOK, true},
		"withdraw":        {`{"groupIds":[]}`, check, nil, nil, http.StatusOK, true},
		"unknown-field":   {`{"groupIds":[],"x":1}`, check, nil, nil, http.StatusBadRequest, false},
		"missing":         {`{}`, check, nil, nil, http.StatusBadRequest, false},
		"null":            {`{"groupIds":null}`, check, nil, nil, http.StatusBadRequest, false},
		"two-documents":   {valid + valid, check, nil, nil, http.StatusBadRequest, false},
		"group-not-uuid":  {`{"groupIds":["nope"]}`, check, nil, nil, http.StatusBadRequest, false},
		"check-not-uuid":  {valid, "nope", nil, nil, http.StatusBadRequest, false},
		"no-content-type": {valid, check, func(r *http.Request) { r.Header.Del("Content-Type") }, nil, http.StatusBadRequest, false},
		"idempotency-key": {valid, check, func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("k", 16)) }, nil, http.StatusBadRequest, false},
		"missing-csrf":    {valid, check, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, nil, http.StatusUnauthorized, false},
		"forbidden":       {valid, check, nil, vettedcommand.ErrForbidden, http.StatusForbidden, true},
		"not-found":       {valid, check, nil, vettedcommand.ErrNotFound, http.StatusForbidden, true},
		"invalid":         {valid, check, nil, vettedcommand.ErrInvalid, http.StatusBadRequest, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeVettedService{err: c.err}
			router := chi.NewRouter()
			if err := MountVettedCommandRoutes(router, &VettedCommandRoutesConfig{Sessions: libraryGroupSessions(), Service: fake, ExpectedOrigin: appsCatalogueTestOrigin, RequestBytes: 4096}); err != nil {
				t.Fatal(err)
			}
			request := libraryGroupWrite(http.MethodPut, "/api/v1/vetted-commands/"+c.path+"/groups", c.body)
			if c.edit != nil {
				c.edit(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != c.status {
				t.Fatalf("status=%d want %d body=%s", response.Code, c.status, response.Body)
			}
			if (fake.checks != "") != c.called {
				t.Fatalf("service called=%v, want %v", fake.checks != "", c.called)
			}
			if name == "valid" {
				var wire struct {
					Groups []map[string]any `json:"groups"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &wire); err != nil || len(wire.Groups) != 1 || wire.Groups[0]["groupId"] != libraryGroupA || wire.Groups[0]["revision"] != 4.0 {
					t.Fatalf("body=%s err=%v", response.Body, err)
				}
			}
		})
	}
}

func TestAssignmentOpenAPIBoundsEqualTheLimitsManifest(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LibraryAssignmentLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}}}
	addAppsAssignmentOpenAPI(document)
	addVettedCommandOpenAPI(document, nil)
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Paths      map[string]map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					MaxItems  int `json:"maxItems"`
					MaxLength int `json:"maxLength"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if got := wire.Components.Schemas["AppsAssignmentRequest"].Properties["groupIds"].MaxItems; got != limits.GroupsPerAsset {
		t.Fatalf("apps request maxItems = %d, manifest %d", got, limits.GroupsPerAsset)
	}
	for _, name := range []string{"AppsAssignmentRequest", "AppsDirectAssignmentRequest"} {
		properties := wire.Components.Schemas[name].Properties
		if properties["adamId"].MaxLength != limits.AdamIDBytes || properties["pricingParam"].MaxLength != limits.PricingParamBytes {
			t.Fatalf("%s key lengths = %d, %d; manifest %d, %d", name, properties["adamId"].MaxLength, properties["pricingParam"].MaxLength, limits.AdamIDBytes, limits.PricingParamBytes)
		}
	}
	if got := wire.Components.Schemas["AppsAssignmentRead"].Properties["items"].MaxItems; got != 0 {
		t.Fatalf("unexpected bound on the read list: %d", got)
	}
	var body struct {
		Content map[string]struct {
			Schema struct {
				Properties map[string]struct {
					MaxItems int `json:"maxItems"`
				} `json:"properties"`
			} `json:"schema"`
		} `json:"content"`
	}
	if err := json.Unmarshal(wire.Paths["/api/v1/vetted-commands/{checkId}/groups"]["put"]["requestBody"], &body); err != nil {
		t.Fatal(err)
	}
	if got := body.Content["application/json"].Schema.Properties["groupIds"].MaxItems; got != limits.SavedCheckGroups {
		t.Fatalf("saved check request maxItems = %d, manifest %d", got, limits.SavedCheckGroups)
	}
}
