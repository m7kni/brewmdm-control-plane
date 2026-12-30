package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type deviceGroupRuleServiceStub struct {
	setRule func(groups.SetRuleInput) error
	preview func(groups.PreviewInput) (groups.PreviewResult, error)
}

func TestDeviceGroupRuleOptionsExposeEveryServerSupportedFact(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	mountDeviceGroupRuleTestRoutes(t, router, deviceGroupRuleServiceStub{
		setRule: func(groups.SetRuleInput) error { return nil },
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/device-groups/rule/options", nil)
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || uint64(len(response.Body.Bytes())) > limits.ResponseBytes {
		t.Fatalf("options response=%d bytes=%d productionLimit=%d body=%s", response.Code, response.Body.Len(), limits.ResponseBytes, response.Body.String())
	}
	t.Logf("options response bytes = %d; production response budget = %d", response.Body.Len(), limits.ResponseBytes)
	for _, fact := range []string{"custodian", "asset_tag", "department", "location", "notes"} {
		if !strings.Contains(response.Body.String(), `"fact":"`+fact+`"`) {
			t.Fatalf("options omit the device detail %s: %s", fact, response.Body.String())
		}
	}
	if !strings.Contains(response.Body.String(), `"fact":"os_version"`) ||
		!strings.Contains(response.Body.String(), `"fact":"external_group"`) ||
		!strings.Contains(response.Body.String(), `"operators":["present","absent"]`) {
		t.Fatalf("options response = %s", response.Body.String())
	}
	var body struct{ Options []groups.PredicateOption }
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, option := range body.Options {
		if option.Fact == "device_group" && option.ValueKind == "group" && slices.Equal(option.Operators, []string{"present", "absent"}) {
			return
		}
	}
	t.Fatal("options omit the device-group reference chooser and its membership operators")
}

// The editor reads labels and the posture rule vocabulary from the options
// route; a service that publishes custom attributes adds one fact for each.
func TestDeviceGroupRuleOptionsCarryEditorMetadataPostureRulesAndCustomAttributes(t *testing.T) {
	t.Parallel()
	read := func(service DeviceGroupService) string {
		t.Helper()
		router := chi.NewRouter()
		if err := MountDeviceGroupRuleRoutes(router, DeviceGroupRoutesConfig{
			Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}}, Service: service, ExpectedOrigin: "https://control.example.test",
			IngressBytes: 4096, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100,
		}); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, "/api/v1/device-groups/rule/options", nil)
		addOwnerWaveTwoCredentials(request)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("options response=%d body=%s", response.Code, response.Body.String())
		}
		checkRuleResponseHeaders(t, response)
		return response.Body.String()
	}
	static := read(deviceGroupRuleServiceStub{})
	for _, want := range []string{`"label":"FileVault on"`, `"label":"Enrolment type (supervision)"`, `"fact":"posture_rule"`, `{"value":"storage-encryption","label":"storage-encryption"}`, `"unit":"GB"`} {
		if !strings.Contains(static, want) {
			t.Fatalf("static options lack %s", want)
		}
	}
	var gotRules []groups.PredicateChoice
	published := read(deviceGroupRuleOptionsStub{options: func(_, _ string, rules []groups.PredicateChoice) ([]groups.PredicateOption, error) {
		gotRules = rules
		return append(groups.WithPostureRules(groups.PredicateOptions(), rules), groups.PredicateOption{Fact: groups.CustomAttributeFactPrefix + "0b7c1e2a-3d4f-4a5b-8c6d-7e8f9a0b1c2d", Operators: []string{"present"}, Label: "Department"}), nil
	}})
	if len(gotRules) == 0 || !strings.Contains(published, `"label":"Department"`) {
		t.Fatalf("service options rules=%v body lacks the custom attribute", gotRules)
	}
}

type deviceGroupRuleOptionsStub struct {
	deviceGroupRuleServiceStub
	options func(userID, sessionID string, rules []groups.PredicateChoice) ([]groups.PredicateOption, error)
}

func (stub deviceGroupRuleOptionsStub) RuleOptions(_ context.Context, userID, sessionID string, rules []groups.PredicateChoice) ([]groups.PredicateOption, error) {
	return stub.options(userID, sessionID, rules)
}

func (deviceGroupRuleServiceStub) Create(context.Context, groups.CreateInput) (groups.MutationResult, error) {
	return groups.MutationResult{}, groups.ErrUnavailable
}
func (deviceGroupRuleServiceStub) ReviseAt(context.Context, groups.ReviseInput, uint64) (groups.MutationResult, error) {
	return groups.MutationResult{}, groups.ErrUnavailable
}
func (deviceGroupRuleServiceStub) List(context.Context, groups.ListInput) (groups.Page, error) {
	return groups.Page{}, groups.ErrUnavailable
}
func (deviceGroupRuleServiceStub) Read(context.Context, string, string, string) (groups.MutationResult, error) {
	return groups.MutationResult{}, groups.ErrUnavailable
}
func (deviceGroupRuleServiceStub) ReadRevision(context.Context, string, string, string, uint64) (groups.Revision, error) {
	return groups.Revision{}, groups.ErrUnavailable
}
func (stub deviceGroupRuleServiceStub) SetRule(_ context.Context, input groups.SetRuleInput) error {
	return stub.setRule(input)
}
func (stub deviceGroupRuleServiceStub) Preview(_ context.Context, input groups.PreviewInput) (groups.PreviewResult, error) {
	if stub.preview == nil {
		return groups.PreviewResult{}, groups.ErrUnavailable
	}
	return stub.preview(input)
}

func TestDeviceGroupRulePOSTAcceptsCurrentDeviceFactPredicates(t *testing.T) {
	t.Parallel()
	const groupID = "123e4567-e89b-42d3-a456-426614174099"
	for _, test := range []struct{ fact, value string }{{"os_version", "15.6"}, {"hardware_model", "Mac15,6"}, {"architecture", "arm64"}} {
		t.Run(test.fact, func(t *testing.T) {
			router := chi.NewRouter()
			called := false
			service := deviceGroupRuleServiceStub{setRule: func(input groups.SetRuleInput) error {
				called = input.Rule.Predicate != nil && input.Rule.Predicate.Fact == test.fact && input.Rule.Predicate.Value == test.value
				return nil
			}}
			mountDeviceGroupRuleTestRoutes(t, router, service)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/device-groups/"+groupID+"/rule", strings.NewReader(`{"predicate":{"fact":"`+test.fact+`","op":"equals","value":"`+test.value+`"}}`))
			addDeviceGroupRuleCredentials(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !called || response.Body.String() != "{\"saved\":true}\n" {
				t.Fatalf("response=%d called=%v body=%s", response.Code, called, response.Body.String())
			}
			checkRuleResponseHeaders(t, response)
		})
	}
}

func TestDeviceGroupRulePOSTRejectsUnknownFieldsBeforeService(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	called := false
	mountDeviceGroupRuleTestRoutes(t, router, deviceGroupRuleServiceStub{setRule: func(groups.SetRuleInput) error { called = true; return nil }})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/device-groups/123e4567-e89b-42d3-a456-426614174099/rule", strings.NewReader(`{"predicate":{"fact":"ring","op":"equals","value":"canary","unexpected":true}}`))
	addDeviceGroupRuleCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called {
		t.Fatalf("response=%d called=%v body=%s", response.Code, called, response.Body.String())
	}
}

func TestDeviceGroupRulePreviewUsesSplitRouteWithoutSaving(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	called := false
	mountDeviceGroupRuleTestRoutes(t, router, deviceGroupRuleServiceStub{setRule: func(groups.SetRuleInput) error { return nil }, preview: func(input groups.PreviewInput) (groups.PreviewResult, error) {
		called = input.Rule.Predicate != nil && input.Rule.Predicate.Fact == "ring"
		return groups.PreviewResult{EndpointIDs: []string{"123e4567-e89b-42d3-a456-426614174099"}, Counts: groups.PreviewCounts{Matching: 2, NotMatching: 3, Unknown: 1}}, nil
	}})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/device-groups/rule/preview", strings.NewReader(`{"predicate":{"fact":"ring","op":"equals","value":"canary"}}`))
	addDeviceGroupRuleCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called || response.Body.String() != `{"preview":{"endpointIds":["123e4567-e89b-42d3-a456-426614174099"],"counts":{"matching":2,"notMatching":3,"unknown":1}}}`+"\n" {
		t.Fatalf("response=%d called=%v body=%s", response.Code, called, response.Body.String())
	}
	checkRuleResponseHeaders(t, response)
}

type persistedDeviceGroupRuleStub struct{ deviceGroupRuleServiceStub }

func (persistedDeviceGroupRuleStub) ReadRule(context.Context, string, string, string) (groups.Rule, error) {
	return groups.Rule{Predicate: &groups.Predicate{Fact: "ring", Op: "equals", Value: "canary"}}, nil
}

func (persistedDeviceGroupRuleStub) Evaluate(_ context.Context, input groups.EvaluateInput) (groups.Revision, bool, error) {
	return groups.Revision{GroupID: input.GroupID, Revision: 3}, true, nil
}

func TestDeviceGroupRuleInspectAndEvaluateResponses(t *testing.T) {
	t.Parallel()
	const rulePath = "/api/v1/device-groups/123e4567-e89b-42d3-a456-426614174099/rule"
	router := chi.NewRouter()
	mountDeviceGroupRuleTestRoutes(t, router, persistedDeviceGroupRuleStub{})

	t.Run("inspect", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, rulePath, nil)
		addOwnerWaveTwoCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Body.String() != `{"rule":{"predicate":{"fact":"ring","op":"equals","value":"canary"}}}`+"\n" {
			t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
		}
		checkRuleResponseHeaders(t, response)
	})
	t.Run("evaluate", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodPost, rulePath+"/evaluate", strings.NewReader(`{}`))
		addDeviceGroupRuleCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var body struct {
			Revision struct{ Revision uint64 }
			Changed  bool
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Revision.Revision != 3 || !body.Changed {
			t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
		}
		checkRuleResponseHeaders(t, response)
	})
}

func checkRuleResponseHeaders(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	result := response.Result()
	_ = result.Body.Close()
	if got := result.Header.Values("Cache-Control"); !slices.Equal(got, []string{"no-store"}) {
		t.Errorf("Cache-Control = %q, want [\"no-store\"]", got)
	}
}

func TestDeviceGroupRulePreviewServesUnknownReasons(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	_, credentials := seedReadScopeSession(ctx, t, h, authz.Owner)
	pool := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, fixture := range []struct {
		channel, platform, family, system, version string
		reported                                   bool
		ageDays                                    int32
	}{
		{"preview-fresh", "ios", "iPhone", "iOS", "26.0", true, 0},
		{"preview-missing", "ios", "iPhone", "iOS", "26.0", false, 0},
		{"preview-stale", "ios", "iPhone", "iOS", "26.0", true, 7},
		{"preview-legacy", "macos", "Mac", "macOS", "11.7", true, 0},
	} {
		enrolment := uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,$2,$3,$4,$5)`, fixture.channel, fixture.platform, fixture.family, fixture.system, fixture.version)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','aa',1)`, enrolment, fixture.channel)
		if !fixture.reported {
			continue
		}
		command, queue := uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',decode('01','hex'),clock_timestamp()+interval '1 hour')`, command, uuid.NewString())
		exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, enrolment, command)
		exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged',decode('01','hex'))`, queue, enrolment, command)
		exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation','DeviceInformation/QueryResponses/AvailableDeviceCapacity','0',clock_timestamp()-make_interval(days=>$3))`, enrolment, command, fixture.ageDays)
	}
	preview := requestStoredDeviceGroupRulePreview(ctx, t, h, credentials, `{"not":{"predicate":{"fact":"storage_free_gb","op":"greater_than","value":"10"}}}`)
	wantReasons := previewUnknownReasons{MissingOrInvalid: 1, Stale: 1, Unsupported: 1}
	if got := preview.UnknownReasons; got == nil || *got != wantReasons {
		t.Fatalf("preview unknownReasons=%+v, want %+v", got, wantReasons)
	}
	if preview.Counts != (groups.PreviewCounts{Matching: 1, Unknown: 3}) || preview.EndpointIDs == nil || len(preview.EndpointIDs) != 0 {
		t.Fatalf("preview=%+v, want only the current zero reading to match under negation and no endpoint IDs", preview)
	}
}

func TestDeviceGroupRulePreviewClassifiesStoredCustomAttributes(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	owner, credentials := seedReadScopeSession(ctx, t, h, authz.Owner)
	pool := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}

	definition := uuid.NewString()
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	document, err := json.Marshal(protocol.CustomAttributeDefinitionsV1{
		HashRevision: "brewmdm.custom-attribute-definitions/v1", Revision: 1, IssuedAt: published.Format(time.RFC3339),
		Definitions: []protocol.CustomAttributeDefinitionV1{{DefinitionID: definition, Name: "Test flag", ValueType: "boolean"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO custom_attribute_definition_sets(id,revision,canonical_document,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4)`, uuid.New(), document, owner.UserID, published)
	falseEndpoint := uuid.New()
	collected := published.Add(time.Minute)
	for _, fixture := range []struct {
		id          uuid.UUID
		name, value string
		superseded  bool
	}{
		{falseEndpoint, "Preview false", "false", false},
		{uuid.New(), "Preview true", "true", false},
		{uuid.New(), "Preview uncollected", "", false},
		{uuid.New(), "Preview superseded", "false", true},
	} {
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,created_at,enrollment_approving_owner_user_id) VALUES($1,$2,'test','active','macos','/opt/homebrew',$3,$4)`, fixture.id, fixture.name, published, owner.UserID)
		if fixture.value == "" {
			continue
		}
		exec(`INSERT INTO custom_attribute_values(device_id,definition_id,value_type,value,collected_at,accepted_at) VALUES($1,$2,'boolean',$3::jsonb,$4,clock_timestamp())`, fixture.id, definition, fixture.value, collected)
		latest := collected
		if fixture.superseded {
			// A newer collection omitted this attribute, leaving the old value stored.
			latest = latest.Add(time.Minute)
		}
		exec(`INSERT INTO custom_attribute_reports(device_id,collected_at,accepted_at) VALUES($1,$2,clock_timestamp())`, fixture.id, latest)
	}
	// An agentless device cannot collect a custom attribute, unlike an agent
	// that has not reported one yet.
	const channel = "preview-attribute-agentless"
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'ios','iPhone','iOS','26.0')`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','aa',1)`, uuid.New(), channel)

	preview := requestStoredDeviceGroupRulePreview(ctx, t, h, credentials, `{"not":{"predicate":{"fact":"`+groups.CustomAttributeFactPrefix+definition+`","op":"equals","value":"true"}}}`)
	if want := (groups.PreviewCounts{Matching: 1, NotMatching: 1, Unknown: 3}); preview.Counts != want {
		t.Errorf("preview counts=%+v, want %+v", preview.Counts, want)
	}
	if got, want := preview.UnknownReasons, (previewUnknownReasons{MissingOrInvalid: 1, Stale: 1, Unsupported: 1}); got == nil || *got != want {
		t.Errorf("preview unknownReasons=%+v, want %+v", got, want)
	}
	if got := preview.EndpointIDs; len(got) != 1 || got[0] != falseEndpoint.String() {
		t.Errorf("preview endpointIds=%v, want only the endpoint reporting current false (%s)", got, falseEndpoint)
	}
}

type previewUnknownReasons struct {
	MissingOrInvalid int `json:"missingOrInvalid"`
	Stale            int `json:"stale"`
	Unsupported      int `json:"unsupported"`
}

type storedDeviceGroupRulePreview struct {
	Counts         groups.PreviewCounts   `json:"counts"`
	EndpointIDs    []string               `json:"endpointIds"`
	UnknownReasons *previewUnknownReasons `json:"unknownReasons"`
}

func requestStoredDeviceGroupRulePreview(ctx context.Context, t *testing.T, h *testdb.Harness, credentials auth.SessionCredentials, rule string) storedDeviceGroupRulePreview {
	t.Helper()
	pool := h.ApplicationPool()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	service := groups.NewService(pool, groups.Limits{
		PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes,
		MaximumTargets: limits.PageItems,
	})
	if err := MountDeviceGroupRuleRoutes(router, DeviceGroupRoutesConfig{
		Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: readScopeOrigin,
		IngressBytes: limits.ResponseBytes, ResponseBytes: limits.ResponseBytes,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/device-groups/rule/preview", strings.NewReader(rule)).WithContext(ctx)
	addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", readScopeOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("preview status=%d, want 200", response.Code)
	}
	var result struct {
		Preview storedDeviceGroupRulePreview `json:"preview"`
	}
	decoder := json.NewDecoder(response.Body)
	decoder.DisallowUnknownFields() // Agentless IDs and individual readings must stay off the wire.
	if err := decoder.Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result.Preview
}

func mountDeviceGroupRuleTestRoutes(t *testing.T, router chi.Router, service DeviceGroupService) {
	t.Helper()
	encodedOptions, err := json.Marshal(map[string]any{"options": deviceGroupStaticRuleOptions()})
	if err != nil {
		t.Fatal(err)
	}
	// Include the trailing newline added by the route's response writer.
	responseBytes := uint64(len(encodedOptions) + 1)
	if err := MountDeviceGroupRuleRoutes(router, DeviceGroupRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}}, Service: service, ExpectedOrigin: "https://control.example.test",
		IngressBytes: 4096, CursorUTF8Bytes: 4096, ResponseBytes: responseBytes, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100,
	}); err != nil {
		t.Fatal(err)
	}
}

func addDeviceGroupRuleCredentials(request *http.Request) {
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://control.example.test")
}
