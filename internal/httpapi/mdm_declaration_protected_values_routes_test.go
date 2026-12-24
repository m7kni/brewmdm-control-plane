package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// #1723. protectedValues rides only the save route, is read into the typed
// request under an exact grammar and is never echoed in a refusal.
func TestMDMDeclarationSaveCarriesProtectedValuesAndRefusesThemElsewhere(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	spy := &declarationRouteMutationSpy{}
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{
		Sessions:  declarationRouteSessions{session: auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}},
		Authority: declarationRouteAuthority{}, Service: spy, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	payload := base64.StdEncoding.EncodeToString([]byte(`{"Relays":[{"HTTP3RelayURL":"https://relay.example.test/"}]}`))
	head := `{"class":"configuration","type":"com.apple.configuration.network.relay","identifier":"com.example.relay","payload":"` + payload + `","enrolmentIds":["11111111-1111-4111-8111-111111111111"]`
	const entry = `{"relayIndex":0,"header":"X","value":"SYNTHETIC-RELAY-TOKEN"}`
	response := httptest.NewRecorder()
	router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/declarations", head+`,"protectedValues":[{"relayIndex":0,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"},{"relayIndex":2,"header":"X-Keep","keep":true},{"relayIndex":1,"header":"X-Drop","remove":true}]}`))
	if response.Code != http.StatusOK || len(spy.savedRequests) != 1 {
		t.Fatalf("save status=%d body=%s", response.Code, response.Body)
	}
	want := []declarative.ProtectedValueInput{
		{RelayIndex: 0, Header: "Authorization", Value: "SYNTHETIC-RELAY-TOKEN"},
		{RelayIndex: 2, Header: "X-Keep", Keep: true},
		{RelayIndex: 1, Header: "X-Drop", Remove: true},
	}
	if !reflect.DeepEqual(spy.savedRequests[0].ProtectedValues, want) {
		t.Fatalf("protected values = %+v, want %+v", spy.savedRequests[0].ProtectedValues, want)
	}
	bodies := map[string]string{
		"empty array":            head + `,"protectedValues":[]}`,
		"null":                   head + `,"protectedValues":null}`,
		"not an array":           head + `,"protectedValues":"SYNTHETIC-RELAY-TOKEN"}`,
		"too many values":        head + `,"protectedValues":[` + strings.Repeat(entry+",", int(limits.DeclarationProtectedValueItems)) + entry + `]}`, // #nosec G115 -- the limits authority rejects values at or above MaxInt32.
		"member in another case": head + `,"ProtectedValues":[` + entry + `]}`,
	}
	for name, members := range map[string]string{
		"null entry":              `null`,
		"missing value":           `{"relayIndex":0,"header":"Authorization"}`,
		"missing header":          `{"relayIndex":0,"value":"SYNTHETIC-RELAY-TOKEN"}`,
		"missing index":           `{"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"}`,
		"unknown member":          `{"relayIndex":0,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN","extra":1}`,
		"value in another case":   `{"relayIndex":0,"header":"Authorization","Value":"SYNTHETIC-RELAY-TOKEN"}`,
		"header in another case":  `{"relayIndex":0,"HEADER":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"}`,
		"index in another case":   `{"RelayIndex":0,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"}`,
		"two spellings of value":  `{"relayIndex":0,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN","VALUE":"y"}`,
		"keep in another case":    `{"relayIndex":0,"header":"Authorization","Keep":true}`,
		"null index":              `{"relayIndex":null,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"}`,
		"fractional index":        `{"relayIndex":0.0,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"}`,
		"exponent index":          `{"relayIndex":1e0,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"}`,
		"negative index":          `{"relayIndex":-1,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"}`,
		"index beyond an integer": `{"relayIndex":99999999999999999999,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"}`,
		"null value":              `{"relayIndex":0,"header":"Authorization","value":null}`,
		"empty value":             `{"relayIndex":0,"header":"Authorization","value":""}`,
		"keep false":              `{"relayIndex":0,"header":"Authorization","keep":false}`,
		"keep as text":            `{"relayIndex":0,"header":"Authorization","keep":"true"}`,
		"remove null":             `{"relayIndex":0,"header":"Authorization","remove":null}`,
		"keep and value":          `{"relayIndex":0,"header":"Authorization","keep":true,"value":"SYNTHETIC-RELAY-TOKEN"}`,
		"keep and remove":         `{"relayIndex":0,"header":"Authorization","keep":true,"remove":true}`,
	} {
		bodies[name] = head + `,"protectedValues":[` + members + `]}`
	}
	for name, body := range bodies {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/declarations", body))
		if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "SYNTHETIC") || len(spy.savedRequests) != 1 {
			t.Fatalf("%s: status=%d body=%s saves=%d", name, response.Code, response.Body, len(spy.savedRequests))
		}
	}
	// The assignment route keeps its closed grammar.
	response = httptest.NewRecorder()
	router.ServeHTTP(response, declarationRouteRequest("/api/v1/mdm/declarations/assignments", `{"declarationId":"11111111-1111-4111-8111-111111111111","enrolmentId":"22222222-2222-4222-8222-222222222222","protectedValues":[`+entry+`]}`))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("assignment with protectedValues status=%d body=%s", response.Code, response.Body)
	}
}

// The published bounds are the limits file's, and the grammar is closed.
func TestMDMDeclarationProtectedValuesOpenAPIMatchesTheLimitsFile(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	document := newOpenAPITestDocument()
	addMDMDeclarationOpenAPI(document)
	encoded, err := json.Marshal(document["components"].(map[string]any)["schemas"].(map[string]any)["MDMDeclarationSaveRequest"])
	if err != nil {
		t.Fatal(err)
	}
	var request struct {
		Properties struct {
			ProtectedValues struct {
				MaxItems    uint64 `json:"maxItems"`
				Description string `json:"description"`
				Items       struct {
					OneOf []struct {
						AdditionalProperties *bool    `json:"additionalProperties"`
						Required             []string `json:"required"`
						Properties           map[string]struct {
							MaxLength uint64 `json:"maxLength"`
						} `json:"properties"`
					} `json:"oneOf"`
				} `json:"items"`
			} `json:"protectedValues"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(encoded, &request); err != nil {
		t.Fatal(err)
	}
	published := request.Properties.ProtectedValues
	if published.MaxItems != limits.DeclarationProtectedValueItems || len(published.Items.OneOf) != 3 || strings.Contains(published.Description, "resend the stored payload") {
		t.Fatalf("protectedValues = %+v", published)
	}
	for index, member := range []string{"value", "keep", "remove"} {
		form := published.Items.OneOf[index]
		if form.AdditionalProperties == nil || *form.AdditionalProperties || !reflect.DeepEqual(form.Required, []string{"relayIndex", "header", member}) || len(form.Properties) != 3 || form.Properties["header"].MaxLength != limits.DeclarationProtectedHeaderUTF8Bytes {
			t.Fatalf("%s entry = %+v, want a closed object", member, form)
		}
	}
	if published.Items.OneOf[0].Properties["value"].MaxLength != limits.DeclarationProtectedValueUTF8Bytes {
		t.Fatal("the value bound is not the limits file's")
	}
}

// A refusal of a protected header names the header and matches the contract.
func TestMDMDeclarationProtectedHeaderRefusalMatchesPublishedContract(t *testing.T) {
	t.Parallel()
	compiled := compileDeclarationBadRequestSchema(t, "/api/v1/mdm/declarations")
	response := httptest.NewRecorder()
	refusal := &declarative.ProtectedHeaderError{Cause: declarative.ProtectedHeaderDecisionRequired, KeyPath: "Relays.0.AdditionalHTTPHeaderFields.Authorization"}
	(mdmDeclarationRoutes{}).writeResult(response, declarative.OperatorResult{}, errors.Join(declarative.ErrOperatorInvalidRequest, refusal))
	var value map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusBadRequest || value["cause"] != declarative.ProtectedHeaderDecisionRequired || value["parameter"] != "Relays.0.AdditionalHTTPHeaderFields.Authorization" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("refusal = %d %s", response.Code, response.Body)
	}
	if err := compiled.Validate(value); err != nil {
		t.Fatalf("refusal violates the published contract: %v", err)
	}
	value["value"] = "x"
	if err := compiled.Validate(value); err == nil {
		t.Fatal("closed refusal accepted an unknown member")
	}
}

// The existing total body cap applies to both ordinary and protected saves.
func TestMDMDeclarationSaveUsesTheSameTotalBodyCap(t *testing.T) {
	t.Parallel()
	spy := &declarationRouteMutationSpy{}
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{
		Sessions:  declarationRouteSessions{session: auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}},
		Authority: declarationRouteAuthority{}, Service: spy, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	payload := base64.StdEncoding.EncodeToString([]byte(`{"Relays":[{"HTTP3RelayURL":"https://relay.example.test/"}]}`))
	head := `{"class":"configuration","type":"com.apple.configuration.network.relay","identifier":"com.example.relay","payload":"` + payload + `","enrolmentIds":["11111111-1111-4111-8111-111111111111"]`
	for _, tc := range []struct{ name, member string }{
		{name: "ordinary"},
		{name: "protected", member: `,"protectedValues":[{"relayIndex":0,"header":"Authorization","value":"SYNTHETIC-RELAY-TOKEN"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := head + tc.member + `}`
			body += strings.Repeat(" ", int(browserauth.BrowserAuthOuterIngressBytes)-len(body))
			before := len(spy.savedRequests)
			accepted := httptest.NewRecorder()
			router.ServeHTTP(accepted, declarationRouteRequest("/api/v1/mdm/declarations", body))
			if accepted.Code != http.StatusOK || len(spy.savedRequests) != before+1 {
				t.Fatalf("save at cap: status=%d saves=%d", accepted.Code, len(spy.savedRequests)-before)
			}
			refused := httptest.NewRecorder()
			router.ServeHTTP(refused, declarationRouteRequest("/api/v1/mdm/declarations", body+" "))
			if refused.Code != http.StatusBadRequest || len(spy.savedRequests) != before+1 {
				t.Fatalf("save above cap: status=%d saves=%d", refused.Code, len(spy.savedRequests)-before)
			}
		})
	}
}
