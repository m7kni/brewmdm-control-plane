package checkin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The mounted Owner API fixture covers authoring. Here both device reads and
// the constructed status reports cross the signed check-in boundary. It is
// not a test of the Apple device's predicate evaluator.
func TestSignedDDMManagementDeclarations(t *testing.T) {
	t.Parallel()
	const (
		serverID       = "com.brewmdm.server-capabilities"
		serverType     = "com.apple.management.server-capabilities"
		propertiesID   = "com.example.properties"
		propertiesType = "com.apple.management.properties"
		orgID          = "com.example.organisation"
		orgType        = "com.apple.management.organization-info"
		activationID   = "com.example.activation"
		activationType = "com.apple.activation.simple"
		configID       = "com.example.passcode"
		configType     = "com.apple.configuration.passcode.settings"
		predicate      = `(@property(groups) CONTAINS 'teacher') AND (@status(device.model.family) == 'Mac')`
		activation     = `{"StandardConfigurations":["` + configID + `"],"Predicate":"` + predicate + `"}`
		properties     = `{"is-part-time":false,"groups":["student"]}`
		organisation   = `{"Name":"Example","URL":"https://support.example.test"}`
		// This reason is fixture data, not a claim about Apple's reason code.
		reason = "Error.PredicateFailed"
	)
	var witness ordinaryDDMHTTPWitness
	graph := newOwnedCheckinGraphWithHTTP(t, witness.wrap)
	f := graph.f
	engine := declarative.NewPostgresEngine(f.pool, true).WithStatusSubscriptionsEnabled(true).WithProtectedValueCustody(f.manager)
	graph.service.WithDeclarativeEngine(engine)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
		"MessageType": "Authenticate", "UDID": f.channel, "ProductName": "VirtualMac2,1", "OSVersion": "26.0",
	}, http.StatusOK)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "ddm-management"), http.StatusOK)
	var enrolment uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	queries := mdmdb.New(f.pool)
	if err := queries.RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{
		DeviceChannelID: f.channel, Supervised: pgtype.Bool{Bool: true, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(f.ctx, enrolment, "synthetic management declarations fixture"); err != nil {
		t.Fatal(err)
	}
	request := func(t *testing.T, endpoint, data string, want int) []byte {
		t.Helper()
		message := map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": endpoint}
		if data != "" {
			message["Data"] = []byte(data)
		}
		reply := runSignedCheckin(f.ctx, graph.transport, message)
		if reply.err != nil || reply.status != want {
			t.Fatalf("signed %s = %d, want %d: %v", endpoint, reply.status, want, reply.err)
		}
		return reply.body
	}
	advertise := func(t *testing.T, versions string) {
		t.Helper()
		request(t, "status", `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":`+versions+`,"supported-features":{"com.example.client-only":{}},"supported-payloads":{"declarations":{"activations":["`+activationType+`"],"configurations":["`+configType+`"],"management":["`+propertiesType+`","`+orgType+`","`+serverType+`"]},"status-items":["device.model.family","management.declarations"]}}},"device":{"model":{"family":"Mac"}}},"Errors":[]}`, http.StatusOK)
	}
	manifest := func(t *testing.T) declarative.Manifest {
		t.Helper()
		var got declarative.Manifest
		if err := json.Unmarshal(request(t, "declaration-items", "", http.StatusOK), &got); err != nil || got.DeclarationsToken == "" {
			t.Fatalf("signed manifest has no usable token: %v", err)
		}
		return got
	}
	advertise(t, `["1.0.0"]`)
	for _, spec := range []struct{ class, kind, id, payload string }{
		{"management", propertiesType, propertiesID, properties},
		{"management", orgType, orgID, organisation},
		{"configuration", configType, configID, `{"RequirePasscode":true}`},
		{"activation", activationType, activationID, activation},
	} {
		if _, err := engine.Save(f.ctx, declarative.SaveRequest{
			DeclarationClass: spec.class, DeclarationType: spec.kind, Identifier: spec.id, Payload: []byte(spec.payload), EnrolmentIDs: []uuid.UUID{enrolment},
		}); err != nil {
			t.Fatalf("save %s: %v", spec.id, err)
		}
	}
	before := manifest(t)

	t.Run("delivery_and_report", func(t *testing.T) {
		for _, item := range []struct {
			class, kind, id, payload string
			listed                   []declarative.Item
		}{
			{"management", serverType, serverID, `{"Version":"1.0.0","SupportedFeatures":{}}`, before.Declarations.Management},
			{"management", propertiesType, propertiesID, properties, before.Declarations.Management},
			{"management", orgType, orgID, organisation, before.Declarations.Management},
			{"activation", activationType, activationID, activation, before.Declarations.Activations},
			{"configuration", configType, configID, `{"RequirePasscode":true}`, before.Declarations.Configurations},
		} {
			var got struct {
				Type, Identifier, ServerToken string
				Payload                       any
			}
			var want any
			if err := json.Unmarshal([]byte(item.payload), &want); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(request(t, "declaration/"+item.class+"/"+item.id, "", http.StatusOK), &got); err != nil {
				t.Fatal(err)
			}
			if got.Type != item.kind || got.Identifier != item.id || !reflect.DeepEqual(got.Payload, want) || got.ServerToken == "" ||
				!slices.Contains(item.listed, declarative.Item{Identifier: item.id, ServerToken: got.ServerToken}) {
				t.Fatalf("signed fetch %s did not match its payload and listed revision: %+v", item.id, got)
			}
		}
		// Report the real listed token with a constructed false predicate outcome.
		if len(before.Declarations.Activations) != 1 {
			t.Fatalf("expected one activation, got %v", before.Declarations.Activations)
		}
		token := before.Declarations.Activations[0].ServerToken
		request(t, "status", fmt.Sprintf(`{"StatusItems":{"management":{"declarations":{"activations":[{"identifier":%q,"server-token":%q,"active":false,"valid":"valid","reasons":[{"code":%q}]}],"configurations":[],"assets":[],"management":[]}}},"Errors":[],"FullReport":false}`, activationID, token, reason), http.StatusOK)
		facts, err := queries.ListMDMDeclarativeReadStatusFacts(f.ctx, mdmdb.ListMDMDeclarativeReadStatusFactsParams{EnrolmentID: pgconv.UUID(enrolment), MaximumItems: 10})
		if err != nil {
			t.Fatal(err)
		}
		for _, fact := range facts {
			if fact.Path != "management.declarations" {
				continue
			}
			var got struct {
				Activations []struct {
					Identifier string
					Token      string `json:"server-token"`
					Active     *bool
					Valid      string
					Reasons    []struct{ Code string }
				}
			}
			if err := json.Unmarshal(fact.Value, &got); err != nil || len(got.Activations) != 1 {
				t.Fatalf("current activation status = %s: %v", fact.Value, err)
			}
			result := got.Activations[0]
			if result.Identifier != activationID || result.Token != token || result.Active == nil || *result.Active || result.Valid != "valid" || len(result.Reasons) != 1 || result.Reasons[0].Code != reason {
				t.Fatalf("current activation status lost the reported predicate failure: %s", fact.Value)
			}
			return
		}
		t.Fatal("signed predicate report did not produce a current declaration status fact")
	})

	for _, tc := range []struct{ name, versions string }{
		{"unsupported_version", `["2.0.0"]`},
		{"malformed_version_list", `["1.0.0",null]`},
		{"empty_member_in_version_list", `["1.0.0",""]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			advertise(t, tc.versions)
			if body := request(t, "declaration/management/"+serverID, "", http.StatusNotFound); len(body) != 0 {
				t.Fatalf("incompatible version reply had a body: %s", body)
			}
			want := before.Declarations
			want.Management = slices.DeleteFunc(slices.Clone(want.Management), func(item declarative.Item) bool { return item.Identifier == serverID })
			if got := manifest(t); got.DeclarationsToken == before.DeclarationsToken || !reflect.DeepEqual(got.Declarations, want) {
				t.Fatalf("incompatible version should withdraw only server capabilities and change the token: %+v", got)
			}
			var family string
			if err := f.pool.QueryRow(f.ctx, `SELECT fact.value #>> '{}' FROM mdm_declaration_status_facts fact
 JOIN mdm_declaration_status_ingest ingest ON ingest.enrolment_id = fact.enrolment_id AND ingest.last_applied_report_id = fact.report_id
 WHERE fact.enrolment_id=$1 AND fact.path='device.model.family' AND `+statusfacts.CurrentGenerationFactPredicate("fact"), enrolment).Scan(&family); err != nil || family != "Mac" {
				t.Fatalf("same signed report lost its current device model fact: family=%q err=%v", family, err)
			}
			advertise(t, `["1.0.0"]`)
			if got := manifest(t); !reflect.DeepEqual(got, before) {
				t.Fatalf("restoring the compatible version changed the original manifest: %+v", got)
			}
		})
	}
	t.Run("ordinary_publication", func(t *testing.T) {
		testOrdinaryDDMPublication(t, graph, engine, &witness, enrolment)
	})
}
