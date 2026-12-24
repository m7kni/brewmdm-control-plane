package declarative

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Constructed from the Apple 27.2 release (9e7fdbe23990): passcode.settings,
// activation.simple, passcode.is-present and passcode.is-compliant. The two
// status booleans describe the device, not acknowledgement of this declaration.
func TestReleaseCataloguePasscodeAuthoringDeliveryAndStatus(t *testing.T) {
	t.Parallel()
	const (
		policyType = "com.apple.configuration.passcode.settings"
		policyID   = "com.example.release-passcode"
		activation = "com.example.release-passcode.activation"
		device     = "operator-device-a"
	)
	ctx := t.Context()
	fixture := newOperatorFixture(t, false)
	id := fixture.enrolmentA
	pool := fixture.harness.ApplicationPool()
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET operating_system='iOS', os_version='27.2', platform='ios', model_family='iPhone' WHERE device_channel_id=$1`, device); err != nil {
		t.Fatal(err)
	}
	// Start with a synthetic, already enabled device channel. Command delivery
	// and enablement are not part of the qualification.
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state (enrolment_id, enabled_by) VALUES ($1, 'release-catalogue-fixture')`, id); err != nil {
		t.Fatal(err)
	}
	engine := NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	operator := newOperatorFixtureService(fixture).WithStatusSubscriptionsEnabled(true)
	serve := func(endpoint, data string) []byte {
		t.Helper()
		request := declarativeRequest(id, endpoint, []byte(data))
		request.Channel.NormalisedID, request.Channel.DeviceChannelID = device, device
		response, err := engine.Serve(ctx, request)
		if err != nil {
			t.Fatalf("serve %s: %v", endpoint, err)
		}
		return response.Body
	}
	// Use the release example's nesting and required fields, advertising only
	// the capabilities relevant to this synthetic device's passcode scenario.
	const managementStatus = `"management": {
		"client-capabilities": {
			"supported-versions": ["1.0.0"],
			"supported-features": {},
			"supported-payloads": {
				"declarations": {
					"activations": ["com.apple.activation.simple"],
					"configurations": ["com.apple.configuration.passcode.settings", "com.apple.configuration.management.status-subscriptions"]
				},
				"status-items": ["management.client-capabilities", "passcode.is-compliant", "passcode.is-present"]
			}
		}
	}`
	serve("status", `{"StatusItems":{`+managementStatus+`},"Errors":[]}`)

	save := func(request OperatorSaveRequest, key string) string {
		t.Helper()
		result, err := operator.Save(ctx, fixture.session, request, key)
		if err != nil || result.Status != 200 {
			t.Fatalf("save %s: status=%d err=%v", request.Identifier, result.Status, err)
		}
		return savedDeclarationID(t, result)
	}
	const firstPayload = `{"RequirePasscode":true,"MinimumLength":6}`
	request := OperatorSaveRequest{
		DeclarationClass: "configuration", DeclarationType: policyType, Identifier: policyID,
		Payload: []byte(firstPayload), EnrolmentIDs: []string{id.String()},
	}
	declarationID := save(request, "release-catalogue-policy")
	const activationPayload = `{"StandardConfigurations":["com.example.release-passcode"]}`
	save(OperatorSaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: activation,
		Payload: []byte(activationPayload), EnrolmentIDs: []string{id.String()},
	}, "release-catalogue-activation")

	readManifest := func() Manifest {
		t.Helper()
		var manifest Manifest
		if err := json.Unmarshal(serve("declaration-items", ""), &manifest); err != nil {
			t.Fatal(err)
		}
		if manifest.DeclarationsToken == "" {
			t.Fatal("served manifest has no declarations token")
		}
		return manifest
	}
	checkItem := func(items []Item, class, identifier, typ, payload string) string {
		t.Helper()
		index := slices.IndexFunc(items, func(item Item) bool { return item.Identifier == identifier })
		if index < 0 || items[index].ServerToken == "" {
			t.Fatalf("manifest %s has no versioned entry for %s", class, identifier)
		}
		var envelope struct {
			Type, Identifier, ServerToken string
			Payload                       json.RawMessage
		}
		if err := json.Unmarshal(serve("declaration/"+class+"/"+identifier, ""), &envelope); err != nil {
			t.Fatal(err)
		}
		if envelope.Type != typ || envelope.Identifier != identifier || envelope.ServerToken != items[index].ServerToken || !sameDocumentPayload(envelope.Payload, payload) {
			t.Fatalf("%s fetch does not match manifest token, identity and expected payload: %+v", identifier, envelope)
		}
		return envelope.ServerToken
	}
	first := readManifest()
	firstToken := checkItem(first.Declarations.Configurations, "configuration", policyID, policyType, firstPayload)
	checkItem(first.Declarations.Activations, "activation", activation, "com.apple.activation.simple", activationPayload)
	checkItem(first.Declarations.Configurations, "configuration", statusSubscriptionPrefix+id.String(),
		"com.apple.configuration.management.status-subscriptions", `{"StatusItems":[{"Name":"passcode.is-compliant"},{"Name":"passcode.is-present"}]}`)

	const secondPayload = `{"RequirePasscode":true,"MinimumLength":8}`
	request.DeclarationID, request.Payload, request.EnrolmentIDs = declarationID, []byte(secondPayload), nil
	save(request, "release-catalogue-policy-revision")
	second := readManifest()
	if got := checkItem(second.Declarations.Configurations, "configuration", policyID, policyType, secondPayload); got == firstToken || second.DeclarationsToken == first.DeclarationsToken {
		t.Fatal("revision did not change both item and manifest tokens")
	}
	checkItem(second.Declarations.Activations, "activation", activation, "com.apple.activation.simple", activationPayload)

	readFacts := func() statusfacts.DeviceFacts {
		t.Helper()
		var facts statusfacts.DeviceFacts
		if err := store.WithTx(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			current, available, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, id)
			if err != nil {
				return err
			}
			if !available {
				return errors.New("no current typed projection for the fixture enrolment")
			}
			facts = current
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return facts
	}
	checkFact := func(facts statusfacts.DeviceFacts, name, state, value string) string {
		t.Helper()
		for _, item := range facts.Items {
			if item.StatusItem == name {
				if item.Kind != "boolean" || item.State != state || string(item.Value) != value || item.ReportID == nil || item.ObservedAt == nil {
					t.Fatalf("typed %s: kind=%s state=%s value=%s, want boolean/%s/%s with provenance", name, item.Kind, item.State, item.Value, state, value)
				}
				return *item.ReportID
			}
		}
		t.Fatalf("current typed projection omitted %s", name)
		return ""
	}
	serve("status", `{"StatusItems":{`+managementStatus+`,"passcode":{"is-compliant":false,"is-present":true}},"Errors":[],"FullReport":true}`)
	facts := readFacts()
	firstReport := checkFact(facts, "passcode.is-compliant", "reported", "false")
	if got := checkFact(facts, "passcode.is-present", "reported", "true"); got != firstReport {
		t.Fatal("the two items from one full report have different provenance")
	}
	serve("status", `{"StatusItems":{},"Errors":[{"StatusItem":"passcode.is-compliant","Reasons":[{"Code":"unavailable"}]}]}`)
	facts = readFacts()
	if got := checkFact(facts, "passcode.is-compliant", "invalid", "null"); got == firstReport {
		t.Fatal("item error retained the previous report's provenance")
	}
	if got := checkFact(facts, "passcode.is-present", "reported", "true"); got != firstReport {
		t.Fatal("incremental omission changed the presence observation's provenance")
	}
}
