package declarative

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
)

// The two supervised channels advertise the same DDM types. Only a current
// accepted OS version may change the contract used by the same server.
func TestAppleRelease273ServesAlongsideOlderTargets(t *testing.T) {
	t.Parallel()
	const exchangeType = "com.apple.configuration.account.exchange"
	const exchange = "com.example.exchange"
	const protocols = `{"EnabledProtocolTypes":["EWS","Graph","EAS"]}`
	const batteryType = "com.apple.configuration.battery.settings"
	const battery = "com.example.current-battery"
	const activation = battery + ".activation"
	const policyType = "com.apple.configuration.passcode.settings"
	const policyID = "com.example.older-passcode"
	ctx := t.Context()
	fixture := newOperatorFixture(t, true)
	pool := fixture.harness.ApplicationPool()
	for _, dev := range []string{"operator-device-a", "operator-device-b"} {
		if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET operating_system='iOS', os_version='27.2', platform='ios', model_family='iPhone' WHERE device_channel_id=$1`, dev); err != nil {
			t.Fatal(err)
		}
	}
	engine := NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	operator := newOperatorFixtureService(fixture).WithStatusSubscriptionsEnabled(true)
	serve := func(id uuid.UUID, ep, raw string) []byte {
		t.Helper()
		channel := "operator-device-a"
		if id == fixture.enrolmentB {
			channel = "operator-device-b"
		}
		request := declarativeRequest(id, ep, []byte(raw))
		request.Channel.NormalisedID, request.Channel.DeviceChannelID = channel, channel
		response, err := engine.Serve(ctx, request)
		if err != nil {
			t.Fatalf("serve %s: %v", ep, err)
		}
		return response.Body
	}
	const capabilities = `"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.account.exchange","com.apple.configuration.battery.settings","com.apple.configuration.passcode.settings","com.apple.configuration.management.status-subscriptions"]},"status-items":["management.client-capabilities","passcode.is-present","device.operating-system.version","device.operating-system.build-version","device.power.battery-ship-mode"]}}}`
	for _, id := range []uuid.UUID{fixture.enrolmentA, fixture.enrolmentB} {
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state (enrolment_id, enabled_by) VALUES ($1, 'current-catalogue-fixture')`, id); err != nil {
			t.Fatal(err)
		}
		serve(id, "status", `{"StatusItems":{`+capabilities+`},"Errors":[]}`)
	}
	current, older := fixture.enrolmentA, fixture.enrolmentB
	serve(current, "status", `{"StatusItems":{"device":{"operating-system":{"version":"27.3"}}},"Errors":[]}`)
	checkSubscription := func(id uuid.UUID, wantBattery bool) {
		t.Helper()
		var envelope struct{ Payload json.RawMessage }
		if err := json.Unmarshal(serve(id, "declaration/configuration/"+statusSubscriptionPrefix+id.String(), ""), &envelope); err != nil {
			t.Fatal(err)
		}
		names := subscribedNames(t, envelope.Payload)
		if !slices.Contains(names, "passcode.is-present") || slices.Contains(names, "device.power.battery-ship-mode") != wantBattery {
			t.Fatalf("unexpected subscription names: %v", names)
		}
	}
	checkSubscription(current, true)
	checkSubscription(older, false)
	save := func(kind, class, id, payload string, targets ...string) {
		t.Helper()
		result, err := operator.Save(ctx, fixture.session, OperatorSaveRequest{
			DeclarationClass: class, DeclarationType: kind, Identifier: id, Payload: []byte(payload), EnrolmentIDs: targets,
		}, "catalogue-fixture-"+id)
		if err != nil || result.Status != 200 {
			t.Fatalf("save %s: status=%d err=%v", id, result.Status, err)
		}
	}
	if _, err := operator.Save(ctx, fixture.session, OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: batteryType, Identifier: battery, Payload: []byte(`{"ShipMode":"shippable"}`), EnrolmentIDs: []string{older.String()}}, "current-refused-on-older"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("battery authoring on older: %v", err)
	}
	if _, err := operator.Save(ctx, fixture.session, OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: exchangeType, Identifier: exchange, Payload: []byte(protocols), EnrolmentIDs: []string{current.String(), older.String()}}, "graph-mixed-targets"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("Graph authoring for mixed targets: %v", err)
	}
	save(exchangeType, "configuration", exchange, protocols, current.String())
	save(policyType, "configuration", policyID, `{"RequirePasscode":true}`, current.String(), older.String())
	save(batteryType, "configuration", battery, `{"ShipMode":"shippable"}`, current.String())
	save("com.apple.activation.simple", "activation", activation, `{"StandardConfigurations":["com.example.current-battery"]}`, current.String())
	find := func(rows []Item, id string) bool {
		return slices.ContainsFunc(rows, func(row Item) bool { return row.Identifier == id && row.ServerToken != "" })
	}
	manifest := func(id uuid.UUID) Manifest {
		t.Helper()
		var result Manifest
		if err := json.Unmarshal(serve(id, "declaration-items", ""), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	currentManifest, olderManifest := manifest(current), manifest(older)
	if !find(currentManifest.Declarations.Configurations, battery) || !find(currentManifest.Declarations.Activations, activation) ||
		!find(currentManifest.Declarations.Configurations, policyID) || !find(olderManifest.Declarations.Configurations, policyID) ||
		find(olderManifest.Declarations.Configurations, battery) || find(olderManifest.Declarations.Activations, activation) {
		t.Fatal("same server did not keep current and older manifests distinct")
	}
	for _, tc := range []struct{ path, want string }{{"configuration/" + exchange, protocols}, {"configuration/" + battery, `{"ShipMode":"shippable"}`}, {"activation/" + activation, `{"StandardConfigurations":["com.example.current-battery"]}`}} {
		var envelope struct{ Payload json.RawMessage }
		if err := json.Unmarshal(serve(current, "declaration/"+tc.path, ""), &envelope); err != nil || !sameDocumentPayload(envelope.Payload, tc.want) {
			t.Fatalf("fetch %s: %s, %v", tc.path, envelope.Payload, err)
		}
	}
	const report = `{"StatusItems":{"device":{"power":{"battery-ship-mode":"preparing"}}},"Errors":[]}`
	serve(current, "status", report)
	serve(older, "status", report)
	for _, tc := range []struct {
		id   uuid.UUID
		want string
	}{{current, `"preparing"`}, {older, ""}} {
		var got string
		err := pool.QueryRow(ctx, `SELECT COALESCE((SELECT value::text FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='device.power.battery-ship-mode'),'')`, tc.id).Scan(&got)
		if err != nil || got != tc.want {
			t.Fatalf("battery observation=%q, want %q, error=%v", got, tc.want, err)
		}
	}
	serve(current, "status", `{"StatusItems":{"device.operating-system.build-version":"24C110"},"Errors":[]}`)
	checkSubscription(current, true)
	serve(current, "status", `{"StatusItems":{"device.operating-system.version":"27.2"},"Errors":[]}`)
	checkSubscription(current, false)
	withdrawn := manifest(current)
	if find(withdrawn.Declarations.Configurations, exchange) || find(withdrawn.Declarations.Configurations, battery) || find(withdrawn.Declarations.Activations, activation) || !find(withdrawn.Declarations.Configurations, policyID) {
		t.Fatal("OS downgrade did not withdraw the current configuration and activation while preserving passcode")
	}
	for _, path := range []string{"configuration/" + exchange, "configuration/" + battery, "activation/" + activation} {
		request := declarativeRequest(current, "declaration/"+path, nil)
		request.Channel.NormalisedID, request.Channel.DeviceChannelID = "operator-device-a", "operator-device-a"
		if _, err := engine.Serve(ctx, request); !errors.Is(err, ErrDeclarationNotFound) {
			t.Errorf("withdrawn %s fetch: %v", path, err)
		}
	}
}
