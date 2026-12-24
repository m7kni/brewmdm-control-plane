package declarative

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// This is the existing operator declaration path, not catalogue publication.
// The synthetic device reports Apple's nested wire shape and never fetches the
// fixture manifest. The status reader must not infer an install from an offer.
func TestOperatorOptionalPackageDeliveryAndStatus(t *testing.T) {
	t.Parallel()
	const (
		channel       = "operator-device-a"
		configuration = "com.example.optional-package"
		activation    = configuration + ".activation"
		manifestURL   = "https://example.invalid/optional-package.plist"
		capabilities  = `"management":{"client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.package","com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["package.list"]}}}`
	)
	ctx := t.Context()
	f := newOperatorFixture(t, false)
	id := f.enrolmentA
	pool := f.harness.ApplicationPool()
	admin := f.harness.MigrationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id, enabled_by) VALUES ($1, 'package-offer-fixture')`, id)
	engine := NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	operator := newOperatorFixtureService(f).WithStatusSubscriptionsEnabled(true)
	serve := func(endpoint, data string) (Response, error) {
		request := declarativeRequest(id, endpoint, []byte(data))
		request.Channel.NormalisedID, request.Channel.DeviceChannelID = channel, channel
		return engine.Serve(ctx, request)
	}
	mustServe := func(endpoint, data string) []byte {
		t.Helper()
		response, err := serve(endpoint, data)
		if err != nil {
			t.Fatalf("serve %s: %v", endpoint, err)
		}
		return response.Body
	}
	mustServe(endpointStatus, `{"StatusItems":{`+capabilities+`},"Errors":[]}`)
	const packagePayload = `{"ManifestURL":"` + manifestURL + `","InstallBehavior":{"Install":"Optional"}}`
	const activationPayload = `{"StandardConfigurations":["` + configuration + `"]}`
	save := func(class, kind, identifier, payload string) string {
		t.Helper()
		result, err := operator.Save(ctx, f.session, OperatorSaveRequest{
			DeclarationClass: class, DeclarationType: kind, Identifier: identifier,
			Payload: []byte(payload), EnrolmentIDs: []string{id.String()},
		}, identifier)
		return savedID(t, result, err)
	}
	configID := save("configuration", packageType, configuration, packagePayload)
	activationID := save("activation", "com.apple.activation.simple", activation, activationPayload)
	var listed Manifest
	if err := json.Unmarshal(mustServe(endpointDeclarationItems, ""), &listed); err != nil {
		t.Fatal(err)
	}
	check := func(items []Item, class, kind, identifier, payload string) {
		t.Helper()
		var envelope struct {
			Identifier, Type, ServerToken string
			Payload                       json.RawMessage
		}
		body := mustServe("declaration/"+class+"/"+identifier, "")
		if err := json.Unmarshal(body, &envelope); err != nil || envelope.Identifier != identifier || envelope.Type != kind || envelope.ServerToken == "" || !sameDocumentPayload(envelope.Payload, payload) {
			t.Fatalf("unexpected %s: %s (%v)", class, body, err)
		}
		for _, item := range items {
			if item.Identifier == identifier && item.ServerToken == envelope.ServerToken {
				return
			}
		}
		t.Fatalf("manifest does not list the served revision of %s", identifier)
	}
	check(listed.Declarations.Configurations, "configuration", packageType, configuration, packagePayload)
	check(listed.Declarations.Activations, "activation", "com.apple.activation.simple", activation, activationPayload)
	check(listed.Declarations.Configurations, "configuration", statusSubscriptionType, statusSubscriptionPrefix+id.String(), `{"StatusItems":[{"Name":"package.list"}]}`)

	report := func(entries string) {
		t.Helper()
		mustServe(endpointStatus, `{"StatusItems":{"package":{"list":`+entries+`}},"Errors":[]}`)
	}
	type packageStatus struct {
		Identifier    string `json:"identifier"`
		Configuration string `json:"declaration-identifier"`
		State         string `json:"state"`
		Version       string `json:"version"`
		ReportID      string `json:"reportId"`
	}
	readItem := func() statusfacts.Item {
		t.Helper()
		var facts statusfacts.DeviceFacts
		if err := store.WithTx(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			var err error
			facts, err = statusfacts.ReadEnrolment(ctx, tx, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, item := range facts.Items {
			if item.StatusItem == "package.list" {
				return item
			}
		}
		t.Fatal("typed facts omitted the package list item")
		return statusfacts.Item{}
	}
	read := func() []packageStatus {
		t.Helper()
		item := readItem()
		var rows []packageStatus
		if err := json.Unmarshal(item.Value, &rows); err != nil || item.State != "reported" || item.ReportID == nil {
			t.Fatalf("package.list was not observed: %+v (%v)", item, err)
		}
		return rows
	}
	const receipt = "com.example.optional-package.receipt"
	mustServe(endpointStatus, `{"StatusItems":{`+capabilities+`,"package":{"list":[{"identifier":"`+receipt+`","declaration-identifier":"`+configuration+`","state":"optional"}]}},"Errors":[],"FullReport":true}`)
	offer := read()
	if len(offer) != 1 || offer[0].State != "optional" || offer[0].Version != "" || offer[0].Configuration != configuration || offer[0].Identifier != receipt || offer[0].ReportID == "" {
		t.Fatalf("offer was not preserved as distinct from installation: %+v", offer)
	}
	report(`[{"identifier":"` + receipt + `","declaration-identifier":"` + configuration + `","state":"installed","version":"17"}]`)
	installed := read()
	if len(installed) != 1 || installed[0].State != "installed" || installed[0].Version != "17" || installed[0].Configuration != configuration || installed[0].Identifier != receipt || installed[0].ReportID == "" || installed[0].ReportID == offer[0].ReportID {
		t.Fatalf("installation did not retain its own package version, association and report: %+v", installed)
	}

	refused := func(class, identifier string) {
		t.Helper()
		if _, err := serve("declaration/"+class+"/"+identifier, ""); !errors.Is(err, ErrDeclarationNotFound) {
			t.Fatalf("withheld %s %s returned %v, want not found", class, identifier, err)
		}
	}
	// Leave the advertised capabilities in place. A current target must still
	// meet both Apple support rules, even if it already saw the declaration.
	assertUnsupported := func(version string) {
		t.Helper()
		refused("configuration", configuration)
		report(`[{"identifier":"` + receipt + `","declaration-identifier":"` + configuration + `","state":"installed","version":"` + version + `"}]`)
		if item := readItem(); item.State != "unreported" || item.ReportID != nil {
			t.Fatalf("unsupported target contributed typed package evidence: %+v", item)
		}
	}
	exec(`UPDATE mdm_devices SET os_version='15.7' WHERE device_channel_id=$1`, channel)
	assertUnsupported("18")
	exec(`UPDATE mdm_devices SET os_version='26.0' WHERE device_channel_id=$1`, channel)
	mustServe("declaration/configuration/"+configuration, "")
	exec(`UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, id)
	assertUnsupported("19")
	exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, id)
	mustServe("declaration/configuration/"+configuration, "")
	// A new full report restores a baseline. The earlier offer cannot be
	// replayed as the current observation after eligibility is restored.
	mustServe(endpointStatus, `{"StatusItems":{`+capabilities+`,"package":{"list":[{"identifier":"`+receipt+`","declaration-identifier":"`+configuration+`","state":"installed","version":"20"}]}},"Errors":[],"FullReport":true}`)
	if installed := read(); len(installed) != 1 || installed[0].Version != "20" {
		t.Fatalf("eligible package observation was not restored: %+v", installed)
	}
	for _, declaration := range []struct{ id, class, identifier string }{
		{activationID, "activation", activation}, {configID, "configuration", configuration},
	} {
		if _, err := operator.Unassign(ctx, f.session, declaration.id, id.String(), "withdraw-"+declaration.identifier); err != nil {
			t.Fatal(err)
		}
		refused(declaration.class, declaration.identifier)
	}
	report(`[{"identifier":"` + receipt + `","_removed":true}]`)
	if installed := read(); len(installed) != 0 {
		t.Fatalf("package metadata removal retained a receipt: %+v", installed)
	}
}
