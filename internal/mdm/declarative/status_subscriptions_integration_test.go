package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
)

// Constructed from apple/device-management revision 09f249a06e7e3289930bf6d05f38fb562f748ebf,
// declarative/declarations/configurations/management.status-subscriptions.yaml and
// declarative/status/management.client-capabilities.yaml; not device-recorded evidence.
const subscriptionCapabilities = `{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.operating-system.version","diskmanagement.filevault.enabled","unowned.extension"]}}`

func TestStatusSubscriptionsDefaultOffPreservesExistingChannel(t *testing.T) {
	t.Parallel()
	h := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	id := seedDeclarativeEngineEnrolment(ctx, t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE id=$2`, subscriptionCapabilities, id); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, h, id)
	engine := NewPostgresEngine(h.ApplicationPool(), false)
	if err := engine.Enable(ctx, id, "default-off-test"); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.operating-system.version":"26.0","management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.operating-system.version"]}}},"Errors":[{"StatusItem":"diskmanagement.filevault.enabled","Reasons":[{"Code":"unavailable"}]}],"FullReport":true}`); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReconcileStatusSubscriptions(ctx); err != nil {
		t.Fatal(err)
	}
	var declarations, projections int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declarations WHERE origin='status_subscription'), (SELECT count(*) FROM mdm_enrolment_device_facts)`).Scan(&declarations, &projections); err != nil || declarations != 0 || projections != 0 {
		t.Fatalf("default-off authored declarations=%d projections=%d err=%v", declarations, projections, err)
	}
	if factValue(ctx, t, h, id, "device.operating-system.version") != `"26.0"` {
		t.Fatal("default-off changed existing raw status ingestion")
	}
}

func TestStatusSubscriptionsServeFilteredVersionedPair(t *testing.T) {
	t.Parallel()
	h := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	id := seedDeclarativeEngineEnrolment(ctx, t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE id=$2`, subscriptionCapabilities, id); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, h, id)
	engine := NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, id, "subscription-test"); err != nil {
		t.Fatal(err)
	}
	manifest := func() Manifest {
		t.Helper()
		response, err := engine.Serve(ctx, declarativeRequest(id, endpointDeclarationItems, nil))
		if err != nil {
			t.Fatal(err)
		}
		var m Manifest
		if err := json.Unmarshal(response.Body, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	first := manifest()
	if len(first.Declarations.Configurations) != 1 || len(first.Declarations.Activations) != 1 {
		t.Fatalf("server-owned filtered pair absent: %+v", first)
	}
	identifier := "com.brewmdm.status-subscriptions." + id.String()
	if first.Declarations.Configurations[0].Identifier != identifier || first.Declarations.Activations[0].Identifier != identifier+".activation" {
		t.Fatalf("wrong stable identifiers: %+v", first)
	}
	response, err := engine.Serve(ctx, declarativeRequest(id, "declaration/configuration/"+identifier, nil))
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Payload struct{ StatusItems []struct{ Name string } }
	}
	if err := json.Unmarshal(response.Body, &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Payload.StatusItems) != 2 || envelope.Payload.StatusItems[0].Name != "device.operating-system.version" || envelope.Payload.StatusItems[1].Name != "diskmanagement.filevault.enabled" {
		t.Fatalf("unfiltered payload: %s", response.Body)
	}
	tokens, err := engine.Serve(ctx, declarativeRequest(id, endpointTokens, nil))
	if err != nil {
		t.Fatal(err)
	}
	var token struct {
		SyncTokens struct{ DeclarationsToken string }
	}
	if err := json.Unmarshal(tokens.Body, &token); err != nil || token.SyncTokens.DeclarationsToken != first.DeclarationsToken {
		t.Fatalf("tokens=%s err=%v", tokens.Body, err)
	}
	reordered := `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.management.status-subscriptions"]},"status-items":["diskmanagement.filevault.enabled","device.operating-system.version","device.operating-system.version"]}}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, reordered); err != nil {
		t.Fatal(err)
	}
	if next := manifest(); next.DeclarationsToken != first.DeclarationsToken {
		t.Fatal("reordered effective set changed token")
	}
	smaller := `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.management.status-subscriptions"]},"status-items":["device.operating-system.version"]}}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, smaller); err != nil {
		t.Fatal(err)
	}
	if next := manifest(); next.DeclarationsToken == first.DeclarationsToken {
		t.Fatal("shrinking effective set did not version payload")
	}
	var revisions int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_revisions r JOIN mdm_declarations d ON d.id=r.declaration_id WHERE d.identifier=$1`, identifier).Scan(&revisions); err != nil || revisions != 2 {
		t.Fatalf("configuration revisions=%d err=%v", revisions, err)
	}
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.management.status-subscriptions"]},"status-items":[]}}},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	if next := manifest(); len(next.Declarations.Configurations) != 0 || len(next.Declarations.Activations) != 0 {
		t.Fatal("empty effective set left half a pair")
	}
}

func TestWriteKeepsListedRevisionsBeforeReenrolmentCapabilityReport(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	engine = engine.WithStatusSubscriptionsEnabled(true)
	const report = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions","com.apple.configuration.management.test"],"activations":["com.apple.activation.simple"]},"status-items":["device.operating-system.version"]}}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, report); err != nil {
		t.Fatal(err)
	}
	request := SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.reenrolment-listed", Payload: []byte(`{"Echo":"listed"}`), EnrolmentIDs: []uuid.UUID{id}}
	if _, err := engine.Save(ctx, request); err != nil {
		t.Fatal(err)
	}
	read := func() Manifest {
		t.Helper()
		response, err := engine.Serve(ctx, declarativeRequest(id, endpointDeclarationItems, nil))
		if err != nil {
			t.Fatal(err)
		}
		var manifest Manifest
		if err := json.Unmarshal(response.Body, &manifest); err != nil {
			t.Fatal(err)
		}
		return manifest
	}
	before := read()
	if len(before.Declarations.Configurations) != 2 || len(before.Declarations.Activations) != 1 {
		t.Fatalf("fixture did not list the assignment and subscription pair: %+v", before)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	request.Identifier = "com.example.reenrolment-unreported"
	if _, err := engine.Save(ctx, request); err != nil {
		t.Fatal(err)
	}
	if after := read(); after.DeclarationsToken != before.DeclarationsToken {
		t.Fatalf("write before current report changed the listed revisions: before=%+v after=%+v", before, after)
	}
	if _, err := engine.Serve(ctx, declarativeRequest(id, "declaration/configuration/"+request.Identifier, nil)); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("unlisted revision became fetchable: %v", err)
	}
	if err := serveStatus(ctx, t, engine, id, report); err != nil {
		t.Fatal(err)
	}
	if got := read(); len(got.Declarations.Configurations) != 3 || len(got.Declarations.Activations) != 1 {
		t.Fatalf("current report did not admit the new assignment: %+v", got)
	}
}

func TestStatusSubscriptionsMaintenanceFailureDoesNotStarveLaterEnrolments(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx := context.Background()
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	first, second := f.enrolmentA, f.enrolmentB
	if first.String() > second.String() {
		first, second = second, first
	}
	for _, id := range []uuid.UUID{first, second} {
		if err := engine.Enable(ctx, id, "maintenance-test"); err != nil {
			t.Fatal(err)
		}
		request := declarativeRequest(id, endpointStatus, []byte(`{"StatusItems":{},"Errors":[]}`))
		channel := "operator-device-a"
		if id == f.enrolmentB {
			channel = "operator-device-b"
		}
		request.Channel.NormalisedID, request.Channel.DeviceChannelID = channel, channel
		if _, err := engine.Serve(ctx, request); err != nil {
			t.Fatal(err)
		}
		if _, err := f.harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE id=$2`, subscriptionCapabilities, id); err != nil {
			t.Fatal(err)
		}
		seedCapabilityReport(ctx, t, f.harness, id)
	}
	// Failure on the second member exercises rollback of a half-authored pair.
	if _, err := f.harness.MigrationPool().Exec(ctx, fmt.Sprintf(`CREATE FUNCTION test_subscription_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.identifier='%s' THEN RAISE EXCEPTION 'injected subscription failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER test_subscription_failure BEFORE INSERT ON mdm_declarations FOR EACH ROW EXECUTE FUNCTION test_subscription_failure()`, "com.brewmdm.status-subscriptions."+first.String()+".activation")); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReconcileStatusSubscriptions(ctx); err != nil {
		t.Fatalf("one enrolment stopped maintenance: %v", err)
	}
	for _, test := range []struct {
		id   uuid.UUID
		want int
	}{{first, 0}, {second, 2}} {
		var count int
		if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE a.enrolment_id=$1 AND d.origin='status_subscription'`, test.id).Scan(&count); err != nil || count != test.want {
			t.Fatalf("pair assignments=%d want=%d err=%v", count, test.want, err)
		}
	}
	var failed bool
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_recompute_failed_at IS NOT NULL FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, first).Scan(&failed); err != nil || !failed {
		t.Fatalf("failure marker=%v err=%v", failed, err)
	}
	var kind string
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT diagnostic.kind FROM mdm_declarative_manifest_diagnostics diagnostic JOIN mdm_declaration_status_ingest ingest USING (enrolment_id, authentication_generation) WHERE diagnostic.enrolment_id=$1 AND diagnostic.marked_at=ingest.manifest_recompute_failed_at`, first).Scan(&kind); err != nil || kind != "evaluation-failed" {
		t.Fatalf("failed evaluation diagnostic=%q err=%v", kind, err)
	}
	// If even the failure marker cannot commit, the tick must report the
	// outage while still processing the healthy enrolment.
	if _, err := f.harness.MigrationPool().Exec(ctx, `CREATE FUNCTION test_marker_failure() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN RAISE EXCEPTION 'injected marker failure'; END $$;
	CREATE TRIGGER test_marker_failure BEFORE UPDATE OF manifest_recompute_failed_at ON mdm_declaration_status_ingest
	FOR EACH ROW WHEN (NEW.manifest_recompute_failed_at IS NOT NULL) EXECUTE FUNCTION test_marker_failure()`); err != nil {
		t.Fatal(err)
	}
	if n, err := engine.ReconcileStatusSubscriptionsCount(ctx); err == nil || n != 1 {
		t.Errorf("sweep with an unrecorded failure returned %d, %v, want one committed enrolment and an error", n, err)
	}
	if _, err := f.harness.MigrationPool().Exec(ctx, `DROP TRIGGER test_marker_failure ON mdm_declaration_status_ingest`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.harness.MigrationPool().Exec(ctx, `DROP TRIGGER test_subscription_failure ON mdm_declarations`); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReconcileStatusSubscriptions(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_recompute_failed_at IS NOT NULL FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, first).Scan(&failed); err != nil || failed {
		t.Fatalf("successful repair left failure marker=%v err=%v", failed, err)
	}
}

func TestStatusSubscriptionsAreOutsideOperatorMutation(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, false)
	ctx := context.Background()
	service := newOperatorFixtureService(f)
	identifier := "com.brewmdm.status-subscriptions." + f.enrolmentA.String()
	request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.status-subscriptions", Identifier: identifier, Payload: []byte(`{"StatusItems":[{"Name":"device.operating-system.version"}]}`), EnrolmentIDs: []string{f.enrolmentA.String()}}
	if _, err := service.Save(ctx, f.session, request, "reserved-create-key"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("operator could create reserved configuration: %v", err)
	}
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if _, err := f.harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE id=$2`, subscriptionCapabilities, f.enrolmentA); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, f.harness, f.enrolmentA)
	if err := engine.Enable(ctx, f.enrolmentA, "test"); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_declarations WHERE identifier=$1`, identifier).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var assignmentsBefore, revisionsBefore int
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_assignments), (SELECT count(*) FROM mdm_declaration_revisions)`).Scan(&assignmentsBefore, &revisionsBefore); err != nil {
		t.Fatal(err)
	}
	request.DeclarationID = id.String()
	if _, err := service.Save(ctx, f.session, request, "reserved-revise-key"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("reserved revision=%v", err)
	}
	if _, err := service.Assign(ctx, f.session, id.String(), f.enrolmentA.String(), "reserved-assign-key"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("reserved assignment=%v", err)
	}
	if _, err := service.Unassign(ctx, f.session, id.String(), f.enrolmentA.String(), "reserved-unassign-key"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("reserved unassignment=%v", err)
	}
	request = OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.borrowed-activation", Payload: []byte(`{"StandardConfigurations":["` + identifier + `"]}`), EnrolmentIDs: []string{f.enrolmentA.String()}}
	if _, err := service.Save(ctx, f.session, request, "reserved-reference-key"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("reserved reference=%v", err)
	}
	var receipts, assignmentsAfter, revisionsAfter int
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_operator_receipts), (SELECT count(*) FROM mdm_declaration_assignments), (SELECT count(*) FROM mdm_declaration_revisions)`).Scan(&receipts, &assignmentsAfter, &revisionsAfter); err != nil || receipts != 0 || assignmentsAfter != assignmentsBefore || revisionsAfter != revisionsBefore {
		t.Fatalf("rejected mutation receipts=%d assignments=%d->%d revisions=%d->%d err=%v", receipts, assignmentsBefore, assignmentsAfter, revisionsBefore, revisionsAfter, err)
	}
}
