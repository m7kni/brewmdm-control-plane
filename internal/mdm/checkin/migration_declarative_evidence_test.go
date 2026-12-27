package checkin

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

const migrationClientCapabilities = `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.app.managed","com.apple.configuration.management.status-subscriptions","com.apple.configuration.management.test"]},"status-items":["management.declarations","app.managed.list"]}}`

func TestADEMigrationDeclarativeReadiness(t *testing.T) {
	t.Parallel()
	for name, prove := range map[string]func(context.Context, *testing.T, *ownedCheckinGraph, *declarative.PostgresEngine, *profiles.PostgresStore, uuid.UUID){
		"configuration-item-error":    proveMigrationConfigurationEvidence,
		"app-reported-by-declaration": proveMigrationAppReportedByDeclaration,
		"assigned-but-not-advertised": proveMigrationUnadvertisedRequirements,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, profileStore := newMigrationConnectGraph(t)
			f := graph.f
			assignment := seedOwnedADEAssignmentWithReplay(t, graph, time.Now().Add(time.Hour), []string{"SERIAL"}, migrationPhoneReplay)
			seedOwnedIssuedBridge(t, graph, assignment, f.cert)
			engine := declarative.NewPostgresEngine(f.pool, false).WithStatusSubscriptionsEnabled(true)
			graph.service.WithDeclarativeEngine(engine)
			requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "SerialNumber": "SERIAL", "ProductName": "iPhone17,1", "OSVersion": "27.0"}, http.StatusOK)
			sendAwaiting(ctx, t, graph, "readiness")
			id, ade := readADEBit(ctx, t, graph)
			if !ade {
				t.Fatal("signed activation did not produce an ADE enrolment")
			}
			if err := engine.Enable(ctx, id, "migration readiness fixture"); err != nil {
				t.Fatal(err)
			}
			migrationStatus(ctx, t, graph, []byte(`{"StatusItems":{"management.client-capabilities":`+migrationClientCapabilities+`},"Errors":[]}`))
			prove(ctx, t, graph, engine, profileStore, id)
		})
	}
}

func migrationDeclarationReport(t *testing.T, manifest declarative.Manifest, full bool, apps []map[string]string) []byte {
	t.Helper()
	entries := map[string][]map[string]any{}
	for class, items := range map[string][]declarative.Item{"activations": manifest.Declarations.Activations, "assets": manifest.Declarations.Assets, "configurations": manifest.Declarations.Configurations, "management": manifest.Declarations.Management} {
		entries[class] = []map[string]any{}
		for _, item := range items {
			entries[class] = append(entries[class], map[string]any{"identifier": item.Identifier, "server-token": item.ServerToken, "active": true, "valid": "valid"})
		}
	}
	items := map[string]any{"management.declarations": entries}
	if full {
		items["management.client-capabilities"] = json.RawMessage(migrationClientCapabilities)
	}
	if apps != nil {
		items["app.managed.list"] = apps
	}
	raw, err := json.Marshal(map[string]any{"StatusItems": items, "Errors": []any{}, "FullReport": full})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func proveMigrationConfigurationEvidence(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, engine *declarative.PostgresEngine, _ *profiles.PostgresStore, enrolment uuid.UUID) {
	t.Helper()
	request := declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.migration-configuration", Payload: []byte(`{"Echo":"initial"}`), EnrolmentIDs: []uuid.UUID{enrolment}}
	id, err := engine.Save(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	manifest := migrationManifest(ctx, t, graph)
	initialToken := migrationConfigurationToken(manifest, request.Identifier)
	if initialToken == "" {
		t.Fatal("manifest omitted the assigned configuration")
	}
	assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, false)
	positive := migrationDeclarationReport(t, manifest, true, nil)
	migrationStatus(ctx, t, graph, positive)
	assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, true)
	migrationStatus(ctx, t, graph, []byte(`{"StatusItems":{},"Errors":[]}`))
	assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, true)
	before := migrationOrdinaryFactReport(ctx, t, graph, enrolment, "management.declarations")
	migrationStatus(ctx, t, graph, []byte(`{"StatusItems":{},"Errors":[{"StatusItem":"management.declarations"}]}`))
	assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, false)
	if after := migrationOrdinaryFactReport(ctx, t, graph, enrolment, "management.declarations"); before != after {
		t.Fatal("item error changed the ordinary declaration status projection")
	}
	// A receipt for previously seen content does not become new evidence.
	migrationStatus(ctx, t, graph, positive)
	assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, false)
	request.DeclarationID = id
	request.EnrolmentIDs = nil
	request.Payload = []byte(`{"Echo":"revised"}`)
	if _, err = engine.Save(ctx, request); err != nil {
		t.Fatal(err)
	}
	current := migrationManifest(ctx, t, graph)
	if token := migrationConfigurationToken(current, request.Identifier); token == "" || token == initialToken {
		t.Fatal("the assigned configuration did not get a new revision")
	}
	migrationStatus(ctx, t, graph, migrationDeclarationReport(t, current, true, nil))
	assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, true)
}

func proveMigrationAppReportedByDeclaration(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, engine *declarative.PostgresEngine, _ *profiles.PostgresStore, enrolment uuid.UUID) {
	t.Helper()
	const bundle = "com.example.migration-app"
	request := declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.app.managed", Identifier: bundle, Payload: []byte(`{"BundleID":"com.example.migration-app","InstallBehavior":{"Install":"Required","License":{"Assignment":"Device"}}}`), EnrolmentIDs: []uuid.UUID{enrolment}}
	id, err := engine.Save(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	prior := migrationManifest(ctx, t, graph)
	priorToken := migrationConfigurationToken(prior, bundle)
	if priorToken == "" {
		t.Fatal("manifest omitted the assigned app")
	}
	reported := func(declaration, state string) []map[string]string {
		return []map[string]string{{"identifier": bundle, "declaration-identifier": declaration, "state": state}}
	}
	// Each step names itself, so a failure says which refusal or release broke.
	step := func(name string, want bool) {
		t.Helper()
		t.Run(name, func(t *testing.T) { assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, want) })
	}
	step("no-app-list", false)
	// A missing, still installing, failed or differently attributed app holds.
	for name, app := range map[string][]map[string]string{
		"installing":        reported(bundle, "installing"),
		"failed":            reported(bundle, "failed"),
		"other-declaration": reported("com.example.other-declaration", "managed"),
	} {
		migrationStatus(ctx, t, graph, migrationDeclarationReport(t, prior, true, app))
		step("holds-"+name, false)
	}
	// Installed and managed under the assigned declaration identifier.
	migrationStatus(ctx, t, graph, migrationDeclarationReport(t, prior, true, reported(bundle, "managed")))
	step("managed-under-declaration", true)
	// Apple reports no revision for an app, so a newer assigned revision does
	// not withdraw it: the next update corrects the older one.
	request.DeclarationID = id
	request.EnrolmentIDs = nil
	request.Payload = []byte(`{"BundleID":"com.example.migration-app","InstallBehavior":{"License":{"Assignment":"Device"}}}`)
	if _, err = engine.Save(ctx, request); err != nil {
		t.Fatal(err)
	}
	current := migrationManifest(ctx, t, graph)
	if token := migrationConfigurationToken(current, bundle); token == "" || token == priorToken {
		t.Fatal("manifest did not advance the assigned app revision")
	}
	step("newer-revision-not-checked", true)
	// An item error means the device could not return the list: the earlier
	// observation is no longer usable, even though its raw fact is retained.
	migrationStatus(ctx, t, graph, []byte(`{"StatusItems":{},"Errors":[{"StatusItem":"app.managed.list"}]}`))
	step("list-unavailable", false)
	migrationStatus(ctx, t, graph, migrationDeclarationReport(t, current, true, reported(bundle, "managed")))
	step("managed-again", true)
	// A later full report that no longer lists the app withdraws it.
	migrationStatus(ctx, t, graph, migrationDeclarationReport(t, current, true, nil))
	step("app-withdrawn", false)
}

func proveMigrationUnadvertisedRequirements(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, engine *declarative.PostgresEngine, profileStore *profiles.PostgresStore, enrolment uuid.UUID) {
	t.Helper()
	const identifier = "com.example.migration-configuration"
	if _, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: identifier, Payload: []byte(`{"Echo":"required"}`), EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		t.Fatal(err)
	}
	const activation = "com.example.migration-configuration.activation"
	if _, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: activation, Payload: []byte(`{"StandardConfigurations":["com.example.migration-configuration"]}`), EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		t.Fatal(err)
	}
	manifest := migrationManifest(ctx, t, graph)
	if migrationConfigurationToken(manifest, identifier) == "" {
		t.Fatal("manifest omitted the assigned requirement before capability changed")
	}
	migrationStatus(ctx, t, graph, migrationDeclarationReport(t, manifest, true, nil))
	assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, true)
	t.Run("partially-filtered", func(t *testing.T) {
		migrationStatus(ctx, t, graph, []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}},"Errors":[]}`))
		partial := migrationManifest(ctx, t, graph)
		if migrationConfigurationToken(partial, identifier) != "" || len(partial.Declarations.Activations) != 1 || partial.Declarations.Activations[0].Identifier != activation {
			t.Fatal("expected only the still-advertised activation")
		}
		assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, false)
	})
	migrationStatus(ctx, t, graph, []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{}}}},"Errors":[]}`))
	if migrationConfigurationToken(migrationManifest(ctx, t, graph), identifier) != "" {
		t.Fatal("manifest still serves the now-unadvertised requirement")
	}
	worker := layercompose.NewWorker(graph.f.pool, profileStore, nil)
	if worker == nil {
		t.Fatal("profile composition fixture unavailable")
	}
	t.Cleanup(func() { _ = worker.Close() })
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	sweeper := NewHeldReleaseSweeper(graph.f.h.ApplicationPool(), true, true)
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")
	assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, false)
	backdateHold(ctx, t, graph, enrolment, 16*time.Minute)
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	queued := assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "incomplete", "")
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "incomplete", queued)
}

func migrationConfigurationToken(manifest declarative.Manifest, identifier string) string {
	for _, item := range manifest.Declarations.Configurations {
		if item.Identifier == identifier {
			return item.ServerToken
		}
	}
	return ""
}

func assertMigrationDeclarativeReadiness(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID, want bool) {
	t.Helper()
	tx, err := graph.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		t.Fatal(err)
	}
	if got, err := declarative.MigrationDeclarationsInstalled(ctx, tx, enrolment); err != nil || got != want {
		t.Fatalf("declarative migration readiness = %t, want %t: %v", got, want, err)
	}
}

func migrationOrdinaryFactReport(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID, path string) uuid.UUID {
	t.Helper()
	var report uuid.UUID
	if err := graph.f.pool.QueryRow(ctx, `SELECT report_id FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path=$2`, enrolment, path).Scan(&report); err != nil {
		t.Fatal(err)
	}
	return report
}
