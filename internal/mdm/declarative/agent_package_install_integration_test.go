package declarative

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

const agentPackageCapabilityReport = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.package"],"activations":["com.apple.activation.simple"]}}}},"Errors":[]}`

func agentPackageTokens(ctx context.Context, t *testing.T, engine *PostgresEngine, id uuid.UUID) string {
	t.Helper()
	tokens, err := engine.Serve(ctx, declarativeRequest(id, endpointTokens, nil))
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		SyncTokens struct{ DeclarationsToken string }
	}
	if err := json.Unmarshal(tokens.Body, &response); err != nil || response.SyncTokens.DeclarationsToken == "" {
		t.Fatalf("tokens %s: %v", tokens.Body, err)
	}
	return response.SyncTokens.DeclarationsToken
}

func agentPackagePayload(ctx context.Context, t *testing.T, h *testdb.Harness, identifier string) string {
	t.Helper()
	var payload string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT revision.payload::text FROM mdm_declarations declaration JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id WHERE declaration.identifier=$1`, identifier).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func saveAgentPackage(ctx context.Context, t *testing.T, h *testdb.Harness, engine *PostgresEngine, id, delivery uuid.UUID) {
	t.Helper()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.SaveAgentPackageTx(ctx, tx, scope, id, delivery, nil, "https://example.invalid/manifest"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// AC1: an explicit agent delivery requests an automatic install on the wire,
// with its activation, and states no removal policy.
func TestAgentPackageDeliveryRequiresInstall(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	if err := serveStatus(ctx, t, engine, id, agentPackageCapabilityReport); err != nil {
		t.Fatal(err)
	}
	delivery := uuid.New()
	saveAgentPackage(ctx, t, h, engine, id, delivery)
	identifier := agentPackagePrefix + delivery.String()
	want := `{"ManifestURL": "https://example.invalid/manifest", "InstallBehavior": {"Install": "Required"}}`
	var equal bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT $1::jsonb=$2::jsonb`, agentPackagePayload(ctx, t, h, identifier), want).Scan(&equal); err != nil || !equal {
		t.Fatalf("stored payload %s want %s (%v)", agentPackagePayload(ctx, t, h, identifier), want, err)
	}
	// The device wire: the served declaration and its activation.
	served, err := engine.Serve(ctx, declarativeRequest(id, "declaration/configuration/"+identifier, nil))
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Identifier string
		Payload    map[string]any
	}
	if err := json.Unmarshal(served.Body, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Identifier != identifier {
		t.Fatalf("configuration identifier = %q, want %q", envelope.Identifier, identifier)
	}
	behaviour, _ := envelope.Payload["InstallBehavior"].(map[string]any)
	if behaviour["Install"] != "Required" || envelope.Payload["UninstallBehavior"] != nil {
		t.Fatalf("wire payload %s", served.Body)
	}
	activation, err := engine.Serve(ctx, declarativeRequest(id, "declaration/activation/"+identifier+".activation", nil))
	if err != nil {
		t.Fatalf("activation not served: %v", err)
	}
	var activationEnvelope struct {
		Payload struct {
			StandardConfigurations []string
		}
	}
	if err := json.Unmarshal(activation.Body, &activationEnvelope); err != nil {
		t.Fatalf("decode activation: %v", err)
	}
	if got := activationEnvelope.Payload.StandardConfigurations; len(got) != 1 || got[0] != envelope.Identifier {
		t.Fatalf("activation configurations = %q, want only %q", got, envelope.Identifier)
	}
}

// AC2: a configuration written with the key omitted is revised to Required
// through the normal save path, its declarations token changes, and a revision
// that states Install (or another origin) is left as it is.
func TestReconcileAgentPackageInstallBehavior(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	if err := serveStatus(ctx, t, engine, id, agentPackageCapabilityReport); err != nil {
		t.Fatal(err)
	}
	legacy, optional, stale := uuid.New(), uuid.New(), uuid.New()
	for _, delivery := range []uuid.UUID{legacy, optional, stale} {
		saveAgentPackage(ctx, t, h, engine, id, delivery)
	}
	legacyID, optionalID, staleID := agentPackagePrefix+legacy.String(), agentPackagePrefix+optional.String(), agentPackagePrefix+stale.String()
	// Append the old-shape revisions, with synthetic normal-delivery receipts.
	set := func(delivery uuid.UUID, identifier, payload, manifestURL string, current bool) {
		t.Helper()
		// Revisions are append-only: add the old-shape revision and select it.
		revision := uuid.New()
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_revisions (id, declaration_id, payload, payload_digest, server_token) SELECT $1, id, $3::jsonb, decode(repeat('00', 32), 'hex'), $4::text FROM mdm_declarations WHERE identifier=$2`, revision, identifier, payload, revision.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE identifier=$2`, revision, identifier); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_package_deliveries(id,enrolment_id,authentication_generation,route,declaration_id,manifest_url,manifest,package_url,package_sha256,package_size,chunk_sha256s,bundle_identifier,expected_version,requested_at)
SELECT $1,e.id,CASE WHEN $5::boolean THEN device.authentication_generation ELSE gen_random_uuid() END,'declaration',d.id,$4,'fixture'::bytea,'https://example.invalid/fixture.pkg',sha256('fixture'::bytea),7,'[]'::jsonb,d.identifier,'1',clock_timestamp()
FROM mdm_declarations d CROSS JOIN mdm_enrolments e JOIN mdm_devices device ON device.device_channel_id=e.device_channel_id
WHERE d.identifier=$2 AND e.id=$3`, delivery, identifier, id, manifestURL, current); err != nil {
			t.Fatal(err)
		}
	}
	set(legacy, legacyID, `{"ManifestURL":"https://example.invalid/legacy"}`, "https://example.invalid/legacy", true)
	set(optional, optionalID, `{"ManifestURL":"https://example.invalid/manifest","InstallBehavior":{"Install":"Optional"}}`, "https://example.invalid/manifest", true)
	set(stale, staleID, `{"ManifestURL":"https://example.invalid/stale"}`, "https://example.invalid/stale", false)
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolment_declarative_state WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if revised, err := engine.ReconcileAgentPackageInstallBehavior(ctx); err != nil || revised != 0 {
		t.Fatalf("reconciled a delivery while DDM was not enabled: revised=%d err=%v", revised, err)
	}
	if got := agentPackagePayload(ctx, t, h, legacyID); got != `{"ManifestURL": "https://example.invalid/legacy"}` {
		t.Fatalf("DDM-disabled package was made required: %s", got)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture explicit enable')`, id); err != nil {
		t.Fatal(err)
	}
	before := agentPackageTokens(ctx, t, engine, id)
	revised, err := engine.ReconcileAgentPackageInstallBehavior(ctx)
	if err != nil || revised != 1 {
		t.Fatalf("revised=%d err=%v", revised, err)
	}
	var equal bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT $1::jsonb='{"ManifestURL":"https://example.invalid/legacy","InstallBehavior":{"Install":"Required"}}'::jsonb`, agentPackagePayload(ctx, t, h, legacyID)).Scan(&equal); err != nil || !equal {
		t.Fatalf("legacy payload not revised: %s", agentPackagePayload(ctx, t, h, legacyID))
	}
	if got := agentPackagePayload(ctx, t, h, optionalID); got != `{"ManifestURL": "https://example.invalid/manifest", "InstallBehavior": {"Install": "Optional"}}` {
		t.Fatalf("deliberately optional item changed: %s", got)
	}
	if got := agentPackagePayload(ctx, t, h, staleID); got != `{"ManifestURL": "https://example.invalid/stale"}` {
		t.Fatalf("prior-generation delivery was made required: %s", got)
	}
	readQueue := func() (uuid.UUID, []byte) {
		t.Helper()
		var queueID uuid.UUID
		var queued []byte
		var count int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT queue.id, command.raw_payload, count(*) OVER () FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id WHERE queue.enrolment_id=$1 AND command.request_type='DeclarativeManagement' AND queue.state='queued' ORDER BY queue.queue_position DESC LIMIT 1`, id).Scan(&queueID, &queued, &count); err != nil || count != 1 {
			t.Fatalf("want one executable sync, got %d: %v", count, err)
		}
		return queueID, queued
	}
	queueID, queued := readQueue()
	after := agentPackageTokens(ctx, t, engine, id)
	var command struct{ Command struct{ Data []byte } }
	var data struct {
		SyncTokens struct{ DeclarationsToken string }
	}
	if err := plist.Unmarshal(queued, &command); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(command.Command.Data, &data); err != nil || after == before || data.SyncTokens.DeclarationsToken != after {
		t.Fatalf("queued sync token does not match the revised manifest: %v", err)
	}
	items, err := engine.Serve(ctx, declarativeRequest(id, endpointDeclarationItems, nil))
	if err != nil {
		t.Fatal(err)
	}
	var listed Manifest
	if err := json.Unmarshal(items.Body, &listed); err != nil || listed.DeclarationsToken != after {
		t.Fatalf("served list does not match the queued sync: %s (%v)", items.Body, err)
	}
	packageReply, err := engine.Serve(ctx, declarativeRequest(id, "declaration/configuration/"+legacyID, nil))
	if err != nil {
		t.Fatal(err)
	}
	var configuration struct {
		Identifier, ServerToken string
		Payload                 struct {
			ManifestURL     string
			InstallBehavior struct{ Install string }
		}
	}
	if err := json.Unmarshal(packageReply.Body, &configuration); err != nil || configuration.Identifier != legacyID || configuration.ServerToken == "" || configuration.Payload.ManifestURL != "https://example.invalid/legacy" || configuration.Payload.InstallBehavior.Install != "Required" {
		t.Fatalf("replacement package not served: %s (%v)", packageReply.Body, err)
	}
	if !slices.Contains(listed.Declarations.Configurations, Item{Identifier: legacyID, ServerToken: configuration.ServerToken}) || !hasManifestItem(listed.Declarations.Activations, legacyID+".activation") {
		t.Fatalf("replacement revision or activation missing from served list: %s", items.Body)
	}
	if tag, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_declaration_status_ingest SET manifest_recompute_failed_at=clock_timestamp() WHERE enrolment_id=$1`, id); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("fixture did not open sync debt: %v", err)
	}
	if err := engine.WithStatusSubscriptionsEnabled(true).ReconcileStatusSubscriptions(ctx); err != nil {
		t.Fatal(err)
	}
	if reused, _ := readQueue(); reused != queueID {
		t.Fatal("same-generation sweep replaced an undelivered sync for the same token")
	}
	if again, err := engine.ReconcileAgentPackageInstallBehavior(ctx); err != nil || again != 0 {
		t.Fatalf("second pass revised=%d err=%v", again, err)
	}
}
