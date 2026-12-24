package layercompose

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestLayerProfileDeclarativeDeliveryPublishesPairedActivation(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, e, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	layerCapabilityReport(ctx, t, h, e)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, e); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	session := layerSession(t, h, "admin")
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "privacy", ProfileRaw: q4Profile()}, "layer-declarative-profile"); err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var route, state string
	var configurations, activations int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT assignment.desired_route,assignment.transition_state,(SELECT count(*) FROM mdm_declarations declaration JOIN mdm_declaration_assignments assigned ON assigned.declaration_id=declaration.id WHERE assigned.enrolment_id=$1 AND declaration.origin='profile_route' AND declaration.declaration_type='com.apple.configuration.legacy'),(SELECT count(*) FROM mdm_declarations declaration JOIN mdm_declaration_assignments assigned ON assigned.declaration_id=declaration.id WHERE assigned.enrolment_id=$1 AND declaration.origin='profile_route' AND declaration.declaration_type='com.apple.activation.simple') FROM mdm_profile_assignments assignment WHERE assignment.enrolment_id=$1`, e).Scan(&route, &state, &configurations, &activations)
	if err != nil {
		t.Fatal(err)
	}
	if route != "declarative" || state != "declarative_apply_pending" || configurations != 1 || activations != 1 {
		t.Fatalf("declarative route=%s state=%s configurations=%d activations=%d", route, state, configurations, activations)
	}
}

func TestLayerSettlesAutomaticSyncAfterAllProfilePairs(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := t.Context()
	enrolment := layerEnrolment(t, h)
	for _, query := range []string{
		`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`,
		`UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`,
		`UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}'::jsonb WHERE id=$1`,
		`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`,
	} {
		if _, err := h.ApplicationPool().Exec(ctx, query, enrolment); err != nil {
			t.Fatal(err)
		}
	}
	layerCapabilityReport(ctx, t, h, enrolment)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at,manifest_recompute_failed_at,authentication_generation)
SELECT fact.enrolment_id, report.id, report.received_at, clock_timestamp(), report.authentication_generation
FROM mdm_declaration_status_facts fact JOIN mdm_declaration_status_reports report ON report.id=fact.report_id
WHERE fact.enrolment_id=$1 AND fact.path='management.client-capabilities'`, enrolment); err != nil {
		t.Fatal(err)
	}
	// Fail at the premature settlement even if the wrong immutable command
	// would later be replaced and only a correct queue entry would commit.
	if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION test_layer_sync_settled_after_pairs() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (SELECT count(*) FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id
     JOIN mdm_commands command ON command.id=queue.command_id WHERE queue.enrolment_id=NEW.enrolment_id AND command.request_type='DeclarativeManagement') <> 2 THEN
   RAISE EXCEPTION 'automatic sync settled before both profile pairs';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER test_layer_sync_settled_after_pairs BEFORE UPDATE ON mdm_declaration_status_ingest
FOR EACH ROW WHEN (OLD.manifest_recompute_failed_at IS NOT NULL AND NEW.manifest_recompute_failed_at IS NULL)
EXECUTE FUNCTION test_layer_sync_settled_after_pairs()`); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	author := NewAuthoring(h.ApplicationPool(), v, nil)
	session := layerSession(t, h, "admin")
	for index, raw := range [][]byte{q4Profile(), layerOpaqueProfile(t)} {
		key := []string{"layer-sync-privacy", "layer-sync-login"}[index]
		if _, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: key, ProfileRaw: raw}, key); err != nil {
			t.Fatal(err)
		}
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.example.test"})
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, enrolment); err != nil {
		t.Fatal(err)
	}
	var profileCommands, automaticCommands int
	var settled bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
 count(*) FILTER (WHERE ownership.queue_id IS NOT NULL), count(*) FILTER (WHERE ownership.queue_id IS NULL),
 (SELECT manifest_recompute_failed_at IS NULL FROM mdm_declaration_status_ingest WHERE enrolment_id=$1)
FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id
LEFT JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=queue.id
WHERE queue.enrolment_id=$1 AND command.request_type='DeclarativeManagement'`, enrolment).Scan(&profileCommands, &automaticCommands, &settled); err != nil || profileCommands != 2 || automaticCommands != 1 || !settled {
		t.Fatalf("want both profile-owned commands and one settled automatic sync, got %d / %d, settled=%t: %v", profileCommands, automaticCommands, settled, err)
	}
	var payload []byte
	var token string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT command.raw_payload, manifest.declarations_token
FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id
JOIN mdm_enrolment_declaration_manifests manifest ON manifest.enrolment_id=queue.enrolment_id
WHERE queue.enrolment_id=$1 AND command.request_type='DeclarativeManagement'
AND NOT EXISTS(SELECT 1 FROM mdm_profile_command_ownership ownership WHERE ownership.queue_id=queue.id)`, enrolment).Scan(&payload, &token); err != nil {
		t.Fatal(err)
	}
	var command struct{ Command struct{ Data []byte } }
	var data struct {
		SyncTokens struct{ DeclarationsToken string }
	}
	if err := plist.Unmarshal(payload, &command); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(command.Command.Data, &data); err != nil || data.SyncTokens.DeclarationsToken != token {
		t.Fatalf("automatic sync did not announce the committed manifest: %v", err)
	}
}

func TestLayerMissingProfileRouteActivationDoesNotEnterLegacyRepair(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name   string
		served bool
	}{{"queued", false}, {"in-flight", true}} {
		t.Run(scenario.name, func(t *testing.T) {
			h := layerHarness(t)
			ctx := context.Background()
			e := layerEnrolment(t, h)
			for _, sql := range []string{
				`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`,
				`UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`,
				`UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}'::jsonb WHERE id=$1`,
				`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`,
			} {
				if _, err := h.ApplicationPool().Exec(ctx, sql, e); err != nil {
					t.Fatal(err)
				}
			}
			layerCapabilityReport(ctx, t, h, e)
			v, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			a := NewAuthoring(h.ApplicationPool(), v, nil)
			if _, err := a.Create(ctx, layerSession(t, h, "admin"), AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "privacy", ProfileRaw: q4Profile()}, "layer-missing-activation"); err != nil {
				t.Fatal(err)
			}
			delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
			worker := NewWorker(h.ApplicationPool(), delivery, nil)
			if err := worker.Expand(ctx); err != nil {
				t.Fatal(err)
			}
			if err := worker.EvaluateEnrolment(ctx, e); err != nil {
				t.Fatal(err)
			}
			var assignment, evaluation, receipt, profile uuid.UUID
			var generation, layerGeneration int64
			var valid bool
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT a.id,a.generation,a.layer_generation,a.desired_profile_id,r.id,r.layer_evaluation_id,
a.owner='layer' AND a.desired_route='declarative' AND r.authority='layer_composition' AND r.actor_user_id IS NULL AND r.actor_session_id IS NULL AND r.layer_evaluation_id=head.accepted_evaluation_id AND r.authorised_profile_set_digest=unit.contributors_digest AND ev.status='selected' AND ev.generation=a.layer_generation
FROM mdm_profile_assignments a JOIN mdm_profile_intent_receipts r ON r.id=a.authority_receipt_id JOIN mdm_layer_units unit ON unit.profile_assignment_id=a.id JOIN mdm_layer_device_state head ON head.enrolment_id=a.enrolment_id JOIN mdm_layer_evaluations ev ON ev.id=r.layer_evaluation_id WHERE a.enrolment_id=$1`, e).Scan(&assignment, &generation, &layerGeneration, &profile, &receipt, &evaluation, &valid); err != nil || !valid {
				t.Fatalf("initial selected layer authority valid=%v err=%v", valid, err)
			}
			var oldQueue uuid.UUID
			var oldCommand, channel, configurationIdentifier, configurationToken, activationIdentifier, activationToken string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.id,c.command_uuid,enrolment.device_channel_id,configuration.identifier,cr.server_token,activation.identifier,ar.server_token FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_profile_assignments a ON a.id=o.assignment_id JOIN mdm_enrolments enrolment ON enrolment.id=a.enrolment_id JOIN mdm_declarations configuration ON configuration.id=a.profile_declaration_id JOIN mdm_declaration_revisions cr ON cr.id=configuration.current_revision_id JOIN mdm_declarations activation ON activation.identifier=configuration.identifier||'.activation' JOIN mdm_declaration_revisions ar ON ar.id=activation.current_revision_id WHERE a.id=$1`, assignment).Scan(&oldQueue, &oldCommand, &channel, &configurationIdentifier, &configurationToken, &activationIdentifier, &activationToken); err != nil {
				t.Fatal(err)
			}
			engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithProfileStatusObserver(delivery.ObserveDeclarationStatus)
			oldStatus, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"management.declarations": map[string]any{"activations": []any{map[string]any{"identifier": activationIdentifier, "server-token": activationToken, "active": true, "valid": "valid"}}, "configurations": []any{map[string]any{"identifier": configurationIdentifier, "server-token": configurationToken, "active": true, "valid": "valid"}}}}, "Errors": []any{}})
			if err != nil {
				t.Fatal(err)
			}
			sendOldStatus := func() {
				t.Helper()
				if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: e, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "status", Data: oldStatus, SignerCertificateDER: layerStatusSignerDER}); err != nil {
					t.Fatal(err)
				}
			}
			sendOldStatus()
			queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
			if scenario.served {
				first, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
				if err != nil || first.Command == nil || first.Command.UUID != oldCommand {
					t.Fatalf("serve predecessor apply: %#v %v", first, err)
				}
				next, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: oldCommand, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
				if err != nil || next.Command == nil || next.Command.RequestType != "ProfileList" {
					t.Fatalf("serve predecessor observation: %#v %v", next, err)
				}
			}
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.id,c.command_uuid FROM mdm_profile_command_ownership o JOIN mdm_profile_route_actions a ON a.id=o.action_id JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE o.assignment_id=$1 AND a.action='declarative_observation'`, assignment).Scan(&oldQueue, &oldCommand); err != nil {
				t.Fatalf("initial generation requires real ProfileList witness: %v", err)
			}
			var revisionDigest, contributorDigest []byte
			var manifestGeneration int64
			var manifestToken string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.accepted_revision_digest,unit.contributors_digest,m.manifest_generation,m.declarations_token FROM mdm_layer_device_state head JOIN mdm_layer_units unit ON unit.enrolment_id=head.enrolment_id JOIN mdm_enrolment_declaration_manifests m ON m.enrolment_id=head.enrolment_id WHERE head.enrolment_id=$1`, e).Scan(&revisionDigest, &contributorDigest, &manifestGeneration, &manifestToken); err != nil {
				t.Fatal(err)
			}
			// Remove only the paired assignment, not its immutable declaration or
			// revision, configuration, claim, receipt or accepted evaluation.
			deleted, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_declaration_assignments assigned USING mdm_declarations activation,mdm_declarations configuration,mdm_profile_assignments a WHERE a.id=$1 AND configuration.id=a.profile_declaration_id AND activation.identifier=configuration.identifier||'.activation' AND activation.origin='profile_route' AND activation.declaration_type='com.apple.activation.simple' AND assigned.declaration_id=activation.id AND assigned.enrolment_id=a.enrolment_id`, assignment)
			if err != nil || deleted.RowsAffected() != 1 {
				t.Fatalf("remove paired activation assignment: %v, %v", deleted, err)
			}
			// Fairness updated_at and a deduplicated trigger are the only permissible
			// Reconcile changes. Snapshot the actual delivery and authority surfaces.
			snapshot := func() string {
				t.Helper()
				var value string
				err := h.ApplicationPool().QueryRow(ctx, `SELECT jsonb_build_object(
'assignments',(SELECT jsonb_agg(to_jsonb(a)-'updated_at' ORDER BY a.id) FROM mdm_profile_assignments a WHERE enrolment_id=$1),
'receipts',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_profile_intent_receipts r WHERE assignment_id=$2),
'actions',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM mdm_profile_route_actions a WHERE assignment_id=$2),
'ownership',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.queue_id) FROM mdm_profile_command_ownership o WHERE assignment_id=$2),
'queue',(SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id) FROM mdm_enrolment_queue q WHERE enrolment_id=$1),
'declarations',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.id) FROM mdm_declarations d WHERE origin='profile_route'),
'revisions',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_declaration_revisions r JOIN mdm_declarations d ON d.id=r.declaration_id WHERE d.origin='profile_route'),
'declarationAssignments',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.declaration_id) FROM mdm_declaration_assignments a WHERE enrolment_id=$1),
'manifest',(SELECT to_jsonb(m) FROM mdm_enrolment_declaration_manifests m WHERE enrolment_id=$1),
'units',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.compile_unit) FROM mdm_layer_units u WHERE enrolment_id=$1),
'head',(SELECT to_jsonb(head) FROM mdm_layer_device_state head WHERE enrolment_id=$1))::text`, e, assignment).Scan(&value)
				if err != nil {
					t.Fatal(err)
				}
				return value
			}
			before := snapshot()
			for i := 0; i < 2; i++ {
				if err := delivery.Reconcile(ctx); err != nil {
					t.Fatalf("layer missing activation must not enter legacy repair: %v", err)
				}
				if after := snapshot(); after != before {
					t.Fatalf("legacy reconciliation mutated layer delivery: before=%s after=%s", before, after)
				}
			}
			var triggers int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_triggers WHERE kind='route' AND enrolment_id=$1`, e).Scan(&triggers); err != nil || triggers != 1 {
				t.Fatalf("deduplicated regeneration triggers=%d err=%v", triggers, err)
			}
			if err := worker.Expand(ctx); err != nil {
				t.Fatal(err)
			}
			// A real failure at the activation assignment write proves that the fresh
			// evaluation/receipt and configuration restoration roll back as one unit.
			if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION reject_recovery_activation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
IF EXISTS(SELECT 1 FROM mdm_declarations WHERE id=NEW.declaration_id AND origin='profile_route' AND declaration_type='com.apple.activation.simple') THEN RAISE EXCEPTION 'recovery activation write refused'; END IF; RETURN NEW; END $$;
CREATE TRIGGER reject_recovery_activation BEFORE INSERT ON mdm_declaration_assignments FOR EACH ROW EXECUTE FUNCTION reject_recovery_activation()`); err != nil {
				t.Fatal(err)
			}
			beforeAttempt := snapshot()
			if err := worker.EvaluateEnrolment(ctx, e); err == nil {
				t.Fatal("activation write refusal did not abort composer recovery")
			}
			if after := snapshot(); after != beforeAttempt {
				t.Fatalf("failed paired projection escaped transaction rollback: before=%s after=%s", beforeAttempt, after)
			}
			if _, err := h.MigrationPool().Exec(ctx, `DROP TRIGGER reject_recovery_activation ON mdm_declaration_assignments; DROP FUNCTION reject_recovery_activation()`); err != nil {
				t.Fatal(err)
			}
			if err := worker.EvaluateEnrolment(ctx, e); err != nil {
				t.Fatal(err)
			}
			var freshReceipt, freshEvaluation uuid.UUID
			var unit string
			var repairedGeneration, repairedLayerGeneration int64
			var key []byte
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT a.generation,a.layer_generation,r.id,r.layer_evaluation_id,u.compile_unit,r.idempotency_digest,
a.owner='layer' AND a.desired_route='declarative' AND a.desired_profile_id=$2 AND r.authority='layer_composition' AND r.actor_user_id IS NULL AND r.actor_session_id IS NULL AND r.generation=a.generation AND r.layer_evaluation_id=head.accepted_evaluation_id AND ev.status='selected' AND ev.generation=a.layer_generation AND head.accepted_generation=a.layer_generation AND head.accepted_revision_digest=$3 AND u.authority_generation=a.layer_generation AND u.last_changed_generation=a.layer_generation AND u.contributors_digest=$4 AND r.authorised_profile_set_digest=u.contributors_digest AND a.transition_state='declarative_apply_pending' AND a.effective_profile_id IS NULL
FROM mdm_profile_assignments a JOIN mdm_profile_intent_receipts r ON r.id=a.authority_receipt_id JOIN mdm_layer_units u ON u.profile_assignment_id=a.id JOIN mdm_layer_device_state head ON head.enrolment_id=a.enrolment_id JOIN mdm_layer_evaluations ev ON ev.id=r.layer_evaluation_id WHERE a.id=$1`, assignment, profile, revisionDigest, contributorDigest).Scan(&repairedGeneration, &repairedLayerGeneration, &freshReceipt, &freshEvaluation, &unit, &key, &valid); err != nil || !valid {
				t.Fatalf("recovered selected layer authority valid=%v err=%v", valid, err)
			}
			wantKey := sha256.Sum256([]byte("brewmdm.layer-receipt.v1\x00" + freshEvaluation.String() + "\x00" + unit))
			if repairedGeneration != generation+1 || repairedLayerGeneration != layerGeneration+1 || freshReceipt == receipt || freshEvaluation == evaluation || string(key) != string(wantKey[:]) {
				t.Fatalf("recovery must mint one fresh selected generation/evaluation/receipt with frozen key: %d/%d receipt=%s evaluation=%s", repairedGeneration, repairedLayerGeneration, freshReceipt, freshEvaluation)
			}
			var receipts, evaluations int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_intent_receipts WHERE assignment_id=$1),(SELECT count(*) FROM mdm_layer_evaluations WHERE enrolment_id=$2)`, assignment, e).Scan(&receipts, &evaluations); err != nil || receipts != 2 || evaluations != 2 {
				t.Fatalf("one committed recovery only: receipts=%d evaluations=%d err=%v", receipts, evaluations, err)
			}
			var queueState string
			var predecessor *uuid.UUID
			var currentActions int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state,a.blocking_predecessor_queue_id,(SELECT count(*) FROM mdm_profile_route_actions WHERE assignment_id=a.id AND generation=a.generation) FROM mdm_profile_assignments a JOIN mdm_enrolment_queue q ON q.id=$2 WHERE a.id=$1`, assignment, oldQueue).Scan(&queueState, &predecessor, &currentActions); err != nil {
				t.Fatal(err)
			}
			if scenario.served {
				if queueState != "in_flight" || predecessor == nil || *predecessor != oldQueue || currentActions != 0 {
					t.Fatalf("served predecessor must stay fenced without new work: state=%s predecessor=%v actions=%d", queueState, predecessor, currentActions)
				}
			} else if queueState != "parked" || predecessor != nil || currentActions != 1 {
				t.Fatalf("queued predecessor must retire, with one recovery action: state=%s predecessor=%v actions=%d", queueState, predecessor, currentActions)
			}
			manifest, err := engine.Serve(ctx, declarative.Request{EnrolmentID: e, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "declaration-items"})
			var parsed declarative.Manifest
			if err != nil || json.Unmarshal(manifest.Body, &parsed) != nil || len(parsed.Declarations.Configurations) != 1 || len(parsed.Declarations.Activations) != 1 {
				t.Fatalf("composer recovery must publish paired manifest: %s %v", manifest.Body, err)
			}
			// Recovery restores identical final content, so the manifest keeps its
			// original generation and declarations token.
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT manifest_generation=$2 AND declarations_token=$3 FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, e, manifestGeneration, manifestToken).Scan(&valid); err != nil || !valid {
				t.Fatalf("recovery changed manifest generation or token: valid=%v err=%v", valid, err)
			}
			// Status alone cannot establish effect. With stable content tokens it
			// may request a fresh repaired-generation ProfileList witness, but
			// the old generation's actual witness below must remain ineffective.
			sendOldStatus()
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT effective_profile_id IS NULL AND transition_state<>'effective' FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&valid); err != nil || !valid {
				t.Fatalf("stale status established repaired effect: valid=%v err=%v", valid, err)
			}
			// The repaired pair is now intact. Reconcile plus a second real worker
			// tick must leave receipts, generations, queue and manifest untouched.
			afterRecovery := snapshot()
			if err := delivery.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			if after := snapshot(); after != afterRecovery {
				t.Fatalf("second Reconcile plus tick produced another repair: before=%s after=%s", afterRecovery, after)
			}
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_triggers WHERE kind='route' AND enrolment_id=$1`, e).Scan(&triggers); err != nil || triggers != 0 {
				t.Fatalf("intact pair requested another recovery: triggers=%d err=%v", triggers, err)
			}
			// The actual old-generation ProfileList witness traverses the public
			// result observer, but cannot establish the repaired generation's effect.
			var profileIdentifier, profileUUID string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_identifier,profile_uuid::text FROM mdm_profiles WHERE id=$1`, profile).Scan(&profileIdentifier, &profileUUID); err != nil {
				t.Fatal(err)
			}
			staleList, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": profileIdentifier, "PayloadUUID": profileUUID, "Source": "Declarative Device Management"}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: oldCommand, Raw: staleList}); err != nil {
				t.Fatal(err)
			}
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT effective_profile_id IS NULL AND transition_state<>'effective' FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&valid); err != nil || !valid {
				t.Fatalf("old command ProfileList established repaired effect: valid=%v err=%v", valid, err)
			}
		})
	}
}
