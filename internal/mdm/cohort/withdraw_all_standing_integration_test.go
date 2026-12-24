package cohort

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedDeclarativeWithdrawalCapabilities(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment uuid.UUID) {
	t.Helper()
	seedClientCapabilities(ctx, t, h, enrolment, `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}`)
}

func seedClientCapabilities(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment uuid.UUID, capabilities string) {
	t.Helper()
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$2::jsonb WHERE id=$1`, enrolment, capabilities); err != nil {
		t.Fatal(err)
	}
	report := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
SELECT $2,e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256($2::uuid::text::bytea),d.authentication_generation
FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, enrolment, report); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at)
VALUES($1,'management.client-capabilities','management.client-capabilities',$2::jsonb,$3,clock_timestamp())
ON CONFLICT(enrolment_id,path) DO UPDATE SET value=EXCLUDED.value,report_id=EXCLUDED.report_id,observed_at=EXCLUDED.observed_at`, enrolment, capabilities, report); err != nil {
		t.Fatal(err)
	}
}

func TestWithdrawAllRetractsNativeFleetDeclarationClaims(t *testing.T) {
	t.Parallel()
	service, h, owner, request, cohortDevice := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	author := layercompose.NewAuthoring(pool, service.profileValidator, nil)
	service.WithMaterializer(Materializer{Profiles: author, Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(request.Workloads[0].SourceID)
	workload := request.Workloads[0].ID

	// Materialise a cohort grant on cohortDevice, and a direct assignment on
	// directDevice.
	published, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := service.Publish(ctx, owner, published.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	var item string
	if err = pool.QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1`, publication.ID).Scan(&item); err != nil {
		t.Fatal(err)
	}
	if err = service.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	directDevice := withdrawalDevice(t, h, owner, "server")
	if err = engine.Assign(ctx, declaration, directDevice); err != nil {
		t.Fatal(err)
	}

	// Enable declarative management on fleetDevice and reconcile a standing
	// native fleet claim onto it without taking over cohort or direct rows.
	fleetDevice := withdrawalDevice(t, h, owner, "server")
	seedDeclarativeWithdrawalCapabilities(ctx, t, h, fleetDevice)
	if err = engine.Enable(ctx, fleetDevice, "withdraw-all-standing-enable"); err != nil {
		t.Fatal(err)
	}
	standing, err := author.CreateStandingDeclaration(ctx, owner, layercompose.StandingDeclarationInput{
		DisplayName:   "Fleet baseline activation",
		DeclarationID: declaration,
	}, "withdraw-all-standing-create-1")
	if err != nil || standing.State != "claim" {
		t.Fatalf("create standing declaration: %+v err=%v", standing, err)
	}
	if _, err = engine.ReconcileStatusSubscriptionsCount(ctx); err != nil {
		t.Fatal(err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND standing_assignment_id=$3 AND cohort_workload_id IS NULL`, declaration, fleetDevice, standing.AssignmentID); got != 1 {
		t.Fatalf("fleetDevice standing-owned assignments=%d, want 1", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration); got != 3 {
		t.Fatalf("total declaration assignments before withdrawal=%d, want 3", got)
	}

	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	view, err := withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String()})
	if err != nil || view.Devices != 3 || view.Targets != (WithdrawalCounts{Direct: 1, Layer: 1, Cohort: 1}) || !validSetToken(view.SetToken) {
		t.Fatalf("withdrawal preview=%+v err=%v", view, err)
	}
	withdrawalReq := WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID, SetToken: view.SetToken}
	result, err := withdrawer.WithdrawAll(ctx, owner, withdrawalReq, "withdraw-all-standing-key-1")
	if err != nil {
		t.Fatalf("WithdrawAll with native fleet claim: %v", err)
	}
	if result.PreviewedDevices != 3 || result.Withdrawn != (WithdrawalCounts{Direct: 1, Layer: 1, Cohort: 1}) || result.PublicationID == nil || result.PreviewID != preview.ID {
		t.Fatalf("result=%+v", result)
	}

	wire, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		TargetOutcomes []map[string]string `json:"targetOutcomes"`
	}
	if err := json.Unmarshal(wire, &receipt); err != nil {
		t.Fatal(err)
	}
	wantOutcomes := []map[string]string{
		{"kind": "direct", "targetId": directDevice.String()},
		{"kind": "layer", "targetId": standing.AssignmentID.String()},
		{"kind": "cohort", "targetId": cohortDevice.String(), "workloadId": workload},
	}
	if !reflect.DeepEqual(receipt.TargetOutcomes, wantOutcomes) {
		t.Fatalf("withdrawal target outcomes=%v, want %v", receipt.TargetOutcomes, wantOutcomes)
	}

	// Standing claim is retracted, direct assignment is gone, and cohort head is
	// withdrawn.
	var claimState string
	if err = pool.QueryRow(ctx, `SELECT r.state FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.id=$1`, standing.AssignmentID).Scan(&claimState); err != nil || claimState != "retracted" {
		t.Fatalf("standing claim state=%q err=%v, want retracted", claimState, err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND cohort_workload_id IS NULL AND standing_assignment_id IS NULL`, declaration); got != 0 {
		t.Fatalf("direct assignments left=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2 AND standing_assignment_id=$3`, declaration, directDevice, standing.AssignmentID); got != 0 {
		t.Fatalf("fleet claim reassigned the directly targeted device during withdrawal: %d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$1 AND desired_present`, workload); got != 0 {
		t.Fatalf("desired cohort heads left=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_configuration_withdrawal_receipts)+(SELECT count(*) FROM audit_events WHERE event_type=$1)`, string(audit.MDMConfigurationWithdrawn)); got != 2 {
		t.Fatalf("one receipt and one audit event, got %d together", got)
	}

	// A follow-up preview sees zero remaining targets immediately.
	emptyView, err := withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String()})
	if err != nil || emptyView.Devices != 0 || emptyView.Targets != (WithdrawalCounts{}) {
		t.Fatalf("post-withdrawal preview=%+v err=%v", emptyView, err)
	}

	// Materialising the cohort withdrawal and running the standing sweep removes
	// the cohort-owned and standing-owned rows and drops the declaration from
	// fleetDevice's manifest.
	var withdrawalItem string
	if err = pool.QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o WHERE o.revision_id IN (SELECT id FROM mdm_cohort_desired_revisions WHERE publication_id=$1) AND NOT o.desired_present`, *result.PublicationID).Scan(&withdrawalItem); err != nil {
		t.Fatal(err)
	}
	if err = service.MaterialiseOne(ctx, withdrawalItem); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.ReconcileStatusSubscriptionsCount(ctx); err != nil {
		t.Fatal(err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration); got != 0 {
		t.Fatalf("assignments left after materialisation and sweep=%d", got)
	}
	var identifier, manifest string
	if err = pool.QueryRow(ctx, `SELECT identifier FROM mdm_declarations WHERE id=$1`, declaration).Scan(&identifier); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, `SELECT manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, fleetDevice).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(manifest, `"`+identifier+`"`) {
		t.Fatalf("withdrawn fleet declaration %q still listed in manifest: %s", identifier, manifest)
	}
}

func TestWithdrawAllRetractsUnreconciledNativeFleetClaimAndStillRefusesNonFleetDeclarationClaim(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	author := layercompose.NewAuthoring(pool, service.profileValidator, nil)
	service.WithMaterializer(Materializer{Profiles: author, Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(request.Workloads[0].SourceID)

	// Unreconciled all-devices native claim (no devices evaluated yet) withdraws
	// cleanly with 0 devices and 1 layer target.
	standing, err := author.CreateStandingDeclaration(ctx, owner, layercompose.StandingDeclarationInput{
		DisplayName:   "Unreconciled fleet declaration",
		DeclarationID: declaration,
	}, "withdraw-all-unreconciled-standing")
	if err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	view, err := withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String()})
	if err != nil || view.Devices != 0 || view.Targets != (WithdrawalCounts{Layer: 1}) {
		t.Fatalf("unreconciled standing preview=%+v err=%v", view, err)
	}
	result, err := withdrawer.WithdrawAll(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID, SetToken: view.SetToken}, "withdraw-all-unreconciled-key")
	if err != nil || result.PreviewedDevices != 0 || result.Withdrawn != (WithdrawalCounts{Layer: 1}) || result.PublicationID != nil {
		t.Fatalf("unreconciled standing withdrawal=%+v err=%v", result, err)
	}
	var state string
	if err = pool.QueryRow(ctx, `SELECT r.state FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.id=$1`, standing.AssignmentID).Scan(&state); err != nil || state != "retracted" {
		t.Fatalf("unreconciled standing claim state=%q err=%v", state, err)
	}

	// A non-fleet (group) layer claim citing a declaration still fails closed
	// with ErrLayerClaimCited.
	group := uuid.New()
	groupDigest := sha256.Sum256([]byte("cited group"))
	if _, err = pool.Exec(ctx, `WITH seeded AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Cited group',1,$2,clock_timestamp(),clock_timestamp()) RETURNING id
)
INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
SELECT id,1,'Cited group',$3,$2,clock_timestamp() FROM seeded`, group, owner.UserID, groupDigest[:]); err != nil {
		t.Fatal(err)
	}
	nonFleet := uuid.New()
	claimDigest := sha256.Sum256([]byte("non-fleet cited claim"))
	if _, err = pool.Exec(ctx, `WITH assignment AS (
 INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)
 VALUES($1,'native-declaration','group',$2,'Cited group claim',1,$3,clock_timestamp()) RETURNING id
)
INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,declaration_revision_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
SELECT assignment.id,1,'claim',d.current_revision_id,$3,$4,$5,$5,clock_timestamp() FROM assignment JOIN mdm_declarations d ON d.id=$6`,
		nonFleet, group, owner.UserID, owner.ID, claimDigest[:], declaration); err != nil {
		t.Fatal(err)
	}
	if _, err = withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String()}); !errors.Is(err, ErrLayerClaimCited) {
		t.Fatalf("non-fleet cited claim PreviewWithdrawal=%v, want ErrLayerClaimCited", err)
	}
	freshPreview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = withdrawer.WithdrawAll(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: freshPreview.ID, SetToken: strings.Repeat("0", 64)}, "withdraw-all-cited-group-key"); !errors.Is(err, ErrLayerClaimCited) {
		t.Fatalf("non-fleet cited claim WithdrawAll=%v, want ErrLayerClaimCited", err)
	}
}
