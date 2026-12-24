package cohort

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// withdrawalDevice adds one more fully targetable server Mac to the fixture
// database: enrolment, rights, authenticated issuance with a cohort role, a
// verified agent correlation and fresh facts.
func withdrawalDevice(t *testing.T, h *testdb.Harness, owner auth.Session, role string) uuid.UUID {
	t.Helper()
	ctx := t.Context()
	pool := h.ApplicationPool()
	enrolment, endpoint, generation := uuid.New(), uuid.New(), uuid.New()
	channel := "withdraw-" + uuid.NewString()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)VALUES($1,'macos','Mac','macOS','27.0',$2)`, channel, generation)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,true)`, enrolment, channel)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask)VALUES($1,8191)`, enrolment)
	issuance, cert := seedIssuance(t, h, owner, channel)
	if err := AnnotateProfileRole(ctx, pool, owner, issuance, role); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, cert)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at)VALUES($1,'Withdrawal Mac '||gen_random_uuid()::text,'test','active','macos','/opt/homebrew',$2,clock_timestamp())`, endpoint, owner.UserID)
	digest := sha256.Sum256([]byte(endpoint.String()))
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, digest[:])
	observation := uuid.New()
	collected := time.Now().UTC().Add(-time.Minute)
	exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)VALUES($1,$2,$3,$3,$4,'{"operatingSystem":{"version":"27.0"}}')`, observation, endpoint, collected, digest[:])
	exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)VALUES($1,$2,$3,$3)`, endpoint, observation, collected)
	return enrolment
}

func newTestWithdrawer(service *Service) (*Withdrawer, error) {
	appender := audit.NewPostgresAppender()
	return NewWithdrawer(service, appender, declarative.NewOperatorService(service.pool, appender, false))
}

// withdrawCurrent reads the exact target set first, as the console does, and
// withdraws with its token.
func withdrawCurrent(ctx context.Context, w *Withdrawer, session auth.Session, request WithdrawalRequest, key string) (WithdrawalResult, error) {
	view, err := w.PreviewWithdrawal(ctx, session, request)
	if err != nil {
		view.SetToken = strings.Repeat("0", 64)
	}
	request.SetToken = view.SetToken
	return w.WithdrawAll(ctx, session, request, key)
}

func withdrawalCount(ctx context.Context, t *testing.T, h *testdb.Harness, query string, args ...any) int {
	t.Helper()
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, query, args...).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestWithdrawAllRemovesDirectAndCohortDeclarationTargetsAsOneAuditedOperation(t *testing.T) {
	t.Parallel()
	service, h, owner, request, cohortDevice := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(request.Workloads[0].SourceID)
	workload := request.Workloads[0].ID

	// A cohort grant, materialised to a cohort-owned native assignment.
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
	// A direct assignment on a second device.
	direct := withdrawalDevice(t, h, owner, "server")
	if err = engine.Assign(ctx, declaration, direct); err != nil {
		t.Fatal(err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration); got != 2 {
		t.Fatalf("assignments before withdrawal=%d, want cohort-owned plus direct", got)
	}

	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	key := "withdraw-all-declaration-key"
	view, err := withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String()})
	if err != nil || view.Devices != 2 || view.Targets != (WithdrawalCounts{Direct: 1, Cohort: 1}) || !validSetToken(view.SetToken) {
		t.Fatalf("withdrawal preview=%+v err=%v", view, err)
	}
	withdrawalReq := WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID, SetToken: view.SetToken}
	result, err := withdrawer.WithdrawAll(ctx, owner, withdrawalReq, key)
	if err != nil {
		t.Fatal(err)
	}
	if result.PreviewedDevices != view.Devices {
		t.Fatalf("withdrawn devices %d differ from the preview's %d", result.PreviewedDevices, view.Devices)
	}
	if result.PreviewedDevices != 2 || result.Withdrawn != (WithdrawalCounts{Direct: 1, Cohort: 1}) || result.PublicationID == nil || result.PreviewID != preview.ID {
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
		{"kind": "direct", "targetId": direct.String()},
		{"kind": "cohort", "targetId": cohortDevice.String(), "workloadId": workload},
	}
	if !reflect.DeepEqual(receipt.TargetOutcomes, wantOutcomes) {
		t.Fatalf("withdrawal target outcomes=%v, want %v", receipt.TargetOutcomes, wantOutcomes)
	}

	// Zero desired targets: no direct assignment, no present cohort head.
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND cohort_workload_id IS NULL`, declaration); got != 0 {
		t.Fatalf("direct assignments left=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$1 AND desired_present`, workload); got != 0 {
		t.Fatalf("desired cohort heads left=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$1 AND NOT desired_present AND enrolment_id=$2`, workload, cohortDevice); got != 1 {
		t.Fatalf("withdrawn cohort head=%d", got)
	}
	// One receipt and one audit event for the whole operation.
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_configuration_withdrawal_receipts`); got != 1 {
		t.Fatalf("receipts=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM audit_events WHERE event_type=$1`, string(audit.MDMConfigurationWithdrawn)); got != 1 {
		t.Fatalf("audit events=%d", got)
	}
	var subject uuid.UUID
	var devices, directTargets, cohortTargets int
	if err = pool.QueryRow(ctx, `SELECT subject_id,(data->>'devices')::int,(data->>'directTargets')::int,(data->>'cohortTargets')::int FROM audit_events WHERE event_type=$1`, string(audit.MDMConfigurationWithdrawn)).Scan(&subject, &devices, &directTargets, &cohortTargets); err != nil || subject.String() != result.ReceiptID || devices != 2 || directTargets != 1 || cohortTargets != 1 {
		t.Fatalf("audit subject=%s devices=%d direct=%d cohort=%d err=%v", subject, devices, directTargets, cohortTargets, err)
	}
	// The direct unassign wrote what a single operator unassign writes for that
	// enrolment: its receipt and the mdm.declaration.unassigned entry.
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='unassign' AND actor_user_id=$1`, owner.UserID); got != 1 {
		t.Fatalf("per-target operator receipts=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM audit_events WHERE event_type='mdm.declaration.unassigned' AND subject_id=$1 AND data->>'declarationId'=$2`, direct, declaration.String()); got != 1 {
		t.Fatalf("per-target unassigned audit entries=%d", got)
	}
	// A withdrawn workload is no longer offered as a current workload.
	choices, err := service.Choices(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, offered := range choices.Workloads {
		if offered.ID == workload {
			t.Fatalf("withdrawn workload still offered as current: %+v", offered)
		}
	}
	// The spent preview is refused by publish, never replayed as accepted.
	if _, err = service.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish of a withdrawn preview=%v, want conflict", err)
	}
	// The configuration and its revisions are kept.
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_declarations WHERE id=$1 AND current_revision_id IS NOT NULL)+(SELECT count(*) FROM mdm_declaration_revisions WHERE declaration_id=$1)`, declaration); got != 2 {
		t.Fatalf("configuration and revisions=%d", got)
	}
	// The withdrawal grant materialises through the ordinary worker and removes
	// the cohort-owned native assignment.
	var withdrawal string
	if err = pool.QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o WHERE o.revision_id IN (SELECT id FROM mdm_cohort_desired_revisions WHERE publication_id=$1) AND NOT o.desired_present`, *result.PublicationID).Scan(&withdrawal); err != nil {
		t.Fatal(err)
	}
	if err = service.MaterialiseOne(ctx, withdrawal); err != nil {
		t.Fatal(err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration); got != 0 {
		t.Fatalf("assignments after materialisation=%d", got)
	}

	// Replay with the same key withdraws nothing twice.
	replay, err := withdrawer.WithdrawAll(ctx, owner, withdrawalReq, key)
	if err != nil || replay.ReceiptID != result.ReceiptID || replay.PreviewedDevices != result.PreviewedDevices || replay.Withdrawn != result.Withdrawn {
		t.Fatalf("replay=%+v err=%v", replay, err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_configuration_withdrawal_receipts)+(SELECT count(*) FROM audit_events WHERE event_type=$1)+(SELECT count(*) FROM mdm_cohort_publications)+(SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='unassign')`, string(audit.MDMConfigurationWithdrawn)); got != 5 {
		t.Fatalf("replay wrote receipts, events or publications=%d", got)
	}
	// A spent preview is not a token for a different key, and a key is not
	// reusable for a different request.
	if _, err = withdrawer.WithdrawAll(ctx, owner, withdrawalReq, "withdraw-all-another-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("spent preview with another key=%v", err)
	}
	different := withdrawalReq
	different.SetToken = strings.Repeat("a", 64)
	if _, err = withdrawer.WithdrawAll(ctx, owner, different, key); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("key reused for a different request=%v", err)
	}
}

func TestWithdrawAllRefusesAStalePreviewAndChangesNothing(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(request.Workloads[0].SourceID)
	first := withdrawalDevice(t, h, owner, "server")
	if err = engine.Assign(ctx, declaration, first); err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	staleView, err := withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String()})
	if err != nil || staleView.Devices != 1 {
		t.Fatalf("preview=%+v err=%v", staleView, err)
	}
	// A direct target appears after both previews were taken.
	second := withdrawalDevice(t, h, owner, "server")
	if err = engine.Assign(ctx, declaration, second); err != nil {
		t.Fatal(err)
	}
	// The set token is stale even against a fresh cohort preview...
	fresh, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = withdrawer.WithdrawAll(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: fresh.ID, SetToken: staleView.SetToken}, "withdraw-all-token-stale-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale set token=%v, want conflict", err)
	}
	// ...and the cohort preview is stale even against the current set token.
	if _, err = withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID}, "withdraw-all-stale-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale preview=%v, want conflict", err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration); got != 2 {
		t.Fatalf("stale withdrawal changed assignments=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_configuration_withdrawal_receipts)+(SELECT count(*) FROM audit_events WHERE event_type=$1)+(SELECT count(*) FROM mdm_cohort_publications)+(SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='unassign')`, string(audit.MDMConfigurationWithdrawn)); got != 0 {
		t.Fatalf("stale withdrawal leaked=%d", got)
	}
	// A fresh preview and token of the same state are accepted.
	result, err := withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: fresh.ID}, "withdraw-all-fresh-key")
	if err != nil || result.PreviewedDevices != 2 || result.Withdrawn.Direct != 2 || result.PublicationID != nil {
		t.Fatalf("fresh result=%+v err=%v", result, err)
	}
	// Two direct unassigns wrote two operator receipts and two audit entries.
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='unassign')+(SELECT count(*) FROM audit_events WHERE event_type='mdm.declaration.unassigned')`); got != 4 {
		t.Fatalf("per-target records=%d", got)
	}
	// A direct-only withdrawal creates no publication, and publish still
	// refuses its spent preview.
	if _, err = service.Publish(ctx, owner, fresh.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish of a withdrawn preview=%v, want conflict", err)
	}
}

func TestWithdrawAllRefusesWrongPreviewConfigurationAuthorityAndBadInput(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(request.Workloads[0].SourceID)
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	key := "withdraw-all-refusal-key"
	cases := []struct {
		name    string
		session auth.Session
		request WithdrawalRequest
		key     string
		want    error
	}{
		{"another configuration", owner, WithdrawalRequest{DeclarationID: uuid.NewString(), PreviewID: preview.ID}, key, pgx.ErrNoRows},
		{"both references", owner, WithdrawalRequest{DeclarationID: declaration.String(), PayloadIdentifier: "com.example", PreviewID: preview.ID}, key, ErrInvalid},
		{"no reference", owner, WithdrawalRequest{PreviewID: preview.ID}, key, ErrInvalid},
		{"short key", owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID}, "short", ErrInvalid},
		{"bad preview id", owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: "not-a-uuid"}, key, ErrInvalid},
		{"unknown preview", owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: uuid.NewString()}, key, pgx.ErrNoRows},
		{"another actor", cohortSession(t, h, "owner"), WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID}, key, ErrForbidden},
		{"auditor", cohortSession(t, h, "auditor"), WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID}, key, ErrForbidden},
	}
	for _, c := range cases {
		if _, err := withdrawCurrent(ctx, withdrawer, c.session, c.request, c.key); !errors.Is(err, c.want) {
			t.Errorf("%s: err=%v, want %v", c.name, err, c.want)
		}
	}
	if _, err = withdrawer.WithdrawAll(ctx, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID}, key); !errors.Is(err, ErrInvalid) {
		t.Errorf("no set token: err=%v", err)
	}
	other := uuid.New()
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier)VALUES($1,'activation','com.apple.activation.simple',$2)`, other, "com.example.other."+other.String()); err != nil {
		t.Fatal(err)
	}
	if _, err = withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: other.String(), PreviewID: preview.ID}, key); !errors.Is(err, ErrInvalid) {
		t.Errorf("preview minted for a different configuration: err=%v", err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_configuration_withdrawal_receipts)+(SELECT count(*) FROM audit_events WHERE event_type=$1)`, string(audit.MDMConfigurationWithdrawn)); got != 0 {
		t.Fatalf("refusals leaked=%d", got)
	}
}

func TestWithdrawAllRemovesDirectLayerAndCohortProfileTargetsAsOneAuditedOperation(t *testing.T) {
	t.Parallel()
	service, h, owner, _, _ := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	appender := audit.NewPostgresAppender()
	identifier := "com.example.withdrawal.baseline"
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Withdrawal baseline", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".restrictions", "PayloadUUID": uuid.NewString(), "allowCamera": false}}})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := service.profileValidator.ValidateForLayer(raw)
	if err != nil {
		t.Fatal(err)
	}
	profileID := uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, profileID, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes); err != nil {
		t.Fatal(err)
	}
	author := layercompose.NewAuthoring(pool, service.profileValidator, nil)
	store := profiles.NewPostgresStore(pool, appender)
	service.WithMaterializer(Materializer{Profiles: author, ProfileRouting: store})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	workload := uuid.NewString()
	request := Request{Workloads: []Proposal{{Workload: Workload{ID: workload, Kind: ProfileWorkload, Roles: []string{"server"}}, SourceID: profileID.String()}}}

	// Cohort grant on the fixture device, materialised to a cohort-owned claim.
	published, err := service.Preview(ctx, owner, request)
	if err != nil || !published.Publishable {
		t.Fatalf("publication preview=%+v err=%v", published, err)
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
	// A device layer claim and a group layer claim for the same profile.
	layerDevice := withdrawalDevice(t, h, owner, "laptop")
	if _, err = author.Create(ctx, owner, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: layerDevice, DisplayName: "Device claim", ProfileRaw: raw}, "withdrawal-device-claim-key"); err != nil {
		t.Fatal(err)
	}
	group := uuid.New()
	groupTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	groupDigest := sha256.Sum256([]byte("withdrawal group"))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Withdrawal group',0,$2,clock_timestamp(),clock_timestamp())`, []any{group, owner.UserID}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Withdrawal group',$2,$3,clock_timestamp())`, []any{group, groupDigest[:], owner.UserID}},
		{`UPDATE device_groups SET current_revision=1 WHERE id=$1`, []any{group}},
	} {
		if _, err = groupTx.Exec(ctx, statement.sql, statement.args...); err != nil {
			_ = groupTx.Rollback(ctx)
			t.Fatal(err)
		}
	}
	if err = groupTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = author.SetGroupPriority(ctx, owner, group, 10, "withdrawal-group-priority-key"); err != nil {
		t.Fatal(err)
	}
	if _, err = author.Create(ctx, owner, layercompose.AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Group claim", ProfileRaw: raw}, "withdrawal-group-claim-key"); err != nil {
		t.Fatal(err)
	}
	// A direct profile assignment on a third device.
	directDevice := withdrawalDevice(t, h, owner, "laptop")
	target, err := store.Target(ctx, owner, directDevice.String())
	if err != nil {
		t.Fatal(err)
	}
	validated, err := service.profileValidator.Validate(raw, target)
	if err != nil {
		t.Fatal(err)
	}
	commandUUID := uuid.NewString()
	install, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": validated.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.StoreAndEnqueue(ctx, owner, service.profileValidator, validated.Raw, directDevice.String(), commandUUID, install, "withdrawal-direct-install-key"); err != nil {
		t.Fatal(err)
	}
	// A fourth device, direct too, that is disabled before the withdrawal: no
	// command can reach it, yet its desired state must still go.
	inactiveDevice := withdrawalDevice(t, h, owner, "laptop")
	inactiveTarget, err := store.Target(ctx, owner, inactiveDevice.String())
	if err != nil {
		t.Fatal(err)
	}
	inactiveValidated, err := service.profileValidator.Validate(raw, inactiveTarget)
	if err != nil {
		t.Fatal(err)
	}
	inactiveCommand := uuid.NewString()
	inactiveInstall, err := plist.Marshal(map[string]any{"CommandUUID": inactiveCommand, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": inactiveValidated.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.StoreAndEnqueue(ctx, owner, service.profileValidator, inactiveValidated.Raw, inactiveDevice.String(), inactiveCommand, inactiveInstall, "withdrawal-inactive-install-key"); err != nil {
		t.Fatal(err)
	}
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, inactiveDevice); err != nil {
		t.Fatal(err)
	}
	// A fifth, checked out for good.
	goneDevice := withdrawalDevice(t, h, owner, "laptop")
	goneTarget, err := store.Target(ctx, owner, goneDevice.String())
	if err != nil {
		t.Fatal(err)
	}
	goneValidated, err := service.profileValidator.Validate(raw, goneTarget)
	if err != nil {
		t.Fatal(err)
	}
	goneCommand := uuid.NewString()
	goneInstall, err := plist.Marshal(map[string]any{"CommandUUID": goneCommand, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": goneValidated.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.StoreAndEnqueue(ctx, owner, service.profileValidator, goneValidated.Raw, goneDevice.String(), goneCommand, goneInstall, "withdrawal-gone-install-key"); err != nil {
		t.Fatal(err)
	}
	// The installed profile counts as effective on both devices that are about
	// to become unreachable, so a removal has something to remove.
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=desired_profile_id,effective_route=desired_route,transition_state='effective' WHERE enrolment_id=ANY($1) AND profile_identifier=$2`, []uuid.UUID{inactiveDevice, goneDevice}, identifier); err != nil {
		t.Fatal(err)
	}
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, goneDevice); err != nil {
		t.Fatal(err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_profile_assignments WHERE profile_identifier=$1 AND owner='direct' AND desired_present`, identifier); got != 3 {
		t.Fatalf("direct profile assignments before=%d", got)
	}

	liveClaims := `SELECT count(*) FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision JOIN mdm_profiles p ON p.id=r.profile_id WHERE r.state='claim' AND p.profile_identifier=$1`
	// A target that cannot accept the removal refuses the whole operation as a
	// permanent, classified error and leaves every other target untouched.
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`, directDevice); err != nil {
		t.Fatal(err)
	}
	refused, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{PayloadIdentifier: identifier, PreviewID: refused.ID}, "withdraw-all-profile-refused"); !errors.Is(err, ErrRemovalRights) {
		t.Fatalf("target refusing removal: err=%v, want the removal-rights class", err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_configuration_withdrawal_receipts)+(SELECT count(*) FROM mdm_cohort_publications WHERE preview_id=$1)+(SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$2 AND NOT desired_present)`, refused.ID, workload); got != 0 {
		t.Fatalf("refused withdrawal leaked=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, liveClaims, identifier); got != 3 {
		t.Fatalf("refused withdrawal changed layer claims=%d", got)
	}
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=8191 WHERE enrolment_id=$1`, directDevice); err != nil {
		t.Fatal(err)
	}

	view, err := withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{PayloadIdentifier: identifier})
	if err != nil {
		t.Fatal(err)
	}
	if view.Devices != 5 || view.Targets != (WithdrawalCounts{Direct: 3, Layer: 2, Cohort: 1}) || !validSetToken(view.SetToken) {
		t.Fatalf("exact withdrawal preview=%+v", view)
	}
	// The console fixture checks its outgoing request against this same shape.
	// Bind it to this test's profile, not the workload used to seed a grant.
	rawWitness, err := os.ReadFile("../../../web/src/features/mdm-configuration/withdrawal-preview-request.fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var witness Request
	if err := json.Unmarshal(rawWitness, &witness); err != nil || len(witness.Workloads) != 1 {
		t.Fatalf("withdrawal preview request fixture: %+v, %v", witness, err)
	}
	witness.Workloads[0].SourceID = profileID.String()
	roles := witness.Workloads[0].Roles
	witness.Workloads[0].Roles = []string{}
	if _, err := service.Preview(ctx, owner, witness); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty selector preview: %v, want invalid cohort request", err)
	}
	witness.Workloads[0].Roles = roles
	preview, err := service.Preview(ctx, owner, witness)
	if err != nil {
		t.Fatalf("role-only source preview: %v", err)
	}
	result, err := withdrawer.WithdrawAll(ctx, owner, WithdrawalRequest{PayloadIdentifier: identifier, PreviewID: preview.ID, SetToken: view.SetToken}, "withdraw-all-profile-key-1")
	if err != nil {
		t.Fatal(err)
	}
	if result.ConfigurationKind != "profile" || result.Configuration != identifier || result.PreviewID != preview.ID || result.PreviewedDevices != view.Devices || result.Withdrawn != view.Targets || result.PublicationID == nil {
		t.Fatalf("confirmed exact set differs from preview: receipt=%+v preview=%+v", result, view)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_desired_revisions WHERE workload_id=$1`, witness.Workloads[0].ID); got != 0 {
		t.Fatalf("source preview became a deployment: revisions=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_profile_assignments WHERE profile_identifier=$1 AND owner='direct' AND desired_present`, identifier); got != 0 {
		t.Fatalf("direct profile targets left=%d", got)
	}
	// A disabled enrolment keeps the removal pending exactly as the ordinary
	// path leaves it, with nothing queued yet.
	var disabledState string
	var disabledEffective bool
	if err = pool.QueryRow(ctx, `SELECT transition_state,effective_profile_id IS NOT NULL FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2 AND NOT desired_present AND desired_profile_id IS NULL`, inactiveDevice, identifier).Scan(&disabledState, &disabledEffective); err != nil || disabledState != "imperative_remove_pending" || !disabledEffective {
		t.Fatalf("disabled enrolment assignment state=%q effective=%t err=%v", disabledState, disabledEffective, err)
	}
	// A checked-out enrolment is absent, its effective projection cleared.
	var goneState string
	var goneEffective bool
	if err = pool.QueryRow(ctx, `SELECT transition_state,effective_profile_id IS NOT NULL OR effective_route IS NOT NULL FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2 AND NOT desired_present AND desired_profile_id IS NULL`, goneDevice, identifier).Scan(&goneState, &goneEffective); err != nil || goneState != "absent" || goneEffective {
		t.Fatalf("checked-out enrolment assignment state=%q effective=%t err=%v", goneState, goneEffective, err)
	}
	// Neither writes a removal-requested entry: no command was queued for it,
	// and an audit entry never names a command that does not exist.
	for _, device := range []uuid.UUID{inactiveDevice, goneDevice} {
		if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile-removal.requested' AND subject_id=$1`, device); got != 0 {
			t.Fatalf("removal-requested entries for %s=%d, want none", device, got)
		}
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_commands WHERE request_type='RemoveProfile'`); got != 1 {
		t.Fatalf("RemoveProfile commands=%d, want the ordinary removal path's one", got)
	}
	// The disabled enrolment returns: the reconciler issues its RemoveProfile.
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='com.apple.mgmt.synthetic',push_magic='magic',token_hex='aa' WHERE id=$1`, inactiveDevice); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err = store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id JOIN mdm_commands command ON command.id=queue.command_id WHERE queue.enrolment_id=$1 AND command.request_type='RemoveProfile'`, inactiveDevice); got != 1 {
		t.Fatalf("RemoveProfile queued for the re-enabled enrolment=%d, want 1", got)
	}
	// The audit entry comes with the command, and names the owner who withdrew.
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM audit_events event JOIN mdm_commands command ON command.command_uuid=event.data->>'commandUuid' JOIN mdm_enrolment_queue queue ON queue.command_id=command.id AND queue.enrolment_id=event.subject_id WHERE event.event_type='mdm.profile-removal.requested' AND event.subject_id=$1 AND event.actor_user_id=$2 AND event.data->>'payloadIdentifier'=$3 AND command.request_type='RemoveProfile'`, inactiveDevice, owner.UserID, identifier); got != 1 {
		t.Fatalf("removal-requested entries for the re-enabled enrolment=%d, want 1", got)
	}
	if got := withdrawalCount(ctx, t, h, liveClaims+` AND a.cohort_workload_id IS NULL`, identifier); got != 0 {
		t.Fatalf("direct layer claims left=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$1 AND desired_present`, workload); got != 0 {
		t.Fatalf("desired cohort heads left=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_configuration_withdrawal_receipts)+(SELECT count(*) FROM audit_events WHERE event_type=$1)`, string(audit.MDMConfigurationWithdrawn)); got != 2 {
		t.Fatalf("one receipt and one audit event, got %d together", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_profiles WHERE profile_identifier=$1`, identifier); got < 1 {
		t.Fatalf("configuration lost=%d", got)
	}
	// The ordinary materialiser then retracts the cohort-owned claim.
	var withdrawal string
	if err = pool.QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o WHERE o.revision_id IN (SELECT id FROM mdm_cohort_desired_revisions WHERE publication_id=$1) AND NOT o.desired_present`, *result.PublicationID).Scan(&withdrawal); err != nil {
		t.Fatal(err)
	}
	if err = service.MaterialiseOne(ctx, withdrawal); err != nil {
		t.Fatal(err)
	}
	if got := withdrawalCount(ctx, t, h, liveClaims, identifier); got != 0 {
		t.Fatalf("layer claims left after materialisation=%d", got)
	}
}

// A group claim names no single device. With no attributed device it still
// withdraws, needs no target scope, and counts one layer target on no device.
func TestWithdrawAllRetractsAGroupClaimWithNoAttributedDevices(t *testing.T) {
	t.Parallel()
	service, h, owner, _, _ := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	identifier := "com.example.withdrawal.group-only"
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Group only", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".restrictions", "PayloadUUID": uuid.NewString(), "allowCamera": false}}})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := service.profileValidator.ValidateForLayer(raw)
	if err != nil {
		t.Fatal(err)
	}
	profileID := uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, profileID, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes); err != nil {
		t.Fatal(err)
	}
	author := layercompose.NewAuthoring(pool, service.profileValidator, nil)
	service.WithMaterializer(Materializer{Profiles: author})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	group := uuid.New()
	groupDigest := sha256.Sum256([]byte("group only"))
	groupTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Group only',0,$2,clock_timestamp(),clock_timestamp())`, []any{group, owner.UserID}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Group only',$2,$3,clock_timestamp())`, []any{group, groupDigest[:], owner.UserID}},
		{`UPDATE device_groups SET current_revision=1 WHERE id=$1`, []any{group}},
	} {
		if _, err = groupTx.Exec(ctx, statement.sql, statement.args...); err != nil {
			_ = groupTx.Rollback(ctx)
			t.Fatal(err)
		}
	}
	if err = groupTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = author.SetGroupPriority(ctx, owner, group, 10, "group-only-priority-key"); err != nil {
		t.Fatal(err)
	}
	if _, err = author.Create(ctx, owner, layercompose.AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Group only claim", ProfileRaw: raw}, "group-only-claim-key-01"); err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(ctx, owner, Request{Workloads: []Proposal{{Workload: Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"server"}}, SourceID: profileID.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{PayloadIdentifier: identifier, PreviewID: preview.ID}, "withdraw-all-group-only-key")
	if err != nil {
		t.Fatal(err)
	}
	if result.PreviewedDevices != 0 || result.Withdrawn != (WithdrawalCounts{Layer: 1}) || result.PublicationID != nil {
		t.Fatalf("result=%+v", result)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision JOIN mdm_profiles p ON p.id=r.profile_id WHERE r.state='claim' AND p.profile_identifier=$1`, identifier); got != 0 {
		t.Fatalf("group claims left=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_configuration_withdrawal_receipts)+(SELECT count(*) FROM audit_events WHERE event_type=$1)`, string(audit.MDMConfigurationWithdrawn)); got != 2 {
		t.Fatalf("one receipt and one audit event, got %d together", got)
	}
}

// A spent preview stays as its receipt's evidence: the ledger prune skips it
// instead of failing on the receipt's foreign key, and still prunes the rest.
func TestWithdrawAllPreviewSurvivesLedgerPrune(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(request.Workloads[0].SourceID)
	device := withdrawalDevice(t, h, owner, "server")
	if err = engine.Assign(ctx, declaration, device); err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	result, err := withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID}, "withdraw-all-prune-key-1")
	if err != nil || result.PublicationID != nil || result.Withdrawn.Direct != 1 {
		t.Fatalf("direct-only withdrawal=%+v err=%v", result, err)
	}
	clone := func(expired bool, spent bool) string {
		t.Helper()
		id := uuid.NewString()
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot)
 SELECT $2,actor_user_id,session_id,request,source_digest,decisions,clock_timestamp()-interval '2 hours',CASE WHEN $3 THEN clock_timestamp()-interval '1 hour' ELSE clock_timestamp()+interval '1 hour' END,source_snapshot FROM mdm_cohort_previews WHERE id=$1`, preview.ID, id, expired); err != nil {
			t.Fatal(err)
		}
		if spent {
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_configuration_withdrawal_receipts(id,idempotency_digest,request_fingerprint,actor_user_id,configuration_kind,configuration_ref,preview_id,publication_id,devices,direct_targets,layer_targets,cohort_targets,response,created_at)
 SELECT gen_random_uuid(),sha256(gen_random_uuid()::text::bytea),request_fingerprint,actor_user_id,configuration_kind,configuration_ref,$2,NULL,devices,direct_targets,layer_targets,cohort_targets,response,created_at FROM mdm_configuration_withdrawal_receipts WHERE preview_id=$1`, preview.ID, id); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	// Once the preview expires its receipt keeps it, exactly like a publication.
	spentExpired := clone(true, true)
	unspentExpired := clone(true, false)
	var movementsBefore int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_movements`).Scan(&movementsBefore); err != nil {
		t.Fatal(err)
	}
	var removed int64
	if err = pool.QueryRow(ctx, `SELECT prune_mdm_cohort_source_movements($1)`, signedBound(service.limits.CleanupItems)).Scan(&removed); err != nil || removed < 1 {
		t.Fatalf("prune beside a withdrawn preview removed=%d err=%v", removed, err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_previews WHERE id=$1`, spentExpired); got != 1 {
		t.Fatalf("expired preview spent by a withdrawal was pruned: %d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_previews WHERE id=$1`, unspentExpired); got != 0 {
		t.Fatalf("expired unspent preview kept: %d", got)
	}
	var movementsAfter int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_movements`).Scan(&movementsAfter); err != nil || movementsAfter >= movementsBefore {
		t.Fatalf("movements were not pruned: before=%d after=%d err=%v", movementsBefore, movementsAfter, err)
	}
	if _, err = service.PruneMovements(ctx); err != nil {
		t.Fatal(err)
	}
}

func updatePolicyDeclaration(t *testing.T, h *testdb.Harness, deadline string) uuid.UUID {
	t.Helper()
	ctx := t.Context()
	id, revision := uuid.New(), uuid.New()
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier)VALUES($1,'configuration','com.apple.configuration.softwareupdate.enforcement.specific',$2)`, id, "com.example.withdraw.update."+id.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)VALUES($1,$2,$3::jsonb)`, revision, id, `{"TargetOSVersion":"27.1","TargetLocalDateTime":"`+deadline+`"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, id, revision); err != nil {
		t.Fatal(err)
	}
	return id
}

// Withdrawing an update-policy grant passes through the same deadline
// continuity bracket as publication: a withdrawal that would move the effective
// deadline later is refused whole, one that would not is accepted.
func TestWithdrawAllRefusesAnUpdatePolicyWithdrawalThatExtendsADeadline(t *testing.T) {
	t.Parallel()
	service, h, owner, _, device := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	earlier := updatePolicyDeclaration(t, h, "2026-12-01T18:00:00")
	later := updatePolicyDeclaration(t, h, "2026-12-20T18:00:00")
	workload := uuid.NewString()
	request := Request{Workloads: []Proposal{{Workload: Workload{ID: workload, Kind: UpdateWorkload, Roles: []string{"server"}}, SourceID: earlier.String()}}}
	published, err := service.Preview(ctx, owner, request)
	if err != nil || !published.Publishable {
		t.Fatalf("publication preview=%+v err=%v", published, err)
	}
	if _, err = service.Publish(ctx, owner, published.ID, ""); err != nil {
		t.Fatal(err)
	}
	// A second, later policy for the same OS version, directly assigned.
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id)VALUES($1,$2,$3)`, uuid.New(), later, device); err != nil {
		t.Fatal(err)
	}

	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	_, err = withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: earlier.String(), PreviewID: preview.ID}, "withdraw-all-deadline-key-1")
	var conflict *updateenforcement.Conflict
	if !errors.As(err, &conflict) || len(conflict.Required) != 1 || conflict.Required[0].Before != "2026-12-01T18:00:00" || conflict.Required[0].After != "2026-12-20T18:00:00" {
		t.Fatalf("withdrawing the earlier policy=%v, want the deadline-extension conflict", err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$1 AND desired_present)-(SELECT count(*) FROM mdm_configuration_withdrawal_receipts)-(SELECT count(*) FROM audit_events WHERE event_type=$2)`, workload, string(audit.MDMConfigurationWithdrawn)); got != 1 {
		t.Fatalf("refused withdrawal changed state: %d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_publications`); got != 1 {
		t.Fatalf("refused withdrawal left a publication: %d", got)
	}

	// Withdrawing the later policy leaves the earlier deadline in force.
	laterWorkload := uuid.NewString()
	laterPreview, err := service.Preview(ctx, owner, Request{Workloads: []Proposal{{Workload: Workload{ID: laterWorkload, Kind: UpdateWorkload, Roles: []string{"server"}}, SourceID: later.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: later.String(), PreviewID: laterPreview.ID}, "withdraw-all-deadline-key-2")
	if err != nil || result.Withdrawn != (WithdrawalCounts{Direct: 1}) {
		t.Fatalf("withdrawing the later policy=%+v err=%v", result, err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, later); got != 0 {
		t.Fatalf("later policy still assigned: %d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$1 AND desired_present`, workload); got != 1 {
		t.Fatalf("earlier policy grant changed: %d", got)
	}
}

// Two withdrawals with disjoint targets, run together, each either commit or
// are refused as a clean stale conflict: never an outage-class error. A refused
// one succeeds on a fresh preview.
func TestWithdrawAllConcurrentDisjointWithdrawalsNeverFailAsUnavailable(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	type target struct {
		declaration uuid.UUID
		request     Request
	}
	var targets []target
	for i := 0; i < 2; i++ {
		declaration := updatePolicyDeclaration(t, h, "2026-12-0"+string(rune('1'+i))+"T18:00:00")
		device := withdrawalDevice(t, h, owner, "server")
		if err = engine.Assign(ctx, declaration, device); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, target{declaration, Request{Workloads: []Proposal{{Workload: Workload{ID: uuid.NewString(), Kind: UpdateWorkload, Roles: []string{"server"}}, SourceID: declaration.String()}}}})
	}
	_ = request
	type attempt struct {
		request WithdrawalRequest
		key     string
	}
	var attempts []attempt
	for i, target := range targets {
		preview, err := service.Preview(ctx, owner, target.request)
		if err != nil {
			t.Fatal(err)
		}
		view, err := withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: target.declaration.String()})
		if err != nil {
			t.Fatal(err)
		}
		attempts = append(attempts, attempt{WithdrawalRequest{DeclarationID: target.declaration.String(), PreviewID: preview.ID, SetToken: view.SetToken}, "withdraw-all-concurrent-key-" + string(rune('a'+i))})
	}
	errs := make([]error, len(attempts))
	done := make(chan int)
	for i := range attempts {
		go func() {
			_, errs[i] = withdrawer.WithdrawAll(ctx, owner, attempts[i].request, attempts[i].key)
			done <- i
		}()
	}
	for range attempts {
		<-done
	}
	for i, err := range errs {
		if err == nil {
			continue
		}
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("withdrawal %d failed outside the stale class: %v", i, err)
		}
		// The refused withdrawal retries cleanly on a fresh preview.
		preview, err := service.Preview(ctx, owner, targets[i].request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: targets[i].declaration.String(), PreviewID: preview.ID}, attempts[i].key+"-retry"); err != nil {
			t.Fatalf("retry of withdrawal %d: %v", i, err)
		}
	}
	for _, target := range targets {
		if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, target.declaration); got != 0 {
			t.Fatalf("assignment left for %s: %d", target.declaration, got)
		}
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_configuration_withdrawal_receipts`); got != 2 {
		t.Fatalf("receipts=%d, want one per withdrawal", got)
	}
}

// The fence comes last, after every write, as in publication: until then a
// device check-in (a write to a registered source) is not blocked by the
// withdrawal, and the withdrawal that it overtook is refused as stale.
func TestWithdrawAllDoesNotBlockDeviceWritesBeforeTheFence(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(request.Workloads[0].SourceID)
	direct := withdrawalDevice(t, h, owner, "server")
	if err = engine.Assign(ctx, declaration, direct); err != nil {
		t.Fatal(err)
	}
	other := withdrawalDevice(t, h, owner, "server")
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	var checkIn error
	withdrawer.beforeFence = func(ctx context.Context, _ pgx.Tx) error {
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, checkIn = pool.Exec(bounded, `UPDATE mdm_devices SET os_version='27.0.2' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, other)
		return nil
	}
	_, err = withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: preview.ID}, "withdraw-all-checkin-key-1")
	if checkIn != nil {
		t.Fatalf("a device write was blocked before the fence: %v", checkIn)
	}
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("withdrawal overtaken by a device write=%v, want a clean stale conflict", err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration); got != 1 {
		t.Fatalf("refused withdrawal changed assignments=%d", got)
	}
}
