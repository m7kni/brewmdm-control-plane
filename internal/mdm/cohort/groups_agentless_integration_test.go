package cohort

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// An MDM enrolment with no agent endpoint is judged as an agentless group
// member by its enrolment id and its MDM-reported typed facts. Unknown stays
// unknown, whether or not the rule negates it; static groups never select it.
func TestCohortTargetsAgentlessEnrolmentsThroughDynamicGroups(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	var endpoint string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT agent_device_id::text FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&endpoint); err != nil {
		t.Fatal(err)
	}
	// Remove the correlation: this Mac is now known to MDM alone.
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	manager := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets})
	dynamic := func(name string, rule groups.Rule) string {
		t.Helper()
		digest := sha256.Sum256([]byte(name))
		created, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, EndpointIDs: []string{}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
		if err != nil {
			t.Fatal(err)
		}
		if err = manager.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
			t.Fatal(err)
		}
		return created.Group.ID
	}
	version := func(op, value string) groups.Rule {
		return groups.Rule{Predicate: &groups.Predicate{Fact: "ddm.device.operating-system.version", Op: op, Value: value}}
	}
	counts := func(include string) Counts {
		t.Helper()
		request.Workloads[0].IncludeGroups = []string{include}
		request.Workloads[0].ExcludeGroups = []string{}
		preview, err := service.Preview(ctx, owner, request)
		if err != nil {
			t.Fatal(err)
		}
		return preview.Counts
	}

	matching := dynamic("Agentless matching", version("equals", "27.0"))
	other := dynamic("Agentless other value", version("equals", "99.0"))
	negated := dynamic("Agentless negated", groups.Rule{Not: &groups.Rule{Predicate: version("equals", "99.0").Predicate}})
	static, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Agentless static", EndpointIDs: []string{endpoint}, IdempotencyDigest: make([]byte, 32), RequestFingerprint: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}

	// The agent endpoint left behind by removing the correlation is its own
	// permanently unknown target, so Unknown always counts it once.
	const orphanEndpoint = 1
	// No typed status has arrived: every rule, negated or not, is unknown.
	for name, id := range map[string]string{"matching": matching, "negated": negated} {
		if got := counts(id); got.Included != 0 || got.Unknown != orphanEndpoint+1 {
			t.Fatalf("%s group with no MDM-reported fact: %+v", name, got)
		}
	}

	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "cohort-agentless-test"); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(der)
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: der, Endpoint: "status", Data: []byte(`{"StatusItems":{"device.operating-system.version":"27.0"},"Errors":[]}`)}); err != nil {
		t.Fatal(err)
	}

	if got := counts(matching); got.Included != 1 || got.Unknown != orphanEndpoint {
		t.Fatalf("agentless enrolment was not selected by its typed fact: %+v", got)
	}
	if got := counts(other); got.Included != 0 || got.Unknown != orphanEndpoint {
		t.Fatalf("a proven non-member must not be unknown or included: %+v", got)
	}
	if got := counts(negated); got.Included != 1 {
		t.Fatalf("a proven different value must satisfy the negated rule: %+v", got)
	}
	// Static groups hold endpoints only: an agentless enrolment stays unknown.
	if got := counts(static.Group.ID); got.Included != 0 || got.Unknown != orphanEndpoint+1 {
		t.Fatalf("static group must not claim or deny an agentless enrolment: %+v", got)
	}

	if _, changed, err := manager.Evaluate(ctx, groups.EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: matching, TriggerKind: "on-demand"}); err != nil || !changed {
		t.Fatalf("publish membership changed=%v err=%v", changed, err)
	}
	choices, err := service.Choices(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint64{matching: 1, other: 0, negated: 0, static.Group.ID: 1}
	for _, group := range choices.Groups {
		if count, ok := want[group.ID]; ok {
			if group.MemberCount == nil || *group.MemberCount != count {
				t.Fatalf("assignment group %s should expose count %d, got %v", group.Name, count, group.MemberCount)
			}
			delete(want, group.ID)
		}
	}
	if len(want) != 0 {
		t.Fatalf("assignment sources omitted groups: %v", want)
	}

	// Correlating the Mac again collapses it into its endpoint: it is judged once,
	// through the endpoint, so the agentless pass never counts it a second time.
	evidence := sha256.Sum256([]byte("correlation"))
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, evidence[:]); err != nil {
		t.Fatal(err)
	}
	if got := counts(matching); got.Included != 1 || got.Unknown != 0 {
		t.Fatalf("correlated Mac must be counted once through its endpoint: %+v", got)
	}
}

func TestCohortRefusesPublicationAfterOnlyOSObservationMoves(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	app, admin := h.ApplicationPool(), h.MigrationPool()
	endpoint := enrolmentEndpoint(t, h, enrolment)
	if _, err := admin.Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `DELETE FROM mdm_agent_device_correlations WHERE agent_device_id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := app.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	// The real cohort still needs a fresh typed status report for an MDM-only
	// target. Keep that input fixed while the group uses the separate OS witness.
	engine := declarative.NewPostgresEngine(app, false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "cohort-os-witness-test"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: seedStatusSigner(t, h, channel), Endpoint: "status", Data: []byte(`{"StatusItems":{"device.operating-system.version":"27.0"},"Errors":[]}`)}); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	manager := groups.NewService(app, groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets})
	digest := sha256.Sum256([]byte("cohort-os-observation"))
	created, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Cohort OS observation", IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
	if err != nil {
		t.Fatal(err)
	}
	rule := groups.Rule{Predicate: &groups.Predicate{Fact: "os_version", Op: "equals", Value: "27.0"}}
	if err := manager.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	request.Workloads[0].IncludeGroups = []string{created.Group.ID}
	previewMatching := func() Preview {
		t.Helper()
		preview, err := service.Preview(ctx, owner, request)
		if err != nil || !preview.Publishable || preview.Total != 1 || preview.Counts.Included != 1 {
			t.Fatalf("witnessed MDM-only OS must select the one enrolment: %+v, %v", preview, err)
		}
		return preview
	}
	preview := previewMatching()

	// Change only provenance. The device, generation, value, observation time
	// and verdict still match the preview. The final fence must refuse it.
	stamp, err := app.Exec(ctx, `UPDATE mdm_device_os_observations SET source_kind='device_information',source_id=gen_random_uuid()
 WHERE device_channel_id=$1 AND source_kind='ddm_status'`, channel)
	if err != nil || stamp.RowsAffected() != 1 {
		t.Fatalf("move only the OS observation: %s, %v", stamp, err)
	}
	reachedFence := false
	service.beforeFence = func(context.Context, pgx.Tx) error {
		reachedFence = true
		return nil
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrConflict) || !reachedFence {
		t.Fatalf("publish after only the OS witness moved = %v (reached fence: %t); want conflict at the fence", err, reachedFence)
	}
	assertNoPublication(ctx, t, app)

	fresh := previewMatching()
	publication, err := service.Publish(ctx, owner, fresh.ID, "")
	if err != nil || publication.Pending != 1 {
		t.Fatalf("fresh preview of the same valid OS value did not publish one target: %+v, %v", publication, err)
	}
}

func TestCohortOSObservationSourceRefusesTruncate(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	ctx := t.Context()
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `TRUNCATE public.mdm_device_os_observations`)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "P0001" || pgerr.Message != "cohort receipts are immutable" {
		t.Fatalf("OS observation TRUNCATE lacked the source guard: %v", err)
	}
}

// Layer-group claims reach a target only through the agent-correlated layer
// composition. An agentless enrolment that a layer group could apply to must
// therefore stay held, even though its workload-group verdicts are now known.
func TestCohortHoldsAgentlessTargetsWhileALayerGroupClaimExists(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	manager := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets})
	rule := groups.Rule{Predicate: &groups.Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: "27.0"}}
	dynamic := func(name string) string {
		t.Helper()
		digest := sha256.Sum256([]byte(name))
		created, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, EndpointIDs: []string{}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
		if err != nil {
			t.Fatal(err)
		}
		if err = manager.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
			t.Fatal(err)
		}
		return created.Group.ID
	}
	workloadGroup, layerGroup := dynamic("Agentless workload group"), dynamic("Agentless layer group")

	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "cohort-agentless-layer-test"); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(der)
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: der, Endpoint: "status", Data: []byte(`{"StatusItems":{"device.operating-system.version":"27.0"},"Errors":[]}`)}); err != nil {
		t.Fatal(err)
	}
	request.Workloads[0].IncludeGroups = []string{workloadGroup}
	request.Workloads[0].ExcludeGroups = []string{}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil || preview.Counts.Included != 1 {
		t.Fatalf("without a layer group the agentless target is selected by its workload group: %+v err=%v", preview.Counts, err)
	}

	// A layer group now carries a claim: a claim that this target's layer
	// composition could never see, so the target is held, not trusted.
	assignment, idempotency := uuid.New(), sha256.Sum256([]byte("layer-claim-"+channel))
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)VALUES($1,'native-declaration','group',$2,'Agentless layer claim',1,$3,clock_timestamp())`, assignment, layerGroup, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)VALUES($1,1,'claim',ARRAY['com.example.layer.key'],$2,$3,$4,$4,clock_timestamp())`, assignment, owner.UserID, owner.ID, idempotency[:]); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	preview, err = service.Preview(ctx, owner, request)
	if err != nil || preview.Counts.Included != 0 {
		t.Fatalf("an agentless target must stay held while a layer-group claim exists: %+v err=%v", preview.Counts, err)
	}
	page, err := service.PreviewPage(ctx, owner, preview.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	held := false
	for _, item := range page.Items {
		if item.EnrolmentID == enrolment.String() {
			for _, reason := range item.Reasons {
				held = held || reason.Code == "layer-group-unproven"
			}
			if item.Class != Unknown {
				t.Fatalf("held target class=%s", item.Class)
			}
		}
	}
	if !held {
		t.Fatalf("held target carries no layer-group-unproven reason: %+v", page.Items)
	}
}
