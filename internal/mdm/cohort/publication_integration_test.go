package cohort

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func publicationFixture(t *testing.T) (*Service, *testdb.Harness, auth.Session, Request, uuid.UUID) {
	t.Helper()
	h := cohortDB(t)
	owner := cohortSession(t, h, "owner")
	return publicationFixtureOn(t, h, owner, func(issuance uuid.UUID) error {
		return AnnotateProfileRole(t.Context(), h.ApplicationPool(), owner, issuance, "server")
	})
}

func publicationFixtureOn(t *testing.T, h *testdb.Harness, owner auth.Session, annotate func(uuid.UUID) error) (*Service, *testdb.Harness, auth.Session, Request, uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	enrolment, channel, generation := uuid.New(), "cohort-publish-"+uuid.NewString(), uuid.New()
	endpoint := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)VALUES($1,'macos','Mac','macOS','27.0',$2)`, channel, generation); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,true)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask)VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	issuance, cert := seedIssuance(t, h, owner, channel)
	if err := annotate(issuance); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, cert); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at)VALUES($1,'Constructed cohort Mac','test','active','macos','/opt/homebrew',$2,clock_timestamp())`, endpoint, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)VALUES($1,$2,$3,'verified','verified','{}',sha256('correlation'::bytea),clock_timestamp())`, uuid.New(), channel, endpoint); err != nil {
		t.Fatal(err)
	}
	observation := uuid.New()
	digest := sha256.Sum256([]byte(observation.String()))
	now := time.Now().UTC()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)VALUES($1,$2,$3,$3,$4,'{"operatingSystem":{"version":"27.0"}}')`, observation, endpoint, now.Add(-time.Minute), digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)VALUES($1,$2,$3,$3)`, endpoint, observation, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	declaration, revision := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier)VALUES($1,'activation','com.apple.activation.simple',$2)`, declaration, "com.example.cohort."+declaration.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)VALUES($1,$2,'{"StandardConfigurations":[]}')`, revision, declaration); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	service.materialiseError = func(err error) { t.Logf("native adapter refusal: %v", err) }
	return service, h, owner, Request{Workloads: []Proposal{{Workload: Workload{ID: uuid.NewString(), Kind: DeclarationWorkload, Roles: []string{"server"}}, SourceID: declaration.String()}}}, enrolment
}

func TestPublishAfterUnrelatedEndpointActivity(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	unrelated := additionalRoleTarget(t, h, owner, "laptop")
	var endpoint uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT c.agent_device_id FROM mdm_agent_device_correlations c JOIN mdm_enrolments e USING (device_channel_id) WHERE e.id=$1`, unrelated).Scan(&endpoint); err != nil {
		t.Fatal(err)
	}
	// A first activity also sets first_authoritative_activity_at, a real source
	// change. Age the endpoint so the activity below changes last_seen_at alone.
	ageEndpointActivity(t, h, endpoint)
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.Publishable || preview.Counts.Included != 1 || preview.Counts.Excluded != 1 {
		t.Fatalf("preview=%+v", preview)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	activity, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, endpoint.String())
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var persisted time.Time
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT last_seen_at FROM managed_endpoints WHERE id=$1`, endpoint).Scan(&persisted); err != nil || !persisted.Equal(activity) {
		t.Fatalf("persisted activity=%v recorded=%v err=%v", persisted, activity, err)
	}
	reachedFence := false
	service.beforeFence = func(context.Context, pgx.Tx) error {
		reachedFence = true
		return nil
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatalf("publish after unrelated activity: %+v (reached final fence: %t)", err, reachedFence)
	}
}

func TestPublicationCreatesRealDesiredRevisionAndRefusesABASourceMovement(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.Publishable || preview.Counts.Included != 1 || preview.Counts.Add != 1 {
		t.Fatalf("preview=%+v", preview)
	}
	page, err := service.PreviewPage(ctx, owner, preview.ID, "")
	if err != nil || len(page.Items) != 1 || !page.Complete {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	var effects int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_assignments)+(SELECT count(*) FROM mdm_cohort_desired_revisions)+(SELECT count(*) FROM mdm_cohort_outbox)`).Scan(&effects); err != nil || effects != 0 {
		t.Fatalf("preview effects=%d err=%v", effects, err)
	}
	publication, err := service.Publish(ctx, owner, preview.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if publication.Pending != 1 {
		t.Fatalf("publication=%+v", publication)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_desired_revisions r JOIN mdm_cohort_outbox o ON o.revision_id=r.id WHERE r.publication_id=$1 AND r.body->'proposal'->>'revision'=r.revision AND o.enrolment_id=$2`, publication.ID, enrolment).Scan(&effects); err != nil || effects != 1 {
		t.Fatalf("real immutable desired revision=%d err=%v", effects, err)
	}
	second, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	// An A -> B -> A change has the same current values but a different movement
	// history. A content digest alone would incorrectly accept this publication.
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0.1' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, second.ID, ""); err == nil {
		t.Fatal("ABA movement accepted")
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_publications`).Scan(&effects); err != nil || effects != 1 {
		t.Fatalf("stale publication leaked=%d err=%v", effects, err)
	}
}

func TestFinalFenceRefusesUnexpectedOwnSourceMutation(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	service.beforeFence = func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE mdm_devices SET os_version='27.0.1' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment)
		return err
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err == nil {
		t.Fatal("unexpected own source mutation exempted")
	}
	var count int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_cohort_publications)+(SELECT count(*) FROM mdm_cohort_outbox)+(SELECT count(*) FROM mdm_cohort_desired_revisions)`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed final fence leaked=%d err=%v", count, err)
	}
}
