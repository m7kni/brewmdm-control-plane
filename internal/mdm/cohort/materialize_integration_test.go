package cohort

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func TestAcceptedDeclarationMaterialisationIsIdempotentAndGenerationBound(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	service.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := service.Publish(ctx, owner, preview.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	var item string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1`, publication.ID).Scan(&item); err != nil {
		t.Fatal(err)
	}
	// Browser expiry after acceptance is not silently refreshed or reused as
	// asynchronous authority. The immutable grant retains the native credential.
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if err = service.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	if err = service.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	var count int
	var state, reason string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT state,COALESCE(reason,'') FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state, &reason); err != nil || state != "materialised" {
		t.Fatalf("materialisation state=%s reason=%s err=%v", state, reason, err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1 AND declaration_id=$2`, enrolment, request.Workloads[0].SourceID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("native assignments=%d err=%v", count, err)
	}
	// A second accepted item must not cross reauthentication merely because the
	// enrollment UUID survives. Restore the fixture session before acceptance.
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	second, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	next, err := service.Publish(ctx, owner, second.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1`, next.ID).Scan(&item); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if err = service.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state); err != nil || state != "blocked" {
		t.Fatalf("old-generation state=%s err=%v", state, err)
	}
}
