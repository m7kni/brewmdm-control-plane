package cohort

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A cohort is published half an hour after sign-in by an OIDC Owner (#1668).
// The publication names the identity that accepted it, its materialisation
// outlives the browser session, and neither the publication nor the
// materialisation survives the identity.
func TestOIDCOwnerPublicationCarriesItsIdentity(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	service.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	background := t.Context()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(background, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	identity := testdb.EnsureIdentity(background, t, h.MigrationPool(), owner.UserID)
	exec(`UPDATE sessions SET fresh_at = clock_timestamp() - interval '30 minutes' WHERE id = $1`, owner.ID)
	accept := func() string {
		t.Helper()
		preview, err := service.Preview(background, owner, request)
		if err != nil {
			t.Fatal(err)
		}
		publication, err := service.Publish(background, owner, preview.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := withdrawalCount(background, t, h, `SELECT count(*) FROM mdm_cohort_publications WHERE id=$1 AND actor_user_id=$2 AND credential_id IS NULL AND oidc_identity_id=$3`, publication.ID, owner.UserID, identity); got != 1 {
			t.Fatalf("publication with its OIDC provenance = %d, want 1", got)
		}
		var item string
		if err = h.ApplicationPool().QueryRow(background, `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1`, publication.ID).Scan(&item); err != nil {
			t.Fatal(err)
		}
		return item
	}
	state := func(item string) (value string) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(background, `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	item := accept()
	exec(`UPDATE sessions SET idle_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`, owner.ID)
	if err := service.MaterialiseOne(background, item); err != nil || state(item) != "materialised" {
		t.Fatalf("materialisation after the session ended = %v, state %s", err, state(item))
	}
	if got := withdrawalCount(background, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1 AND declaration_id=$2`, enrolment, request.Workloads[0].SourceID); got != 1 {
		t.Fatalf("native assignments = %d, want 1", got)
	}
	exec(`UPDATE sessions SET idle_expires_at = clock_timestamp() + interval '1 hour' WHERE id = $1`, owner.ID)
	item = accept()
	exec(`UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identity)
	if err := service.MaterialiseOne(background, item); err != nil || state(item) != "blocked" {
		t.Fatalf("materialisation after the identity ended = %v, state %s, want blocked", err, state(item))
	}
	if _, err := service.Preview(background, owner, request); err == nil {
		t.Fatal("an ended identity previewed a cohort")
	}
}

// Withdrawing every target records the same provenance.
func TestOIDCOwnerWithdrawalCarriesItsIdentity(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	service.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	background := t.Context()
	_, item := acceptRegression(t, service, owner, request, "")
	if err := service.MaterialiseOne(background, item); err != nil {
		t.Fatal(err)
	}
	identity := testdb.EnsureIdentity(background, t, h.MigrationPool(), owner.UserID)
	if _, err := h.MigrationPool().Exec(background, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '30 minutes'`); err != nil {
		t.Fatal(err)
	}
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(background, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	input := WithdrawalRequest{DeclarationID: request.Workloads[0].SourceID, PreviewID: preview.ID}
	view, err := withdrawer.PreviewWithdrawal(background, owner, input)
	if err != nil {
		t.Fatal(err)
	}
	input.SetToken = view.SetToken
	result, err := withdrawer.WithdrawAll(background, owner, input, "oidc-owner-withdrawal")
	if err != nil || result.PublicationID == nil || result.Withdrawn != (WithdrawalCounts{Cohort: 1}) {
		t.Fatalf("withdrawal = %+v, %v", result, err)
	}
	if got := withdrawalCount(background, t, h, `SELECT count(*) FROM mdm_cohort_publications WHERE id=$1 AND credential_id IS NULL AND oidc_identity_id=$2`, *result.PublicationID, identity); got != 1 {
		t.Fatalf("withdrawal publication with its OIDC provenance = %d, want 1", got)
	}
	if got := withdrawalCount(background, t, h, `SELECT count(*) FROM mdm_cohort_target_heads WHERE enrolment_id=$1 AND NOT desired_present`, enrolment); got != 1 {
		t.Fatalf("withdrawn heads = %d, want 1", got)
	}
}

// A namespace retirement disables the connection and ends its sessions but
// touches no ordinary user. Materialisation holds no session, so it holds the
// connection: a retirement that has not committed waits for the accepted
// effect, and one that has committed blocks it (#1668).
func TestOIDCMaterialisationHoldsOffNamespaceRetirement(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	service.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	background := t.Context()
	identity := testdb.EnsureIdentity(background, t, h.MigrationPool(), owner.UserID)
	accept := func() string {
		t.Helper()
		preview, err := service.Preview(background, owner, request)
		if err != nil {
			t.Fatal(err)
		}
		publication, err := service.Publish(background, owner, preview.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		var item string
		if err = h.ApplicationPool().QueryRow(background, `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1`, publication.ID).Scan(&item); err != nil {
			t.Fatal(err)
		}
		return item
	}
	state := func(item string) (value string) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(background, `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	retire := func() error {
		_, err := h.MigrationPool().Exec(background, `UPDATE oidc_connections SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = (SELECT connection_id FROM oidc_identities WHERE id = $1)`, identity)
		return err
	}
	item := accept()
	retired := make(chan error, 1)
	service.afterTargetLocked = func(context.Context, pgx.Tx) error {
		go func() { retired <- retire() }()
		select {
		case err := <-retired:
			t.Errorf("retirement committed (%v) under the materialisation", err)
			retired <- err
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	}
	if err := service.MaterialiseOne(background, item); err != nil || state(item) != "materialised" {
		t.Errorf("materialisation ahead of the retirement = %v, state %s", err, state(item))
	}
	if err := <-retired; err != nil {
		t.Fatal(err)
	}
	service.afterTargetLocked = nil
	if _, err := h.MigrationPool().Exec(background, `UPDATE oidc_connections SET state = 'active', disabled_at = NULL`); err != nil {
		t.Fatal(err)
	}
	item = accept()
	if err := retire(); err != nil {
		t.Fatal(err)
	}
	if err := service.MaterialiseOne(background, item); err != nil || state(item) != "blocked" {
		t.Fatalf("materialisation after the retirement = %v, state %s, want blocked", err, state(item))
	}
}
