package layercompose

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func TestQ4OwnerSSORawUploadReplacement(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := uuid.New()
	if _, err := rolefixture.Create(ctx, pool, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	identity := testdb.EnsureIdentity(ctx, t, pool, owner)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, owner, identity, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	enrolment := layerEnrolment(t, h)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(NewAuthoring(pool, validator, nil))
	first, err := service.Upload(ctx, layerSession(t, h, "operator"), enrolment.String(), q4Profile(), "owner-sso-initial-profile")
	if err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Replace(string(q4Profile()), "Adapter profile", "Revised profile", 1))
	second, err := service.Upload(ctx, minted.Session, enrolment.String(), changed, "owner-sso-revised-profile")
	if err != nil {
		t.Fatalf("fresh SSO Owner replacement: %v", err)
	}
	if second.LayerAssignmentID != first.LayerAssignmentID || second.LayerRevision != first.LayerRevision+1 {
		t.Fatalf("replacement=%+v, original=%+v", second, first)
	}
	// Raw upload is routine (#1550): the SSO Owner's replay is refused once
	// the session has idled out, not for the age of its sign-in alone.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, minted.Session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, minted.Session, enrolment.String(), changed, "owner-sso-revised-profile"); !errors.Is(err, profiles.ErrForbidden) {
		t.Fatalf("idled-out SSO Owner replay: %v", err)
	}
}
