package customattribute

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestOIDCMintedOwnerSessionAuthorizesCustomAttributeReadsAndWrites(t *testing.T) {
	harness := startCustomAttributeAuthorizationSchema(t)
	ctx := context.Background()
	ownerID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID); err != nil {
		t.Fatalf("seed OIDC owner: %v", err)
	}
	identityID := testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), ownerID)

	tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin OIDC mint transaction: %v", err)
	}
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, ownerID, identityID, rand.Reader)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("mint OIDC session: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit OIDC session: %v", err)
	}

	service := NewService(harness.ApplicationPool())
	if err := service.authorize(ctx, minted.Session, authz.CustomAttributesRead); err != nil {
		t.Fatalf("OIDC custom-attribute read authorization error = %v", err)
	}
	write := func() error {
		t.Helper()
		tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
		if err != nil {
			t.Fatalf("begin write-authority transaction: %v", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = fresh(ctx, tx, minted.Session, authz.CustomAttributesManage, time.Now().UTC())
		return err
	}
	if err := write(); err != nil {
		t.Fatalf("OIDC custom-attribute write authorization error = %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE oidc_identities SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1`, identityID); err != nil {
		t.Fatalf("end the identity: %v", err)
	}
	if err := write(); !errors.Is(err, ErrForbidden) {
		t.Fatalf("write after the identity ended = %v, want ErrForbidden", err)
	}
}

func startCustomAttributeAuthorizationSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
