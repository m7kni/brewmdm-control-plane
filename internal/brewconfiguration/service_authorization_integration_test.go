package brewconfiguration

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

func TestOIDCMintedSessionsAuthorizeBrewConfigurationByRole(t *testing.T) {
	harness := startBrewConfigurationAuthorizationSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool())
	for _, tc := range []struct {
		role  string
		write error
	}{
		{"owner", nil},
		{"auditor", ErrForbidden},
	} {
		userID := uuid.New()
		if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, tc.role); err != nil {
			t.Fatalf("seed %s: %v", tc.role, err)
		}
		identityID := testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), userID)

		tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
		if err != nil {
			t.Fatalf("begin OIDC mint transaction: %v", err)
		}
		minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, userID, identityID, rand.Reader)
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("mint OIDC session: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit OIDC session: %v", err)
		}

		if err := service.authorize(ctx, minted.Session, authz.BrewConfigurationRead); err != nil {
			t.Fatalf("%s Brew configuration read authorization error = %v", tc.role, err)
		}
		tx, err = harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
		if err != nil {
			t.Fatalf("begin write-authority transaction: %v", err)
		}
		_, err = fresh(ctx, tx, minted.Session, authz.BrewConfigurationManage, time.Now().UTC())
		_ = tx.Rollback(ctx)
		if !errors.Is(err, tc.write) {
			t.Fatalf("%s Brew configuration write authorization error = %v, want %v", tc.role, err, tc.write)
		}
	}
}

func startBrewConfigurationAuthorizationSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load authorization schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
