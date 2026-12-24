package auth

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// startSSOSessionSchema returns a harness holding
// db/schema.Source(), the current schema with its migration ledger, on its own
// clone of the binary's template. Elevation appends events admitted by
// the current closed audit checks, which the lean auth fixtures leave out.
func startSSOSessionSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func firstSSOOwner(t *testing.T, h *testdb.Harness) OIDCGeneralSessionV1 {
	t.Helper()
	ctx := context.Background()
	user := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users (id,role,state) VALUES ($1,'owner','active')`, user); err != nil {
		t.Fatal(err)
	}
	connection := seedOIDCSessionConnection(ctx, t, h)
	identity := seedOIDCSessionIdentity(ctx, t, h, connection, user)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	minted, err := MintOIDCGeneralSessionV1(ctx, tx, user, identity, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return minted
}
