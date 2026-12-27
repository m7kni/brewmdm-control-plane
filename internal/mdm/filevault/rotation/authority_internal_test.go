package rotation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// A database fault while proving authority is a dependency failure (503),
// never a refusal (403): the route must not tell a fresh Owner they
// lack authority because a lock timed out.
func TestRequireOwnerReportsDatabaseFaultsApartFromRefusals(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	user := uuid.New()
	if _, err = rolefixture.Create(ctx, h.MigrationPool(), rolefixture.RoleSpec{UserID: user, Role: "owner"}); err != nil {
		t.Fatal(err)
	}

	refused, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = refused.Rollback(ctx) }()
	if err = requireOwner(ctx, refused, user, uuid.New()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an unknown session err=%v, want ErrForbidden", err)
	}
	// The refused check still locked the user row; release it.
	if err = refused.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	holder, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err = holder.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, user); err != nil {
		t.Fatal(err)
	}
	faulted, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = faulted.Rollback(ctx) }()
	if _, err = faulted.Exec(ctx, `SET LOCAL lock_timeout = '200ms'`); err != nil {
		t.Fatal(err)
	}
	err = requireOwner(ctx, faulted, user, uuid.New())
	if err == nil || errors.Is(err, ErrForbidden) {
		t.Fatalf("a lock timeout while proving authority err=%v, want a dependency failure", err)
	}
}
