package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestActiveUserPrincipalPresetsAndClosedModes(t *testing.T) {
	t.Parallel()
	// Keep schema startup outside the deadline for the principal checks.
	h := startAuthSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, tc := range []struct {
		role         string
		plan, manage bool
	}{
		{"owner", true, true}, {"admin", true, true},
		{"operator", false, false}, {"auditor", false, false},
	} {
		id := uuid.New()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,$2,'active')`, id, tc.role); err != nil {
			t.Fatal(err)
		}
		testdb.EnsureIdentity(ctx, t, h.ApplicationPool(), id)
		for _, mode := range []LockMode{LockNone, LockShare} {
			options := pgx.TxOptions{}
			if mode == LockNone {
				options.AccessMode = pgx.ReadOnly
			}
			tx, err := h.ApplicationPool().BeginTx(ctx, options)
			if err != nil {
				t.Fatal(err)
			}
			defer func(tx pgx.Tx) { _ = tx.Rollback(ctx) }(tx)
			p, err := ResolveActiveUserPrincipal(ctx, tx, id, mode)
			if err != nil || p.UserID != id || len(p.Assignments) != 1 || p.Assignments[0].ID != id ||
				string(p.Assignments[0].Role) != tc.role || p.Assignments[0].CustomRoleID.Valid ||
				p.Assignments[0].RoleRevision != 0 || p.Assignments[0].Capabilities.Has(authz.FleetConfigPlan) != tc.plan ||
				p.Assignments[0].Capabilities.Has(authz.AccessMutate) != tc.manage {
				t.Fatalf("%s mode %d: %+v %v", tc.role, mode, p, err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func(tx pgx.Tx) { _ = tx.Rollback(ctx) }(tx)
		for _, mode := range []LockMode{LockNone, LockShare} {
			if _, err := ResolveActiveUserPrincipal(ctx, tx, id, mode); !errors.Is(err, ErrSessionUnavailable) {
				t.Fatalf("disabled %s mode %d: %v", tc.role, mode, err)
			}
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	validID := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, validID); err != nil {
		t.Fatal(err)
	}
	testdb.EnsureIdentity(ctx, t, h.ApplicationPool(), validID)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, tc := range []struct {
		tx   pgx.Tx
		id   uuid.UUID
		mode LockMode
	}{
		{nil, validID, LockNone}, {tx, uuid.Nil, LockShare},
		{tx, uuid.New(), LockNone}, {tx, validID, LockUpdate}, {tx, validID, LockMode(255)},
	} {
		if _, err := ResolveActiveUserPrincipal(ctx, tc.tx, tc.id, tc.mode); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("invalid input mode %d: %v", tc.mode, err)
		}
	}
}

func TestActiveUserPrincipalPreservesUnlockedAndSharedMinterModes(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h := startAuthSchema(t)
	id := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, id); err != nil {
		t.Fatal(err)
	}
	testdb.EnsureIdentity(ctx, t, h.ApplicationPool(), id)
	for _, mode := range []LockMode{LockNone, LockShare} {
		holder, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func(tx pgx.Tx) { _ = tx.Rollback(ctx) }(holder)
		if _, err := ResolveActiveUserPrincipal(ctx, holder, id, mode); err != nil {
			t.Fatal(err)
		}
		other, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func(tx pgx.Tx) { _ = tx.Rollback(ctx) }(other)
		var observed uuid.UUID
		if err := other.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 FOR SHARE NOWAIT`, id).Scan(&observed); err != nil || observed != id {
			t.Fatalf("compatible share mode %d: %v", mode, err)
		}
		err = other.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE NOWAIT`, id).Scan(&observed)
		if mode == LockNone && err != nil {
			t.Fatalf("unlocked minter acquired a row lock: %v", err)
		}
		if mode == LockShare {
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
				t.Fatalf("shared minter did not block exact-row update: %v", err)
			}
		}
		_ = other.Rollback(ctx)
		if err := holder.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
