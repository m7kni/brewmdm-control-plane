package scim

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// A SCIM write verified under one credential can queue behind the Owner lock
// while that credential is rotated or its namespace is replaced (#1667). After
// the wait every write re-reads its own credential and is refused when it is no
// longer the active one of the active connection.

type queuedWrite struct {
	name string
	run  func(d *directory, existing User) error
}

func queuedWrites() []queuedWrite {
	return []queuedWrite{
		{"create user", func(d *directory, _ User) error {
			_, err := d.upsert("queued-subject")
			return err
		}},
		{"adopt a locally assigned user", func(d *directory, _ User) error {
			_, err := d.upsert("assigned-subject")
			return err
		}},
		{"deactivate user", func(d *directory, existing User) error {
			return d.svc.DeactivateUser(d.ctx, d.actor, existing.ID)
		}},
		{"replace group", func(d *directory, _ User) error {
			_, err := d.svc.ReplaceGroup(d.ctx, d.actor, Group{ID: "operators", DisplayName: "renamed"})
			return err
		}},
		{"delete group", func(d *directory, _ User) error {
			return d.svc.DeleteGroup(d.ctx, d.actor, "operators")
		}},
	}
}

func (d *directory) directoryState() string {
	d.t.Helper()
	var state string
	d.row(`SELECT (SELECT COALESCE(jsonb_agg(to_jsonb(u) ORDER BY u.id),'[]') FROM users u)::text
		|| (SELECT COALESCE(jsonb_agg(to_jsonb(i) ORDER BY i.id),'[]') FROM oidc_identities i)::text
		|| (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]') FROM scim_identities s)::text
		|| (SELECT COALESCE(jsonb_agg(to_jsonb(g) ORDER BY g.connection_id,g.external_group_id),'[]') FROM scim_groups g)::text
		|| (SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY m.connection_id,m.external_group_id,m.scim_identity_id),'[]') FROM scim_group_memberships m)::text
		|| (SELECT count(*) FROM sessions WHERE revoked_at IS NULL)::text
		|| (SELECT count(*) FROM scim_provisioning_audit_events)::text
		|| (SELECT count(*) FROM audit_events)::text`, &state)
	return state
}

func TestSCIMWritesQueuedBehindARotationOrReplacementAreRefused(t *testing.T) {
	t.Parallel()
	invalidations := []struct {
		name  string
		apply func(d *directory, tx pgx.Tx) error
	}{
		{"rotation", func(d *directory, tx pgx.Tx) error {
			if _, err := tx.Exec(d.ctx, "UPDATE scim_bearer_credentials SET state='retired',retired_at=clock_timestamp() WHERE state='active'"); err != nil {
				return err
			}
			_, err := tx.Exec(d.ctx, "INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at,connection_id) VALUES ($1,sha256('rotated'),'active',clock_timestamp(),$2)", uuid.New(), d.connection)
			return err
		}},
		{"namespace replacement", func(d *directory, tx pgx.Tx) error {
			// The credential row itself stays active: the connection decides.
			return d.replaceNamespaceIn(tx)
		}},
	}
	for _, invalidation := range invalidations {
		for _, write := range queuedWrites() {
			t.Run(invalidation.name+"/"+write.name, func(t *testing.T) {
				d := newDirectory(t)
				d.mapping("operators", "operator")
				existing := d.mustUpsert("existing-subject")
				d.members("operators", existing.ID)
				d.session(d.userOf(existing.ID))
				holder, err := d.h.ApplicationPool().Begin(d.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = holder.Rollback(context.WithoutCancel(d.ctx)) }()
				if err := auth.AcquireOwnerInvariantLock(d.ctx, holder); err != nil {
					t.Fatal(err)
				}
				result := make(chan error, 1)
				go func() { result <- write.run(d, existing) }()
				waitForLockWaiters(d.ctx, t, d.h, "pg_advisory_xact_lock", 1)
				if err := invalidation.apply(d, holder); err != nil {
					t.Fatal(err)
				}
				// The subject is assigned locally in whichever namespace is now
				// active, so a stale principal would have something to take over.
				assigned := uuid.New()
				if _, err := holder.Exec(d.ctx, "INSERT INTO users (id,role,role_source) VALUES ($1,'admin','local')", assigned); err != nil {
					t.Fatal(err)
				}
				if _, err := holder.Exec(d.ctx, "INSERT INTO oidc_identities (connection_id,issuer,subject,user_id) SELECT id,issuer,'assigned-subject',$1 FROM oidc_connections WHERE state='active'", assigned); err != nil {
					t.Fatal(err)
				}
				if err := holder.Commit(d.ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case err = <-result:
				case <-time.After(30 * time.Second):
					t.Fatal("the queued write did not finish")
				}
				if !errors.Is(err, ErrForbidden) {
					t.Fatalf("queued write = %v, want ErrForbidden", err)
				}
				if role, _, state := d.role(assigned); role == nil || *role != "admin" || state != "active" {
					t.Fatal("a stale principal changed the locally assigned user")
				}
				// Nothing else moves: the same writes are refused again, unchanged.
				before := d.directoryState()
				if err := write.run(d, existing); !errors.Is(err, ErrForbidden) {
					t.Fatalf("a stale principal's later write = %v, want ErrForbidden", err)
				}
				if d.directoryState() != before {
					t.Fatal("a refused write changed the directory")
				}
				if d.count("SELECT count(*) FROM scim_identities WHERE external_id IN ('queued-subject','assigned-subject')") != 0 ||
					d.count("SELECT count(*) FROM scim_identities WHERE id=$1 AND active", existing.ID) != 1 ||
					d.count("SELECT count(*) FROM scim_group_memberships WHERE scim_identity_id=$1", existing.ID) != 1 ||
					d.count("SELECT count(*) FROM scim_groups WHERE display_name='operators'") != 1 {
					t.Fatal("a stale principal's queued write took effect")
				}
			})
		}
	}
}
