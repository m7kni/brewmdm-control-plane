package testdb

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// AssignCustomRole gives actor a role with the specified capabilities. Include
// their read prerequisites so a scope test cannot pass for lack of authority.
func AssignCustomRole(t testing.TB, h *Harness, owner, actor string, capabilities ...string) {
	t.Helper()
	ctx := t.Context()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	role := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
		VALUES($1,$2,1,$3,now(),$3,now())`, role, "Fixture "+role.String(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) SELECT $1,unnest($2::text[])`, role, capabilities); err != nil {
		t.Fatal(err)
	}
	if err := rolefixture.Set(ctx, tx, rolefixture.RoleSpec{UserID: uuid.MustParse(actor), Role: "custom", CustomRoleID: uuid.NullUUID{UUID: role, Valid: true}, Source: "local"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// DeviceAccessGroup gives actor a scope containing device. The owner may
// change the group's rule independently of the current published roster.
func DeviceAccessGroup(t testing.TB, h *Harness, owner, actor, device string) string {
	t.Helper()
	return accessGroup(t, h, owner, actor, device, "")
}

func EnrolmentAccessGroup(t testing.TB, h *Harness, owner, actor, enrolment string) string {
	t.Helper()
	return accessGroup(t, h, owner, actor, "", enrolment)
}

func accessGroup(t testing.TB, h *Harness, owner, actor, device, enrolment string) string {
	t.Helper()
	group := uuid.NewString()
	digest := sha256.Sum256([]byte(group))
	tx, err := h.ApplicationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,now(),now())`, group, "Access "+group, owner)
	exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Access',$2,$3,now())`, group, digest[:], owner)
	if enrolment != "" {
		exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, enrolment)
	} else if device != "" {
		exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, device)
	}
	exec(`UPDATE device_groups SET current_revision=1 WHERE id=$1`, group)
	if err := rolefixture.SetScope(t.Context(), tx, rolefixture.ScopeSpec{
		UserID: uuid.MustParse(actor), Limited: true,
		SetByUserID: uuid.NullUUID{UUID: uuid.MustParse(owner), Valid: true},
		GroupIDs:    []uuid.UUID{uuid.MustParse(group)},
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	return group
}

// SetAccessRule installs a rule without republishing the group's roster.
func SetAccessRule(t testing.TB, h *Harness, owner, group, rule string) {
	t.Helper()
	if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,$2::jsonb,$3,now(),now())
 ON CONFLICT(group_id) DO UPDATE SET rule=EXCLUDED.rule`, group, rule, owner); err != nil {
		t.Fatal(err)
	}
}

// BehindGroupWriter waits for the operation to request its lease and then
// commits the publication. A write that runs straight through fails the test.
func BehindGroupWriter(t testing.TB, h *Harness, publish func(pgx.Tx), write func(context.Context) error) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err = tx.Exec(ctx, `SELECT singleton FROM group_protected_target_lease FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- write(ctx) }()
	for {
		var waiting bool
		if err = h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("write finished before group publication: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if publish != nil {
		publish(tx)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return <-done
}
