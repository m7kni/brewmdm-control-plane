package testdb

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
)

// DeviceAccessGroup gives actor a scope containing device. The owner may
// change the group's rule independently of the current published roster.
func DeviceAccessGroup(t testing.TB, h *Harness, owner, actor, device string) string {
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
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, device)
	exec(`UPDATE device_groups SET current_revision=1 WHERE id=$1`, group)
	exec(`INSERT INTO user_device_group_scopes(user_id,set_by_user_id,set_at) VALUES($1,$2,now())`, actor, owner)
	exec(`INSERT INTO user_device_group_scope_groups(user_id,group_id) VALUES($1,$2)`, actor, group)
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
