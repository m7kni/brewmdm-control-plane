package fleetbrewfilesuite

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

func (f *scimDeprovisionFixture) makeLocal(t *testing.T) {
	t.Helper()
	// Only a local person can be edited through Access. Keep the same user,
	// provider identity and revoked credentials for the restoration proof.
	pool := f.h.MigrationPool()
	if _, err := pool.Exec(f.ctx, `DELETE FROM scim_group_memberships WHERE scim_identity_id=$1`, f.scimID); err != nil {
		t.Fatal(err)
	}
	if tag, err := pool.Exec(f.ctx, `DELETE FROM scim_identities WHERE id=$1`, f.scimID); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("detach directory fixture: %v", err)
	}
}

func TestMountedSCIMDemotionRevokesTokens(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"replace", "delete", "mapping", "upsert"} {
		t.Run(operation, func(t *testing.T) {
			f := newSCIMDeprovisionFixture(t)
			service, err := scim.NewService(f.h.ApplicationPool())
			if err != nil {
				t.Fatal(err)
			}
			mapRole := func(role scim.ProvisionedRole) error {
				choice := scim.GroupMappingChoice{Role: role}
				preview, err := service.PreviewGroupMapping(f.ctx, "managed", choice)
				if err != nil {
					return err
				}
				return service.SetGroupMapping(f.ctx, f.actor, "managed", choice, preview.Version)
			}
			if err := mapRole(scim.RoleOperator); err != nil {
				t.Fatal(err)
			}
			// Seed membership and provenance without first demoting this legacy token holder.
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE access_assignments SET role_source='scim' WHERE user_id=$1`, f.minter.UserID); err != nil {
				t.Fatal(err)
			}
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO scim_groups(external_group_id,display_name,created_at,updated_at) VALUES('managed','Managed',clock_timestamp(),clock_timestamp());`); err != nil {
				t.Fatal(err)
			}
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO scim_group_memberships(external_group_id,scim_identity_id,created_at) VALUES('managed',$1,clock_timestamp())`, f.scimID); err != nil {
				t.Fatal(err)
			}
			f.expectUse("before demotion", http.StatusForbidden)
			// A replay that does not change role stays a lifecycle no-op, not
			// a backfill of legacy tokens already disallowed by that role.
			if got := f.scim(http.MethodPut, scimReactivatePut); got != http.StatusOK {
				t.Fatalf("no-op upsert=%d", got)
			}
			for _, token := range f.minted {
				f.expectNotRevoked(token)
			}
			switch operation {
			case "mapping":
				if err := mapRole(scim.RoleAuditor); err != nil {
					t.Fatal(err)
				}
			case "upsert":
				// First correlation/no mapped membership can demote too.
				if _, err := f.h.ApplicationPool().Exec(f.ctx, `DELETE FROM scim_group_memberships WHERE scim_identity_id=$1`, f.scimID); err != nil {
					t.Fatal(err)
				}
				if got := f.scim(http.MethodPut, scimReactivatePut); got != http.StatusOK {
					t.Fatalf("upsert=%d", got)
				}
			default:
				method, body, want := http.MethodPut, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Managed","members":[]}`, http.StatusOK
				if operation == "delete" {
					method, body, want = http.MethodDelete, "", http.StatusNoContent
				}
				req := httptest.NewRequest(method, "/scim/v2/Groups/managed", strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+f.bearer)
				if body != "" {
					req.Header.Set("Content-Type", "application/scim+json")
				}
				response := httptest.NewRecorder()
				f.router.ServeHTTP(response, req)
				if response.Code != want {
					t.Fatalf("group %s=%d %s", operation, response.Code, response.Body.String())
				}
			}
			// A remap to Auditor leaves that role; removing the membership leaves
			// the user in no mapped group, which holds no console role.
			var role *string
			wantRole := "auditor"
			if operation != "mapping" {
				wantRole = ""
			}
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=$1)`, f.minter.UserID).Scan(&role); err != nil || (wantRole == "") != (role == nil) || (role != nil && *role != wantRole) {
				t.Fatalf("role=%v want=%q err=%v", role, wantRole, err)
			}
			f.expectUse("after demotion", http.StatusUnauthorized)
			if operation == "mapping" {
				for _, token := range f.minted {
					f.expectLifecycleRevocation(token)
				}
			} else {
				f.expectSCIMRevocation()
			}
			// Restore through Access so the Owner edit supersedes any pending
			// directory assignment. Prove the role is live before testing refusal.
			var projection access.AssignmentProjection
			if err := pgx.BeginTxFunc(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				var err error
				projection, err = access.ReadAssignments(f.ctx, tx, f.minter.UserID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			restore := access.AssignmentSet{ExpectedVersion: projection.Version, Assignments: []access.RoleChoice{{Role: authz.Owner, Scope: access.Scope{Kind: "fleet"}}}}
			if _, err := f.access.SetAssignments(f.ctx, f.actor, f.minter.UserID, restore); !errors.Is(err, access.ErrConflict) {
				t.Fatalf("directory person accepted local edit: %v", err)
			}
			f.makeLocal(t)
			if _, err := f.access.SetAssignments(f.ctx, f.actor, f.minter.UserID, restore); err != nil {
				t.Fatalf("restore Owner: %v", err)
			}
			var restored bool
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS (
				SELECT 1 FROM users u JOIN access_assignments x ON x.user_id=u.id JOIN audit_events a ON a.id=x.current_role_event_id
				WHERE u.id=$1 AND u.state='active' AND u.removed_at IS NULL AND x.role=$2 AND x.role_source='local'
				AND a.event_type='user.role-assigned' AND a.actor_user_id=$3 AND a.subject_id=u.id
				AND a.data->>'source'='edit' AND a.data->>'preset'=x.role
			)`, f.minter.UserID, authz.Owner, f.actor.UserID).Scan(&restored); err != nil || !restored {
				t.Fatalf("active Owner with the current role edit = %t, err=%v", restored, err)
			}
			f.expectUse("after restored role", http.StatusUnauthorized)
			f.expectNotRevoked(f.survivor)
		})
	}
}

// Pause the real lifecycle while it owns the user row. The exact authority
// backend then blocks on that lifecycle backend. On the old session-first
// path it already owns the session row: releasing the lifecycle forces the
// actual user/session cycle, not just an unrelated database lock wait.
func TestLifecycleAndSessionAuthorityShareUserFirstOrder(t *testing.T) {
	t.Parallel()
	for _, lifecycle := range []string{"scim", "disable"} {
		for _, authority := range []string{"principal", "fresh", "enrollment"} {
			t.Run(lifecycle+"/"+authority, func(t *testing.T) {
				f := newSCIMDeprovisionFixture(t)
				if lifecycle == "disable" {
					f.makeLocal(t)
				}
				if _, err := f.h.MigrationPool().Exec(f.ctx, `
CREATE FUNCTION pause_followup_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock_shared(364001);
 RETURN NEW;
END $$;
CREATE TRIGGER pause_followup_lifecycle BEFORE UPDATE ON users
FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION pause_followup_lifecycle()`); err != nil {
					t.Fatal(err)
				}
				gate, err := f.h.AdminPool().Acquire(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer gate.Release()
				if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_lock(364001)`); err != nil {
					t.Fatal(err)
				}
				defer func() { _, _ = gate.Exec(f.ctx, `SELECT pg_advisory_unlock(364001)`) }()
				finished := make(chan error, 1)
				go func() {
					if lifecycle == "scim" {
						code := f.scim(http.MethodDelete, "")
						if code != http.StatusNoContent {
							finished <- errors.New(http.StatusText(code))
							return
						}
						finished <- nil
					} else {
						finished <- f.access.ChangeLifecycle(f.ctx, f.actor, f.minter.UserID, "disable")
					}
				}()
				var lifecyclePID int
				ticker := time.NewTicker(10 * time.Millisecond)
				defer ticker.Stop()
				for lifecyclePID == 0 {
					if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT COALESCE((SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)) AND wait_event='advisory'),0)`, gate.Conn().PgConn().PID()).Scan(&lifecyclePID); err != nil {
						t.Fatal(err)
					}
					if lifecyclePID == 0 {
						select {
						case <-ticker.C:
						case err := <-finished:
							t.Fatalf("lifecycle finished before pause: %v", err)
						case <-f.ctx.Done():
							t.Fatal(f.ctx.Err())
						}
					}
				}
				tx, err := f.h.ApplicationPool().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				var pid int
				if err := tx.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
					t.Fatal(err)
				}
				authorized := make(chan error, 1)
				go func() {
					user, session := uuid.MustParse(f.minter.UserID), uuid.MustParse(f.minter.ID)
					var err error
					switch authority {
					case "principal":
						err = auth.RequireSessionCapability(f.ctx, tx, user, session, time.Now().UTC(), authz.FleetRead)
					case "fresh":
						err = auth.RequireFreshSessionCapability(f.ctx, tx, user, session, time.Now().UTC(), authz.DeviceDestructive)
					case "enrollment":
						_, err = auth.RequireFreshEnrollmentSessionCapability(f.ctx, tx, user, session, authz.DeviceApprove)
					}
					_ = tx.Rollback(f.ctx)
					authorized <- err
				}()
				for {
					var blocked bool
					if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT $2=ANY(pg_blocking_pids($1))`, pid, lifecyclePID).Scan(&blocked); err != nil {
						t.Fatal(err)
					}
					if blocked {
						break
					}
					select {
					case <-ticker.C:
					case err := <-authorized:
						t.Fatalf("authority returned before user contention: %v", err)
					case <-f.ctx.Done():
						t.Fatal(f.ctx.Err())
					}
				}
				if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_unlock(364001)`); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-finished:
					if err != nil {
						t.Errorf("lifecycle failed (possible 40P01): %v", err)
					}
				case <-f.ctx.Done():
					t.Fatal(f.ctx.Err())
				}
				select {
				case err := <-authorized:
					if !errors.Is(err, auth.ErrSessionUnavailable) {
						t.Fatalf("authority after disable=%v, want unavailable without 40P01", err)
					}
				case <-f.ctx.Done():
					t.Fatal(f.ctx.Err())
				}
			})
		}
	}
}
