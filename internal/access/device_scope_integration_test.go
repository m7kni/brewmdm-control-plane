package access

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedScopeGroup(ctx context.Context, t *testing.T, harness *testdb.Harness, creator string) string {
	t.Helper()
	group := uuid.NewString()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, group, "Scope "+group, creator); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Scope',$2,$3,clock_timestamp())`, group, make([]byte, 32), creator); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return group
}

func TestDeviceGroupScopeRefusesIneligibleRoster(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAccessLifecycleCompleteSchema(t)
	owner := seedLifecycleSession(ctx, t, h, authz.Owner)
	person := seedLifecycleSession(ctx, t, h, authz.Operator)
	group := seedScopeGroup(ctx, t, h, owner.UserID)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE device_group_revisions SET protected_target_eligible=false WHERE group_id=$1 AND revision=1`, group); err != nil {
		t.Fatal(err)
	}
	service := NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	if err := assignScope(ctx, t, service, owner, person.UserID, []string{group}); !errors.Is(err, ErrConflict) {
		t.Fatalf("scope to ineligible roster = %v, want conflict", err)
	}
	if entries := readScopeAudit(ctx, t, h, person.UserID); len(entries) != 0 {
		t.Fatalf("refused scope wrote audit entries: %v", entries)
	}
}

type scopeAudit struct {
	actor, subject string
	groups         []string
	isNull         bool
}

func readScopeAudit(ctx context.Context, t *testing.T, harness *testdb.Harness, subject string) []scopeAudit {
	t.Helper()
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT actor_user_id::text,subject_id::text,data FROM audit_events WHERE event_type='access.user.device-scope.changed' AND subject_id=$1 ORDER BY occurred_at,id`, subject)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []scopeAudit
	for rows.Next() {
		var entry scopeAudit
		var data []byte
		if err := rows.Scan(&entry.actor, &entry.subject, &data); err != nil {
			t.Fatal(err)
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(data, &body); err != nil || len(body) != 2 || string(body["schemaVersion"]) != "1" || body["deviceGroupIds"] == nil {
			t.Fatalf("audit data %s: %v", data, err)
		}
		entry.isNull = string(body["deviceGroupIds"]) == "null"
		if !entry.isNull {
			if err := json.Unmarshal(body["deviceGroupIds"], &entry.groups); err != nil {
				t.Fatal(err)
			}
		}
		got = append(got, entry)
	}
	return got
}

// An Owner scopes an Operator to device groups, changes the groups and makes
// the person fleet-wide again. Each change is stored, audited with the actor,
// the person and the group ids, and a new scope revokes the person's API
// tokens; repeating an unchanged scope writes nothing (#2927).
func TestDeviceGroupScopeIsStoredAuditedAndRevokesTokens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAccessLifecycleCompleteSchema(t)
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	person := seedLifecycleSession(ctx, t, harness, authz.Operator)
	first, second := seedScopeGroup(ctx, t, harness, owner.UserID), seedScopeGroup(ctx, t, harness, owner.UserID)
	token := uuid.New()
	digest := sha256.Sum256([]byte(token.String()))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'fleet reader',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, token, digest[:], person.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'fleet:read')`, token); err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	restricts := func(endpoint string) (bool, bool) {
		t.Helper()
		var restricted, admitted bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT public.access_restricted($1::uuid, ARRAY(SELECT id FROM access_assignments WHERE user_id=$1), false, NULL::uuid[]), public.access_endpoint($1::uuid, ARRAY(SELECT id FROM access_assignments WHERE user_id=$1), false, NULL::uuid[], $2::uuid)`, person.UserID, endpoint).Scan(&restricted, &admitted); err != nil {
			t.Fatal(err)
		}
		return restricted, admitted
	}

	if err := assignScope(ctx, t, service, owner, person.UserID, []string{second, first}); err != nil {
		t.Fatalf("scope: %v", err)
	}
	if err := assignScope(ctx, t, service, owner, person.UserID, []string{first, second}); err != nil {
		t.Fatalf("unchanged scope: %v", err)
	}
	if restricted, admitted := restricts(uuid.NewString()); !restricted || admitted {
		t.Fatalf("scoped person restricted=%t admitted=%t", restricted, admitted)
	}
	if err := assignScope(ctx, t, service, owner, person.UserID, []string{first}); err != nil {
		t.Fatalf("narrow: %v", err)
	}
	if err := assignScope(ctx, t, service, owner, person.UserID, nil); err != nil {
		t.Fatalf("fleet-wide: %v", err)
	}
	if restricted, admitted := restricts(uuid.NewString()); restricted || !admitted {
		t.Fatalf("fleet-wide person restricted=%t admitted=%t", restricted, admitted)
	}
	got := readScopeAudit(ctx, t, harness, person.UserID)
	sorted := []string{first, second}
	if sorted[1] < sorted[0] {
		sorted[0], sorted[1] = sorted[1], sorted[0]
	}
	if len(got) != 3 || got[0].actor != owner.UserID || len(got[0].groups) != 2 || got[0].groups[0] != sorted[0] || got[0].groups[1] != sorted[1] ||
		len(got[1].groups) != 1 || got[1].groups[0] != first || !got[2].isNull {
		t.Fatalf("scope audit = %+v", got)
	}
	var revoked bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM api_tokens WHERE id=$1`, token).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("token minted before the scope revoked=%t err=%v", revoked, err)
	}
}

func TestTokenFollowsCommittedAssignmentSet(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	person := seedLifecycleSession(f.ctx, t, f.h, authz.Operator)
	token := uuid.New()
	digest := sha256.Sum256([]byte(token.String()))
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `WITH minted AS (
 INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
 VALUES($1,'set reader',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour') RETURNING id)
 INSERT INTO api_token_scopes(token_id,scope) SELECT id,'fleet:read' FROM minted`, token, digest[:], person.UserID); err != nil {
		t.Fatal(err)
	}
	before := displayed(f.ctx, t, f.service, person.UserID)
	limited := RoleChoice{Role: authz.Operator, Scope: Scope{Kind: "groups", DeviceGroupIDs: []string{}}}
	auditor := RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}}
	invalid := RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "groups", DeviceGroupIDs: []string{uuid.NewString()}}}
	request := AssignmentSet{ExpectedVersion: before.Version, Assignments: []RoleChoice{limited, invalid}}
	if _, err := f.service.SetAssignments(f.ctx, f.owner, person.UserID, request); !errors.Is(err, ErrConflict) || displayed(f.ctx, t, f.service, person.UserID).Version != before.Version || len(readScopeAudit(f.ctx, t, f.h, person.UserID)) != 0 {
		t.Fatalf("invalid second grant did not roll back the set: %v", err)
	}
	request.Assignments[1] = auditor
	if _, err := f.service.SetAssignments(f.ctx, f.owner, person.UserID, request); err != nil {
		t.Fatal(err)
	}
	if f.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NULL`, token) != 1 {
		t.Fatal("intermediate Operator restriction revoked a still-covered read token")
	}
	if err := assignChoice(f.ctx, t, f.service, f.owner, person.UserID, limited); err != nil {
		t.Fatal(err)
	}
	if f.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NOT NULL`, token) != 1 {
		t.Fatal("dropping fleet Auditor retained an uncovered read token")
	}
}

// The authority is a role change's: an Admin may scope an Operator but not
// another Admin or an Owner, nobody may scope themselves, an Owner is never
// scoped, and unknown or duplicate groups are refused without writing.
func TestDeviceGroupScopeFollowsTheRoleChangeCeiling(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAccessLifecycleCompleteSchema(t)
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	otherOwner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	admin := seedLifecycleSession(ctx, t, harness, authz.Admin)
	otherAdmin := seedLifecycleSession(ctx, t, harness, authz.Admin)
	operator := seedLifecycleSession(ctx, t, harness, authz.Operator)
	group := seedScopeGroup(ctx, t, harness, owner.UserID)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	for _, test := range []struct {
		name    string
		actor   auth.Session
		subject string
		groups  []string
		want    error
	}{
		{"operator holds no access.mutate", operator, admin.UserID, []string{group}, ErrForbidden},
		{"admin scopes another admin", admin, otherAdmin.UserID, []string{group}, ErrForbidden},
		{"admin scopes an owner", admin, owner.UserID, []string{group}, ErrForbidden},
		{"admin scopes themselves", admin, admin.UserID, []string{group}, ErrForbidden},
		{"owner scopes an owner", owner, otherOwner.UserID, []string{group}, ErrConflict},
		{"unknown group", owner, operator.UserID, []string{uuid.NewString()}, ErrConflict},
		{"owner scopes an admin", owner, admin.UserID, []string{}, ErrConflict},
		{"duplicate group", owner, operator.UserID, []string{group, group}, ErrInvalidInput},
		{"malformed group", owner, operator.UserID, []string{"not-a-group"}, ErrInvalidInput},
	} {
		if err := assignScope(ctx, t, service, test.actor, test.subject, test.groups); !errors.Is(err, test.want) {
			t.Fatalf("%s = %v, want %v", test.name, err, test.want)
		}
	}
	var scopes int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM access_assignments WHERE limited)+(SELECT count(*) FROM audit_events WHERE event_type='access.user.device-scope.changed')`).Scan(&scopes); err != nil || scopes != 0 {
		t.Fatalf("refusals wrote %d rows (err %v)", scopes, err)
	}
	if err := assignScope(ctx, t, service, admin, operator.UserID, []string{group}); err != nil {
		t.Fatalf("admin scopes an operator: %v", err)
	}
}

// A serializable apply establishes its snapshot before it locks the
// enrolments and the group lease. A newly assigned scope must make that
// snapshot unusable, even when no roster row has changed.
func TestAccessGroupApplySnapshot(t *testing.T) {
	ctx := t.Context()
	h := startAccessLifecycleCompleteSchema(t)
	owner := seedLifecycleSession(ctx, t, h, authz.Owner)
	person := seedLifecycleSession(ctx, t, h, authz.Operator)
	group := seedScopeGroup(ctx, t, h, owner.UserID)
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_current_snapshot()`); err != nil {
		t.Fatal(err)
	}
	s := NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	if err := assignScope(ctx, t, s, owner, person.UserID, []string{group}); err != nil {
		t.Fatal(err)
	}
	var pg *pgconn.PgError
	if err := secrettarget.LockGroupWriter(ctx, tx); !errors.As(err, &pg) || pg.Code != "40001" {
		t.Fatalf("apply with a snapshot before the access assignment: %v", err)
	}
}
