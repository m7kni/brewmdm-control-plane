package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

func TestSelectedGrantUseAndDelivery(t *testing.T) {
	ctx := t.Context()
	h := startCustomRoleSchema(t)
	admin := h.AdminPool()
	owner, _ := scopeFixtureSession(ctx, t, h, "owner")
	issuer, _ := scopeFixtureSession(ctx, t, h, "admin")
	seedOIDCSessionIdentity(ctx, t, h, seedOIDCSessionConnection(ctx, t, h), issuer)
	group, inside := scopeFixtureGroup(ctx, t, h, owner)
	_, outside := scopeFixtureGroup(ctx, t, h, owner)
	token := uuid.New()
	mustExec(ctx, t, admin, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
 VALUES($1,'selected',sha256('selected'),$2,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`, token, issuer)
	mustExec(ctx, t, admin, `INSERT INTO access_token_limits(token_id,limited) VALUES($1,true)`, token)
	mustExec(ctx, t, admin, `INSERT INTO access_token_groups(token_id,group_id) VALUES($1,$2)`, token, group)
	mustExec(ctx, t, admin, `INSERT INTO access_token_actions(token_id,action) VALUES
 ($1,'fleet:read'),($1,'scripts:read'),($1,'scripts:run'),($1,'packages:read'),($1,'packages:install')`, token)
	use := func(action string) Session {
		t.Helper()
		grant := &SelectedGrant{TokenID: token, UseID: uuid.New(), Action: action}
		mustExec(ctx, t, admin, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_token_id,subject_token_id,scopes,occurred_at)
 VALUES($1,'use','api-token',$2,$2,ARRAY[$3]::text[],clock_timestamp())`, grant.UseID, token, action)
		return Session{UserID: issuer.String(), SelectedGrant: grant}
	}
	read, run, install := use("fleet:read"), use("scripts:run"), use("packages:install")
	if run.AgentUseID().Valid || run.TokenUseID().UUID != run.SelectedGrant.UseID {
		t.Fatal("selected delivery link lost or admitted as agent")
	}
	endpoint := func(id uuid.UUID) devicescope.Target {
		return devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
	}
	check := func(session Session, wantInside, wantOutside, wantEmpty bool) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		actor, err := ResolveSelectedActor(ctx, tx, session, "fleet:read")
		if err != nil {
			t.Fatal(err)
		}
		if actor.TokenGroups == nil || (len(actor.TokenGroups) == 0) != wantEmpty {
			t.Fatalf("wrong group limits: %v", actor.TokenGroups)
		}
		op := OperationFor("devices.list", authz.FleetRead)
		ids, err := QualifyForList(ctx, tx, actor, op)
		if err != nil {
			t.Fatal(err)
		}
		for id, want := range map[uuid.UUID]bool{inside: wantInside, outside: wantOutside} {
			var visible bool
			if err := tx.QueryRow(ctx, `SELECT access_endpoint($1,$2,false,$3,$4)`, issuer, ids, actor.TokenGroups, id).Scan(&visible); err != nil {
				t.Fatal(err)
			}
			d, err := Decide(ctx, tx, actor, op, endpoint(id))
			if err != nil || visible != want || (d.Result == Permit) != want {
				t.Fatalf("list=%v decision=%+v err=%v want=%v", visible, d, err, want)
			}
		}
		if err := RequireActorCapabilityRead(ctx, tx, session, time.Now(), authz.FleetRead); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("generic read: %v", err)
		}
		if err := RequireActorAdministrative(ctx, tx, session, time.Now(), StepUp); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("administrative access: %v", err)
		}
	}
	assertDenied := func(session Session) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := ResolveSelectedActor(ctx, tx, session, session.SelectedGrant.Action); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("invalid selected use: %v", err)
		}
	}
	script := OperationFor("managedscript.run-now.deliver", authz.ScriptsRun, authz.FleetRead)
	pkg := OperationFor(OpKeyPackageInstallDelivery, authz.OperationsCreate, authz.FleetRead)
	deliveryCtx := NewDeliveryFixture(t)(ctx)
	deliver := func(session Session, op Operation, target uuid.UUID, want Handoff, reason string) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		pending := Pending{RequestID: uuid.New(), UserID: issuer, TokenUse: session.TokenUseID(), Operation: op, Target: endpoint(target)}
		d, err := CheckDelivery(deliveryCtx, tx, pending, time.Time{})
		if err != nil || d.Result != want || d.Reason != reason || d.Evidence.TokenUse != pending.TokenUse {
			t.Fatalf("%s delivery=%+v err=%v want %s", op.Key, d, err, reason)
		}
	}
	check(read, true, false, false)
	forged := run
	forged.SelectedGrant = &SelectedGrant{TokenID: token, UseID: read.SelectedGrant.UseID, Action: "scripts:run"}
	assertDenied(forged)
	forged = read
	forged.UserID = owner.String()
	assertDenied(forged)
	deliver(run, script, inside, Allow, "allowed")
	deliver(install, pkg, inside, Allow, "allowed")
	deliver(install, pkg, outside, Close, "scope-ended")
	deliver(read, script, inside, Close, "credential-ended")
	deliver(run, pkg, inside, Close, "credential-ended")
	deliver(install, OperationFor("operations.deliver", authz.OperationsCreate), inside, Close, "credential-ended")
	mustExec(ctx, t, admin, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, token)
	assertDenied(read)
	deliver(run, script, inside, Close, "credential-ended")
	mustExec(ctx, t, admin, `DELETE FROM api_token_scopes WHERE token_id=$1`, token)
	mustExec(ctx, t, admin, `UPDATE api_tokens SET expires_at=clock_timestamp()-interval '1 minute' WHERE id=$1`, token)
	assertDenied(run)
	deliver(install, pkg, inside, Close, "credential-ended")
	mustExec(ctx, t, admin, `UPDATE api_tokens SET expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, token)
	deliver(run, script, inside, Allow, "allowed")
	mustExec(ctx, t, admin, `UPDATE device_group_membership_spans SET removed_revision=2 WHERE group_id=$1 AND endpoint_id=$2`, group, inside)
	mustExec(ctx, t, admin, `WITH rev AS (
 INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 VALUES($1,2,1,'Scope',sha256('empty'),$2,clock_timestamp()) RETURNING group_id
 ) UPDATE device_groups SET current_revision=2 FROM rev WHERE id=rev.group_id`, group, owner)
	check(read, false, false, false)
	deliver(run, script, inside, Close, "scope-ended")
	mustExec(ctx, t, admin, `DELETE FROM access_token_groups WHERE token_id=$1`, token)
	check(read, false, false, true)
	deliver(install, pkg, inside, Close, "scope-ended")
	mustExec(ctx, t, admin, `DELETE FROM access_token_actions WHERE token_id=$1 AND action='scripts:read'`, token)
	assertDenied(run)
	deliver(run, script, inside, Close, "credential-ended")
	mustExec(ctx, t, admin, `INSERT INTO access_token_actions VALUES($1,'scripts:read')`, token)
	mustExec(ctx, t, admin, `UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=$2 WHERE id=$1`, token, owner)
	assertDenied(read)
	deliver(install, pkg, inside, Close, "credential-ended")
}
