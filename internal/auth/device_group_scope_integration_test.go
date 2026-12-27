package auth

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// scopeFixtureSession seeds an active person with the role and a live general
// session, returning the raw session token the browser would present.
func scopeFixtureSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) (uuid.UUID, []byte) {
	t.Helper()
	credentials, err := NewSessionCredentials(GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf := secretDigest("brewmdm.session-token/v1", credentials.SessionToken), secretDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	userID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, seedPresetSQL, userID, role); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($1,'general',$2,$3,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, userID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	return userID, credentials.SessionToken
}

// scopeFixtureGroup seeds an agent endpoint and a device group whose current
// revision holds it.
func scopeFixtureGroup(ctx context.Context, t *testing.T, harness *testdb.Harness, creator uuid.UUID) (group, endpoint uuid.UUID) {
	t.Helper()
	group, endpoint = uuid.New(), uuid.New()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, []any{endpoint, endpoint.String(), creator}},
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, []any{group, "Scope " + group.String(), creator}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Scope',$2,$3,clock_timestamp())`, []any{group, make([]byte, 32), creator}},
		{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, []any{group, endpoint}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed group: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return group, endpoint
}

// A person scoped to a device group is restricted, and admitted only to the
// group's current members; deleting the group leaves the person restricted
// with nothing in scope rather than widening them to the fleet. An Owner and
// an unscoped person are never restricted, and an unknown session is left for
// the handler to refuse (#2927).
func TestDeviceGroupScopeVerdictFollowsCurrentGroupMembership(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startCustomRoleSchema(t)
	store := NewStore(harness.ApplicationPool())
	owner, ownerToken := scopeFixtureSession(ctx, t, harness, "owner")
	person, personToken := scopeFixtureSession(ctx, t, harness, "operator")
	inGroup, inside := scopeFixtureGroup(ctx, t, harness, owner)
	_, outside := scopeFixtureGroup(ctx, t, harness, owner)
	endpoint := func(id uuid.UUID) devicescope.Target {
		return devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
	}
	verdict := func(token []byte, target devicescope.Target) devicescope.Verdict {
		t.Helper()
		got, err := store.DeviceGroupScope(ctx, token, OperationFor("test.scope", authz.OperationsCreate), target)
		if err != nil {
			t.Fatalf("DeviceGroupScope: %v", err)
		}
		return got
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	if got := verdict(personToken, endpoint(outside)); got.Restricted {
		t.Fatalf("unscoped person = %+v, want unrestricted", got)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET limited=true WHERE user_id=$1`, owner); err == nil {
		t.Fatal("a limited Owner must be refused")
	}
	exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, person, owner)
	exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) VALUES($1,$2)`, storedAssignmentID(t, harness, person), inGroup)
	if got := verdict(personToken, endpoint(inside)); !got.Restricted || !got.Admitted {
		t.Fatalf("in-scope device = %+v, want restricted and admitted", got)
	}
	if got := verdict(personToken, endpoint(outside)); !got.Restricted || got.Admitted {
		t.Fatalf("out-of-scope device = %+v, want restricted and refused", got)
	}
	if got := verdict(personToken, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: uuid.New()}); !got.Restricted || got.Admitted {
		t.Fatalf("unknown enrolment = %+v, want restricted and refused", got)
	}
	if got := verdict(ownerToken, endpoint(outside)); got.Restricted {
		t.Fatalf("Owner = %+v, want unrestricted whatever is stored", got)
	}
	exec(`DELETE FROM access_assignment_groups WHERE group_id=$1`, inGroup)
	if got := verdict(personToken, endpoint(inside)); !got.Restricted || got.Admitted {
		t.Fatalf("after the scope group went = %+v, want restricted with nothing in scope", got)
	}
	unknown := make([]byte, len(personToken))
	if got := verdict(unknown, endpoint(outside)); got.Restricted {
		t.Fatalf("unknown session = %+v, want the handler to refuse it", got)
	}
}

// Multi-target, group and group-revision checks admit a scoped caller only when
// every named target is proved inside their current scope: mixing one out-of-scope
// device, targeting an unassigned group, or referencing an older revision that
// contained a removed device all fail closed (#2927).
func TestDeviceGroupScopeBulkTargetsAndGroupRevisions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startCustomRoleSchema(t)
	store := NewStore(harness.ApplicationPool())
	owner, ownerToken := scopeFixtureSession(ctx, t, harness, "owner")
	person, personToken := scopeFixtureSession(ctx, t, harness, "operator")
	groupA, deviceA := scopeFixtureGroup(ctx, t, harness, owner)
	groupB, deviceB := scopeFixtureGroup(ctx, t, harness, owner)
	outsideGroup, outsideDevice := scopeFixtureGroup(ctx, t, harness, owner)

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	check := func(token []byte, targets ...devicescope.Target) devicescope.Verdict {
		t.Helper()
		got, err := store.DeviceGroupScope(ctx, token, OperationFor("test.scope", authz.OperationsCreate), targets...)
		if err != nil {
			t.Fatalf("DeviceGroupScope: %v", err)
		}
		return got
	}

	// Add a second endpoint to groupA revision 1, then advance groupA to revision 2
	// with that endpoint removed so revision 1 holds a member no longer in scope.
	removedDevice := uuid.New()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, removedDevice, removedDevice.String(), owner)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupA, removedDevice)
	exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,2,'Scope',$2,$3,clock_timestamp(),1)`, groupA, make([]byte, 32), owner)
	exec(`SELECT end_device_group_memberships($1,2,NULL,NULL)`, groupA)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,2,$2)`, groupA, deviceA)
	exec(`UPDATE device_groups SET current_revision=2, updated_at=clock_timestamp() WHERE id=$1`, groupA)

	// Unscoped zero-target check reads unrestricted.
	if got := check(personToken); got.Restricted {
		t.Fatalf("unscoped zero-target = %+v, want unrestricted", got)
	}

	exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, person, owner)
	exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) VALUES($1,$2),($1,$3)`, storedAssignmentID(t, harness, person), groupA, groupB)

	if got := check(personToken); !got.Restricted || got.Admitted {
		t.Fatalf("scoped zero-target = %+v, want restricted and not admitted", got)
	}
	endpoint := func(id uuid.UUID) devicescope.Target {
		return devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
	}
	if got := check(personToken, endpoint(deviceA), endpoint(deviceB)); !got.Restricted || !got.Admitted {
		t.Fatalf("two in-scope endpoints = %+v, want admitted", got)
	}
	if got := check(personToken, endpoint(deviceA), endpoint(outsideDevice)); !got.Restricted || got.Admitted {
		t.Fatalf("mixed in-scope and out-of-scope endpoints = %+v, want refused", got)
	}
	if got := check(personToken, devicescope.Target{Kind: devicescope.TargetGroup, ID: groupA}); !got.Restricted || !got.Admitted {
		t.Fatalf("in-scope group = %+v, want admitted", got)
	}
	if got := check(personToken, devicescope.Target{Kind: devicescope.TargetGroup, ID: outsideGroup}); !got.Restricted || got.Admitted {
		t.Fatalf("out-of-scope group = %+v, want refused", got)
	}
	if got := check(personToken, devicescope.Target{Kind: devicescope.TargetGroupRevision, ID: groupA, Revision: 2}); !got.Restricted || !got.Admitted {
		t.Fatalf("current in-scope group revision = %+v, want admitted", got)
	}
	if got := check(personToken, devicescope.Target{Kind: devicescope.TargetGroupRevision, ID: groupA, Revision: 1}); !got.Restricted || got.Admitted {
		t.Fatalf("stale group revision with removed member = %+v, want refused", got)
	}
	if got := check(personToken, devicescope.Target{Kind: devicescope.TargetGroupRevision, ID: groupA, Revision: 99}); !got.Restricted || got.Admitted {
		t.Fatalf("unknown group revision = %+v, want refused", got)
	}
	if got := check(personToken, devicescope.Target{Kind: devicescope.TargetGroupRevision, ID: groupA, Revision: 0}); !got.Restricted || got.Admitted {
		t.Fatalf("zero group revision = %+v, want refused", got)
	}
	if got := check(personToken, devicescope.Target{Kind: devicescope.TargetGroupRevision, ID: outsideGroup, Revision: 1}); !got.Restricted || got.Admitted {
		t.Fatalf("out-of-scope group revision = %+v, want refused", got)
	}
	if got := check(ownerToken, endpoint(outsideDevice), devicescope.Target{Kind: devicescope.TargetGroup, ID: outsideGroup}); got.Restricted {
		t.Fatalf("Owner multi-target = %+v, want unrestricted", got)
	}

	// Verified enrolments follow their endpoint into scope;
	// agentless enrolments follow device_group_enrolment_memberships; out-of-scope
	// correlations and conflicts stay refused.
	seedEnrolment := func(channel string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally,last_seen_at)
			VALUES($1,$2,$2,'device',true,'topic','magic','aa',1,clock_timestamp())`, id, channel)
		return id
	}
	enrolment := func(id uuid.UUID) devicescope.Target {
		return devicescope.Target{Kind: devicescope.TargetEnrolment, ID: id}
	}
	agentlessIn := seedEnrolment("auth-scope-agentless-in")
	correlatedVerifiedIn := seedEnrolment("auth-scope-verified-in")
	correlatedHighIn := seedEnrolment("auth-scope-high-in")
	correlatedOut := seedEnrolment("auth-scope-verified-out")
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,2,$2)`, groupA, agentlessIn)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES($1,'auth-scope-verified-in',$4,'verified','verified','{}'::jsonb,$6,clock_timestamp()),
		      ($2,'auth-scope-high-in',$4,'high','high','{}'::jsonb,$6,clock_timestamp()),
		      ($3,'auth-scope-verified-out',$5,'verified','verified','{}'::jsonb,$6,clock_timestamp())`,
		uuid.New(), uuid.New(), uuid.New(), deviceA, outsideDevice, make([]byte, 32))

	if got := check(personToken, enrolment(agentlessIn), enrolment(correlatedVerifiedIn)); !got.Restricted || !got.Admitted {
		t.Fatalf("in-scope agentless and correlated enrolments = %+v, want admitted", got)
	}
	if got := check(personToken, enrolment(correlatedVerifiedIn), enrolment(correlatedHighIn)); !got.Restricted || got.Admitted {
		t.Fatalf("suggested link inherited scope: %+v", got)
	}
	if got := check(personToken, enrolment(correlatedVerifiedIn), enrolment(correlatedOut)); !got.Restricted || got.Admitted {
		t.Fatalf("mixed in-scope and out-of-scope correlated enrolments = %+v, want refused", got)
	}
}

// TestDeviceGroupScopeMultiAssignmentRequiresOneCompleteAssignment verifies the
// core invariant of #83: a person with Fleet-wide Auditor and Lab Operator
// reads an office device under fleet.read, but fails with Forbidden=true (403,
// not 404, because fleet.read can read the device) when attempting an
// operations.create action on that office device, while succeeding on the lab
// device.
func TestDeviceGroupScopeMultiAssignmentRequiresOneCompleteAssignment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startCustomRoleSchema(t)
	owner, _ := scopeFixtureSession(ctx, t, harness, "owner")
	person, _ := scopeFixtureSession(ctx, t, harness, "operator")
	labGroup, labDevice := scopeFixtureGroup(ctx, t, harness, owner)
	_, officeDevice := scopeFixtureGroup(ctx, t, harness, owner)

	auditorAssignment := uuid.New()
	operatorAssignment := uuid.New()
	installSyntheticAccessCoverage(ctx, t, harness, []syntheticCoverageRow{
		{personID: person, assignmentID: auditorAssignment, fleet: true},
		{personID: person, assignmentID: operatorAssignment, fleet: false, groupID: uuid.NullUUID{UUID: labGroup, Valid: true}},
	})

	principal := Principal{
		UserID: person,
		Assignments: []Assignment{
			{ID: auditorAssignment, Role: authz.Auditor, Capabilities: authz.Preset(authz.Auditor), Limited: false},
			{ID: operatorAssignment, Role: authz.Operator, Capabilities: authz.Preset(authz.Operator), Limited: true},
		},
	}

	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	officeTarget := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: officeDevice}
	labTarget := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: labDevice}

	// Fleet-wide Auditor covers fleet.read on the office device.
	readVerdict, err := deviceGroupScopeForPrincipal(ctx, tx, principal, OperationFor("GET /api/v1/devices/{deviceId}", authz.FleetRead), officeTarget)
	if err != nil {
		t.Fatalf("read verdict: %v", err)
	}
	if readVerdict.Restricted || !readVerdict.Admitted {
		t.Fatalf("fleet.read on office device = %+v, want unrestricted and admitted", readVerdict)
	}

	// Lab Operator covers operations.create on the lab device.
	labWriteVerdict, err := deviceGroupScopeForPrincipal(ctx, tx, principal, OperationFor("POST /api/v1/operations", authz.OperationsCreate), labTarget)
	if err != nil {
		t.Fatalf("lab write verdict: %v", err)
	}
	if !labWriteVerdict.Restricted || !labWriteVerdict.Admitted {
		t.Fatalf("operations.create on lab device = %+v, want restricted and admitted", labWriteVerdict)
	}

	// Neither single assignment holds both operations.create and office coverage.
	// Because Fleet-wide Auditor can read officeTarget, Forbidden must be true
	// (403) rather than hiding the device (404).
	officeWriteVerdict, err := deviceGroupScopeForPrincipal(ctx, tx, principal, OperationFor("POST /api/v1/operations", authz.OperationsCreate), officeTarget)
	if err != nil {
		t.Fatalf("office write verdict: %v", err)
	}
	if !officeWriteVerdict.Restricted || officeWriteVerdict.Admitted || !officeWriteVerdict.Forbidden {
		t.Fatalf("operations.create on office device = %+v, want restricted, refused, Forbidden=true", officeWriteVerdict)
	}

	// Empty operation denies fail-closed.
	emptyVerdict, err := deviceGroupScopeForPrincipal(ctx, tx, principal, Operation{}, labTarget)
	if err != nil {
		t.Fatalf("empty op verdict: %v", err)
	}
	if !emptyVerdict.Restricted || emptyVerdict.Admitted {
		t.Fatalf("empty operation = %+v, want restricted and refused", emptyVerdict)
	}
}
