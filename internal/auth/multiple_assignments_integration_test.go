package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

func TestDirectoryAssignmentsAtSessionRefreshAndHandoff(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startOIDCAuthority(t)
	store := NewStore(h.ApplicationPool())
	owner := h.actor(authz.Owner)
	person := h.actor(authz.Operator)
	group, lab := scopeFixtureGroup(ctx, t, h.Harness, owner.user)
	_, office := scopeFixtureGroup(ctx, t, h.Harness, owner.user)
	operator := storedAssignmentID(t, h.Harness, person.user)
	auditor := uuid.New()
	h.admin(`UPDATE access_assignments SET limited=true,role_source='scim' WHERE id=$1`, operator)
	h.admin(`INSERT INTO access_assignment_groups(assignment_id,group_id) VALUES($1,$2)`, operator, group)
	h.admin(`INSERT INTO access_assignments(id,user_id,role,limited,role_source) VALUES($1,$2,'auditor',false,'scim')`, auditor, person.user)

	token, csrf := person.minted.Credentials.SessionToken, person.minted.Credentials.CSRFToken
	check := func(view BrowserSessionView, err error) {
		t.Helper()
		if err != nil || !view.Authenticated || view.Role != authz.Operator || len(view.Assignments) != 2 {
			t.Fatalf("session: %+v, %v", view, err)
		}
		for _, a := range view.Assignments {
			okOperator := a.ID == operator && a.Role == authz.Operator && a.Limited
			okAuditor := a.ID == auditor && a.Role == authz.Auditor && !a.Limited
			if !okOperator && !okAuditor {
				t.Fatalf("wrong assignment: %+v", a)
			}
		}
	}
	check(store.GetBrowserSession(ctx, token, csrf))
	_, view, err := store.RefreshBrowserSession(ctx, token, csrf)
	check(view, err)

	deliveryCtx := NewDeliveryFixture(t)(ctx)
	checkTarget := func(id uuid.UUID, writable bool) {
		t.Helper()
		target := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
		write := OperationFor("operations.create", authz.OperationsCreate)
		if v, err := store.DeviceGroupScope(ctx, token, OperationFor("fleet.read", authz.FleetRead), target); err != nil || v.Restricted || !v.Admitted {
			t.Fatalf("fleet read: %+v, %v", v, err)
		}
		if v, err := store.DeviceGroupScope(ctx, token, write, target); err != nil || !v.Restricted || v.Admitted != writable {
			t.Fatalf("operator write: %+v, %v, want %v", v, err, writable)
		}
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var d *DeliveryPrincipal
		if err := tx.QueryRow(ctx, `SELECT `+DeliveryPrincipalSQL+` FROM (SELECT $1::uuid user_id,$2::uuid endpoint_id,NULL::uuid enrolment_id,NULL::uuid agent_use_id,false secrets) requester`, person.user, id).Scan(&d); err != nil {
			t.Fatal(err)
		}
		if !d.HasFleetWide(authz.FleetRead) || d.HasFleetWide(authz.OperationsCreate) || d.Has(authz.OperationsCreate) != writable || d.IsOwner() {
			t.Fatalf("queue authority: %+v, want writable=%v", d, writable)
		}
		result, err := CheckDelivery(deliveryCtx, tx, Pending{UserID: person.user, RequestID: uuid.New(), Target: target, Operation: write}, time.Time{})
		if err != nil || writable && (result.Result != Allow || result.Evidence.Assignment.UUID != operator) || !writable && (result.Result != Close || result.Reason != "scope-ended") {
			t.Fatalf("handoff: %+v, %v, want writable=%v", result, err, writable)
		}
	}
	checkTarget(lab, true)
	checkTarget(office, false)
	h.admin(`DELETE FROM access_assignment_groups WHERE assignment_id=$1`, operator)
	checkTarget(lab, false)
	h.admin(`DELETE FROM access_assignments WHERE id=$1`, operator)
	if _, view, err := store.RefreshBrowserSession(ctx, token, csrf); err != nil || len(view.Assignments) != 1 || view.Assignments[0].ID != auditor || view.Role != authz.Auditor {
		t.Fatalf("remaining Auditor: %+v, %v", view, err)
	}
	h.admin(`DELETE FROM access_assignments WHERE id=$1`, auditor)
	if _, _, err := store.RefreshBrowserSession(ctx, token, csrf); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("last assignment removed: %v", err)
	}
}

func TestDirectoryAdminSessionAndDeliveryUseTheAdministrativeAssignment(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startOIDCAuthority(t)
	store := NewStore(h.ApplicationPool())
	owner := h.actor(authz.Owner)
	_, endpoint := scopeFixtureGroup(ctx, t, h.Harness, owner.user)
	person := h.actor(authz.Operator)
	adminID := uuid.New()
	h.admin(`UPDATE access_assignments SET limited=true,role_source='scim' WHERE user_id=$1`, person.user)
	h.admin(`INSERT INTO access_assignments(id,user_id,role,limited,role_source) VALUES($1,$2,'admin',false,'scim')`, adminID, person.user)
	credentials := person.minted.Credentials
	session, view, err := store.RefreshBrowserSession(ctx, credentials.SessionToken, credentials.CSRFToken)
	if err != nil || view.Role != authz.Admin || len(view.Assignments) != 2 || !view.CustomCapabilities.Has(authz.PolicyActivate) {
		t.Fatalf("Admin refresh: %+v, %v", view, err)
	}
	gains := []authz.Capability{
		authz.DeviceApprove, authz.DeviceRevoke, authz.PolicyActivate, authz.EndpointSecretsManage, authz.ManageADECredential,
		authz.VettedCommandsManage, authz.NotificationsManage, authz.BrewfilesManage, authz.IdentityManage, authz.RemediationManage,
		authz.AuditExport, authz.SBOMExport, authz.SBOMVerifierMetadata,
	}
	deliveryCtx := NewDeliveryFixture(t)(ctx)
	check := func(active bool) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := RequireAdministrativeSession(ctx, tx, session.UserID, session.ID); active && err != nil || !active && !errors.Is(err, ErrOwnerSessionForbidden) {
			t.Fatalf("administrative session active=%t: %v", active, err)
		}
		if err := RequireActorAdministrative(ctx, tx, session, time.Now(), StepUp); active && err != nil || !active && !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("administrative actor active=%t: %v", active, err)
		}
		if err := RequireActorOwner(ctx, tx, session, time.Now(), StepUp); !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("structural Owner authority: %v", err)
		}
		if err := RequireFleetAdministrativeCapability(ctx, tx, person.user, person.session, time.Now(), true, gains...); active && err != nil || !active && !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("fleet gains active=%t: %v", active, err)
		}
		if _, err := RequireRoutineEnrollmentSessionCapability(ctx, tx, person.user, person.session, authz.ApproveDeviceEnrollment); active && err != nil || !active && !errors.Is(err, ErrSessionUnavailable) {
			t.Fatalf("enrolment approval active=%t: %v", active, err)
		}
		pending := Pending{UserID: person.user, RequestID: uuid.New(), Target: devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpoint}, Operation: OperationFor("device.revoke", authz.DeviceRevoke)}
		result, err := CheckDelivery(deliveryCtx, tx, pending, time.Time{})
		if err != nil || active && (result.Result != Allow || result.Evidence.Assignment.UUID != adminID) || !active && result.Result != Close {
			t.Fatalf("handoff active=%t: %+v, %v", active, result, err)
		}
	}
	check(true)
	h.admin(`DELETE FROM access_assignments WHERE id=$1`, adminID)
	check(false)
}

func TestDeliveryRequiresOneCompleteAssignment(t *testing.T) {
	custom := func(right authz.Capability) DeliveryAssignment {
		return DeliveryAssignment{Assignment: uuid.New(), Role: authz.Custom, Custom: uuid.New(), Revision: 1, Grants: []string{string(right)}}
	}
	d := DeliveryPrincipal{User: uuid.New(), Assignments: []DeliveryAssignment{custom(authz.FleetRead), custom(authz.PolicyRead)}}
	if !d.Has(authz.FleetRead) || !d.Has(authz.PolicyRead) || d.Has(authz.FleetRead, authz.PolicyRead) {
		t.Fatal("separate custom assignments must not satisfy a joint requirement")
	}
	d.Delegated = true
	if d.Has(authz.FleetRead) {
		t.Fatal("custom role admitted an agent")
	}
	d.Assignments = append(d.Assignments, DeliveryAssignment{Assignment: uuid.New(), Role: authz.Admin})
	if !d.HasFleetWide(authz.FleetRead, authz.PolicyActivate, authz.IdentityManage) || d.IsOwner() {
		t.Fatal("agent did not retain only Admin rights")
	}
}
