package oidc

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// These ceremonies exercise the startup-bound callback and a real Owner
// assignment against the same database. Decode the wire shape independently
// of the Go struct so the test can also run on the pre-feature base.
func TestEmailPreassignmentBindsOnlyVerifiedCurrentIssuerAndCannotReplay(t *testing.T) {
	t.Parallel()
	h := contactHarness(t)
	owner := h.seedSession("owner", true)
	lifecycle := access.NewService(h.db.ApplicationPool(), audit.NewPostgresAppender())
	if config, ok := any(lifecycle).(interface {
		SetEmailAssignmentCustody(*brewcrypto.TxCipherFactory)
	}); ok {
		config.SetEmailAssignmentCustody(h.factory.contacts)
	}
	const address = "pending.person@fixture.example.test"
	var request access.PreassignRequest
	if err := json.Unmarshal([]byte(`{"email":"`+address+`","role":"operator","scope":{"kind":"fleet"}}`), &request); err != nil {
		t.Fatal(err)
	}
	assigned, err := lifecycle.Preassign(h.ctx, owner.session, request)
	if err != nil || !assigned.Created {
		t.Fatalf("elevated Owner could not queue the email assignment: %v", err)
	}
	userID := uuid.MustParse(assigned.UserID)
	if h.count(`SELECT count(*) FROM audit_events WHERE event_type='user.preassigned' AND actor_user_id=$1 AND subject_id=$2 AND strpos(data::text,$3)=0`, owner.session.UserID, userID, address) != 1 {
		t.Fatal("pending assignment did not leave one address-free audit event")
	}
	admin := h.seedSession("admin", true)
	if duplicate, err := lifecycle.Preassign(h.ctx, admin.session, request); err != nil || duplicate.Created || duplicate.UserID != assigned.UserID {
		t.Fatalf("Admin retry of pending Operator assignment = %+v, %v", duplicate, err)
	}
	adminRequest := request
	adminRequest.Role = authz.Admin
	if _, err := lifecycle.Preassign(h.ctx, admin.session, adminRequest); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("Admin changing pending Operator preassignment to Admin = %v, want conflict", err)
	}
	newAdminRequest := adminRequest
	newAdminRequest.Email = "pending.admin@fixture.example.test"
	if peer, err := lifecycle.Preassign(h.ctx, admin.session, newAdminRequest); err != nil || !peer.Created || peer.Role != authz.Admin {
		t.Fatalf("Admin preassigning peer Admin = %+v, %v", peer, err)
	}
	ownerRequest := newAdminRequest
	ownerRequest.Email = "pending.owner@fixture.example.test"
	ownerRequest.Role = authz.Owner
	if _, err := lifecycle.Preassign(h.ctx, admin.session, ownerRequest); !errors.Is(err, access.ErrInvalidInput) {
		t.Fatalf("Admin preassigning Owner = %v, want invalid input", err)
	}
	for _, actor := range []ownerSession{h.seedSession("operator", true), h.seedSession("admin", false), h.seedSession("owner", false)} {
		if _, err := lifecycle.Preassign(h.ctx, actor.session, request); !errors.Is(err, access.ErrForbidden) {
			t.Fatalf("preassignment by Operator or with stale proof = %v, want forbidden", err)
		}
	}
	read := accessread.NewService(h.db.ApplicationPool(), 20)
	if err := read.SetSSOProfileCustody(h.factory.contacts); err != nil {
		t.Fatal(err)
	}
	pendingUser := func() (accessread.User, map[string]any) {
		t.Helper()
		page, err := read.ListUsersForConsole(h.ctx, owner.session, accessread.UserQuery{Search: assigned.UserID})
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != assigned.UserID {
			t.Fatalf("read the assigned person in People: %v", err)
		}
		encoded, err := json.Marshal(page.Items[0])
		var projected map[string]any
		if err != nil || json.Unmarshal(encoded, &projected) != nil {
			t.Fatal("invalid People projection")
		}
		return page.Items[0], projected
	}
	before, projected := pendingUser()
	if projected["pendingEmail"] != address || before.Email != nil || len(before.SignInMethods) != 0 {
		t.Fatal("pending email is absent or was shown as a contact or sign-in method")
	}
	if duplicate, err := lifecycle.Preassign(h.ctx, owner.session, request); err != nil || duplicate.Created || duplicate.UserID != assigned.UserID {
		t.Fatalf("identical pending assignment did not return the same user: %v", err)
	}
	if err := replacePreset(h.ctx, lifecycle, owner.session, assigned.UserID, authz.Owner, before.Version); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("promoting a pending assignment to Owner: %v", err)
	}
	refuse := func(t *testing.T, claims map[string]any) {
		t.Helper()
		response := h.signIn(claims)
		if response.Code != http.StatusUnauthorized || sessionCookie(response) != "" {
			t.Fatalf("sign-in = %d, want 401 without a session", response.Code)
		}
		if h.count(`SELECT count(*) FROM oidc_identities WHERE user_id=$1`, userID) != 0 || h.liveSessions(userID) != 0 {
			t.Fatal("refused sign-in bound the pending user or minted a session")
		}
	}
	for name, claims := range map[string]map[string]any{
		"missing verification": {"sub": "unverified", "email": address},
		"false verification":   {"sub": "unverified", "email": address, "email_verified": false},
		"string verification":  {"sub": "unverified", "email": address, "email_verified": "true"},
		"wrong issuer":         {"sub": "unverified", "email": address, "email_verified": true, "iss": "https://elsewhere.example.test"},
		"different address":    {"sub": "unverified", "email": "other@fixture.example.test", "email_verified": true},
	} {
		t.Run(name, func(t *testing.T) {
			refuse(t, claims)
		})
	}
	const subject = "email-assigned-subject"
	claims := map[string]any{"sub": subject, "email": address, "email_verified": true}
	// The verified token still comes from the configured issuer; only the
	// persisted pending namespace differs, as it could after a cutover.
	changeIssuer := func(issuer string) {
		t.Helper()
		if _, err := h.db.AdminPool().Exec(h.ctx, `UPDATE oidc_email_preassignments SET issuer=$2 WHERE user_id=$1`, userID, issuer); err != nil {
			t.Fatal(err)
		}
	}
	changeIssuer("https://elsewhere.example.test")
	refuse(t, claims)
	changeIssuer(h.idp.issuer())
	if err := lifecycle.ChangeLifecycle(h.ctx, owner.session, assigned.UserID, "disable"); err != nil {
		t.Fatal(err)
	}
	refuse(t, claims)
	if err := lifecycle.ChangeLifecycle(h.ctx, owner.session, assigned.UserID, "reinstate"); err != nil {
		t.Fatal(err)
	}

	attempt, start := h.begin()
	if start != http.StatusSeeOther {
		t.Fatalf("start email assignment sign-in: %d", start)
	}
	claims["email"] = "pending.person@FIXTURE.example.test"
	if result := h.complete(attempt, emergencyTestClient, claims, nil); result.Code != http.StatusSeeOther || sessionCookie(result) == "" {
		t.Fatalf("verified pending assignment did not sign in: %d", result.Code)
	}
	if h.count(`SELECT count(*) FROM oidc_identities i JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer JOIN access_assignments a ON a.user_id=i.user_id WHERE i.user_id=$1 AND i.subject=$2 AND a.role=$3 AND a.role_source='local' AND NOT a.limited`, userID, subject, authz.Operator) != 1 || h.liveSessions(userID) != 1 {
		t.Fatal("first verified sign-in failed to bind exactly the assigned user in the current namespace")
	}
	if h.count(`SELECT count(*) FROM audit_events a JOIN audit_events f ON f.data->>'assignmentEventId'=a.id::text JOIN oidc_identities i ON i.user_id=a.subject_id
WHERE a.subject_id=$1 AND a.data=jsonb_build_object('source','explicit','pendingUserId',a.subject_id,'connectionId',i.connection_id,'preset',$2::text)
AND f.event_type='oidc.role-first-used' AND f.data=jsonb_build_object('assignmentEventId',a.id,'identityId',i.id)`, userID, authz.Operator) != 1 {
		t.Fatal("verified email did not consume exactly the pending assignment")
	}
	_, projected = pendingUser()
	if h.count(`SELECT count(*) FROM oidc_email_preassignments WHERE user_id=$1`, userID) != 0 || projected["pendingEmail"] != nil {
		t.Fatal("successful binding did not consume the pending match")
	}
	if result := h.complete(attempt, emergencyTestClient, claims, nil); result.Code != http.StatusUnauthorized || sessionCookie(result) != "" {
		t.Fatalf("browser ceremony replay = %d, want 401 without a session", result.Code)
	}
	if response := h.signIn(map[string]any{"sub": "second-subject", "email": address, "email_verified": true}); response.Code != http.StatusUnauthorized || sessionCookie(response) != "" {
		t.Fatalf("another subject reused the consumed email: %d", response.Code)
	}
	h.signInWith(subject, nil)
	if h.liveSessions(userID) != 2 {
		t.Fatal("the bound subject cannot sign in without an email claim")
	}

	role := uuid.New()
	if err := pgx.BeginFunc(h.ctx, h.db.ApplicationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(h.ctx, `INSERT INTO custom_roles (id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
			VALUES ($1,'Fleet observer',1,$2,clock_timestamp(),$2,clock_timestamp())`, role, owner.session.UserID); err != nil {
			return err
		}
		_, err := tx.Exec(h.ctx, `INSERT INTO custom_role_capabilities (role_id,capability) VALUES ($1,$2)`, role, authz.FleetRead)
		return err
	}); err != nil {
		t.Fatalf("seed a custom role: %v", err)
	}
	const customAddress = "pending.custom@fixture.example.test"
	custom, err := lifecycle.Preassign(h.ctx, admin.session, access.PreassignRequest{Email: customAddress, CustomRoleID: role.String(), Scope: access.Scope{Kind: "fleet"}})
	if err != nil || !custom.Created {
		t.Fatalf("Admin could not queue the custom email assignment: %v", err)
	}
	if response := h.signIn(map[string]any{"sub": "custom-email-subject", "email": customAddress, "email_verified": true}); response.Code != http.StatusSeeOther || sessionCookie(response) == "" {
		t.Fatalf("verified custom assignment did not sign in: %d", response.Code)
	}
	if h.count(`SELECT count(*) FROM oidc_identities i JOIN access_assignments a ON a.user_id=i.user_id
		WHERE a.user_id=$1 AND i.subject='custom-email-subject' AND a.role='custom' AND a.custom_role_id=$2 AND a.role_source='local' AND NOT a.limited`, custom.UserID, role) != 1 ||
		h.count(`SELECT count(*) FROM oidc_email_preassignments WHERE user_id=$1`, custom.UserID) != 0 {
		t.Fatal("verified sign-in did not consume and bind the Admin's exact custom assignment")
	}
}
