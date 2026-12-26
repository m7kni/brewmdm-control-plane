package oidc

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

// Directory provisioning through the startup-bound sign-in (#1667 AC2). Every
// sign-in runs the real start and callback routes against the fake identity
// provider; the directory side runs the real SCIM service.

type directoryHarness struct {
	*admissionHarness
	scim  *scim.Service
	actor scim.Actor
}

func newDirectoryHarness(t *testing.T) *directoryHarness {
	t.Helper()
	h := newAdmissionHarness(t)
	service, err := scim.NewService(h.db.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	credential := uuid.New()
	if _, err := h.db.AdminPool().Exec(h.ctx, `INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at) VALUES ($1,sha256('directory-signin-test'),'active',clock_timestamp())`, credential); err != nil {
		t.Fatal(err)
	}
	for group, role := range map[string]string{"operators": "operator", "auditors": "auditor"} {
		if _, err := h.db.AdminPool().Exec(h.ctx, `INSERT INTO scim_group_role_mappings (connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at) SELECT id,$1,$2,$3,clock_timestamp(),clock_timestamp() FROM oidc_connections WHERE state='active'`, group, role, h.owner.session.UserID); err != nil {
			t.Fatal(err)
		}
	}
	return &directoryHarness{admissionHarness: h, scim: service, actor: scim.Actor{CredentialID: credential.String()}}
}

func (h *directoryHarness) provision(subject string) scim.User {
	h.t.Helper()
	user, err := h.scim.UpsertUser(h.ctx, h.actor, scim.User{ExternalID: subject, UserName: subject + "@example.test", Active: true})
	if err != nil {
		h.t.Fatalf("SCIM upsert %q: %v", subject, err)
	}
	return user
}

func (h *directoryHarness) members(group string, scimIDs ...string) {
	h.t.Helper()
	if _, err := h.scim.ReplaceGroup(h.ctx, h.actor, scim.Group{ID: group, DisplayName: group, Members: scimIDs}); err != nil {
		h.t.Fatalf("replace group %s: %v", group, err)
	}
}

func TestSCIMFirstSubjectSignsInAsItsDirectoryActorAndJITCannotOverrideAMissingMapping(t *testing.T) {
	t.Parallel()
	h := newDirectoryHarness(t)

	// SCIM-first, before any sign-in: one actor, no group, no console role.
	provisioned := h.provision("directory-subject")
	users := h.count(`SELECT count(*) FROM users`)
	actor, role, source := h.userFor("directory-subject")
	if role != "" || source != "" || h.count(`SELECT count(*) FROM scim_identities WHERE user_id=$1`, actor) != 1 {
		t.Fatalf("SCIM-first actor role %q source %q, want no role from SCIM", role, source)
	}

	// No mapped group means no console role and no session (#1589), with JIT
	// off and with JIT on: JIT never gives a directory-managed subject Auditor.
	h.refused("SCIM user without a mapped group, JIT off", "directory-subject")
	h.setJIT(true)
	h.refused("SCIM user without a mapped group, JIT on", "directory-subject")
	if _, role, _ := h.userFor("directory-subject"); role != "" {
		t.Fatalf("JIT gave a directory-managed subject role %q", role)
	}

	// A mapped group: the first verified sign-in attaches to the SCIM actor,
	// never a second one, with the mapped role.
	h.members("operators", provisioned.ID)
	h.admitted("SCIM user in a mapped group", "directory-subject")
	if id, role, source := h.userFor("directory-subject"); id != actor || role != "operator" || source != "scim" {
		t.Fatalf("after sign-in: user %s role %q source %q, want the SCIM actor %s as a SCIM operator", id, role, source, actor)
	}
	if h.count(`SELECT count(*) FROM users`) != users || h.count(`SELECT count(*) FROM oidc_identities WHERE subject = 'directory-subject'`) != 1 {
		t.Fatal("the first sign-in of a SCIM-first subject created a second actor or identity")
	}
	if h.liveSessions(actor) != 1 {
		t.Fatal("the mapped sign-in did not mint exactly one session")
	}

	// Losing the last mapped group ends the session and the next sign-in.
	h.members("operators")
	if h.liveSessions(actor) != 0 {
		t.Fatal("losing the last mapped group left a console session live")
	}
	h.refused("SCIM user after losing its last group", "directory-subject")

	// Deactivation ends authority; only an explicit active update reactivates,
	// and then only with the currently mapped role.
	h.members("auditors", provisioned.ID)
	h.admitted("SCIM user mapped again", "directory-subject")
	if err := h.scim.DeactivateUser(h.ctx, h.actor, provisioned.ID); err != nil {
		t.Fatal(err)
	}
	if h.liveSessions(actor) != 0 {
		t.Fatal("SCIM deactivation left a session live")
	}
	h.refused("deactivated SCIM user", "directory-subject")
	if reactivated := h.provision("directory-subject"); !reactivated.Active {
		t.Fatal("an explicit active update did not reactivate the SCIM user")
	}
	h.admitted("reactivated SCIM user", "directory-subject")
	if id, role, _ := h.userFor("directory-subject"); id != actor || role != "auditor" {
		t.Fatalf("after reactivation: user %s role %q, want the same actor with the currently mapped auditor role", id, role)
	}
}

func TestSignInFirstJITActorIsTakenOverByTheFirstSCIMUpsert(t *testing.T) {
	t.Parallel()
	h := newDirectoryHarness(t)
	h.setJIT(true)
	h.admitted("JIT sign-in before SCIM", "early-subject")
	jitActor, role, source := h.userFor("early-subject")
	if role != "auditor" || source != "jit" {
		t.Fatalf("JIT sign-in: role %q source %q, want a JIT auditor", role, source)
	}
	if h.liveSessions(jitActor) != 1 {
		t.Fatal("the JIT sign-in did not mint a session")
	}

	// The first SCIM upsert adopts the same actor in the same transaction; with
	// no mapped group the JIT Auditor role ends (#1589), and so does the session.
	provisioned := h.provision("early-subject")
	if id, role, source := h.userFor("early-subject"); id != jitActor || role != "" || source != "" || h.count(`SELECT count(*) FROM scim_identities WHERE user_id=$1`, id) != 1 {
		t.Fatalf("after SCIM adoption: user %s role %q source %q, want the JIT actor %s with no role from SCIM", id, role, source, jitActor)
	}
	if h.liveSessions(jitActor) != 0 {
		t.Fatal("SCIM adoption without a mapped group left the JIT session live")
	}
	h.refused("adopted subject without a mapped group", "early-subject")
	h.members("operators", provisioned.ID)
	h.admitted("adopted subject in a mapped group", "early-subject")
	if id, role, _ := h.userFor("early-subject"); id != jitActor || role != "operator" {
		t.Fatalf("adopted subject: user %s role %q, want the same actor as operator", id, role)
	}
	if h.count(`SELECT count(*) FROM users u JOIN oidc_identities i ON i.user_id = u.id WHERE i.subject = 'early-subject'`) != 1 {
		t.Fatal("adoption left more than one actor for the subject")
	}
}
