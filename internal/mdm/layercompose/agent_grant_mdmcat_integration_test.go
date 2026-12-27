package layercompose

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// TestMdmcatAgentGrantProfileEditors covers the PPPC, system extension and
// custom preference editors for an admitted agent grant: the effect is
// attributed to the exact use and names the issuing Owner, and a grant that
// is revoked, whose issuer was demoted or whose issuer is disabled is refused
// by the service's own recheck with no row written.
func TestMdmcatAgentGrantProfileEditors(t *testing.T) {
	t.Parallel()
	f := newAgentProfileFixture(t, true)
	ctx := t.Context()
	enrolment := f.target.String()
	pppc := func() string {
		return `{"Services":{"AddressBook":[{"Identifier":"com.example.agent","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.agent and anchor apple generic","Authorization":"Allow"}]}}`
	}
	type saver func(c context.Context, s auth.Session, identifier, key string) (string, error)
	savers := map[string]saver{
		"pppc": func(c context.Context, s auth.Session, identifier, key string) (string, error) {
			out, err := f.service.SavePPPCEditor(c, s, profiles.PPPCEditorSaveRequest{EnrolmentID: enrolment, DisplayName: "Privacy", ProfileIdentifier: identifier, Payload: []byte(pppc())}, key)
			return out.Assignment.LayerAssignmentID, err
		},
		"sysext": func(c context.Context, s auth.Session, identifier, key string) (string, error) {
			out, err := f.service.SaveSystemExtensionsEditor(c, s, profiles.SystemExtensionsEditorSaveRequest{EnrolmentID: enrolment, DisplayName: "System extensions", ProfileIdentifier: identifier, Payload: []byte(`{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`)}, key)
			return out.Assignment.LayerAssignmentID, err
		},
		"custom-preference": func(c context.Context, s auth.Session, identifier, key string) (string, error) {
			out, err := f.service.SaveCustomPreference(c, s, profiles.CustomPreferenceSaveRequest{EnrolmentID: enrolment, DisplayName: "Vendor", ProfileIdentifier: identifier, Domain: "com.example.mdmcat", Values: []byte(`{"flag":true}`)}, key)
			return out.Assignment.LayerAssignmentID, err
		},
	}
	counts := func() string {
		var out string
		if err := f.h.AdminPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_layer_assignments)||'/'||(SELECT count(*) FROM mdm_layer_assignment_revisions)||'/'||(SELECT count(*) FROM mdm_profile_documents)||'/'||(SELECT count(*) FROM mdm_profiles)||'/'||(SELECT count(*) FROM api_agent_resource_effects)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, save := range savers {
		t.Run(name, func(t *testing.T) {
			// Success: the Owner's browser session and the agent both succeed.
			if _, err := save(ctx, f.owner, "com.example.mdmcat."+name+".browser", "mdmcat-browser-"+name+"-key"); err != nil {
				t.Fatalf("browser Owner: %v", err)
			}
			useCtx, session, actor := f.admit(t, f.owner)
			assignment, err := save(useCtx, session, "com.example.mdmcat."+name+".agent", "mdmcat-agent-"+name+"-key")
			if err != nil || assignment == "" {
				t.Fatalf("agent: %q %v", assignment, err)
			}
			var resource string
			if err := f.h.AdminPool().QueryRow(ctx, `SELECT resource_id::text FROM api_agent_resource_effects WHERE use_event_id=$1`, actor.UseID).Scan(&resource); err != nil || resource != assignment {
				t.Fatalf("effect attributed to %q (%v), want assignment %s", resource, err, assignment)
			}
			var revisions int
			if err := f.h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND actor_user_id=$2 AND agent_use_id=$3`, assignment, f.owner.UserID, actor.UseID).Scan(&revisions); err != nil || revisions != 1 {
				t.Fatalf("revision naming the issuing Owner and the use: rows=%d err=%v", revisions, err)
			}

			// Revoked after admission: the same use is refused in the service.
			revokedCtx, revokedSession, revoked := f.admit(t, f.owner)
			if err := f.tokens.Revoke(ctx, f.owner, revoked.TokenID); err != nil {
				t.Fatal(err)
			}
			before := counts()
			if _, err := save(revokedCtx, revokedSession, "com.example.mdmcat."+name+".revoked", "mdmcat-revoked-"+name+"-key"); !errors.Is(err, profiles.ErrForbidden) {
				t.Fatalf("revoked grant: %v", err)
			}
			if after := counts(); after != before {
				t.Fatalf("revoked grant changed rows: %s -> %s", before, after)
			}

			// A demoted (below Admin) or disabled issuer ends the grant (issue #89).
			for _, loss := range []string{"UPDATE access_assignments SET role='operator' WHERE user_id=$1", "UPDATE users SET state='disabled' WHERE id=$1"} {
				issuer := layerSession(t, f.h, "owner")
				lostCtx, lostSession, _ := f.admit(t, issuer)
				if _, err := f.h.MigrationPool().Exec(ctx, loss, issuer.UserID); err != nil {
					t.Fatal(err)
				}
				before := counts()
				if _, err := save(lostCtx, lostSession, "com.example.mdmcat."+name+".lost", fmt.Sprintf("mdmcat-lost-%s-%s", name, uuid.NewString()[:8])); !errors.Is(err, profiles.ErrForbidden) {
					t.Fatalf("%s: %v", loss, err)
				}
				if after := counts(); after != before {
					t.Fatalf("%s changed rows: %s -> %s", loss, before, after)
				}
			}
		})
	}
	// A credential revises a document by its id, as its Owner can.
	first, err := f.service.SavePPPCEditor(ctx, f.owner, profiles.PPPCEditorSaveRequest{EnrolmentID: enrolment, DisplayName: "Privacy", ProfileIdentifier: "com.example.mdmcat.revise", Payload: []byte(pppc())}, "mdmcat-revise-create-key")
	if err != nil {
		t.Fatal(err)
	}
	useCtx, session, _ := f.admit(t, f.owner)
	revised, err := f.service.SavePPPCEditor(useCtx, session, profiles.PPPCEditorSaveRequest{DocumentID: first.Document.ID, EnrolmentID: enrolment, DisplayName: "Privacy 2", ProfileIdentifier: "com.example.mdmcat.revise", Payload: []byte(pppc())}, "mdmcat-revise-agent-key")
	if err != nil || revised.Document.ID != first.Document.ID || revised.Document.RevisionID == first.Document.RevisionID {
		t.Fatalf("agent revising a document by id: %+v %v", revised.Document, err)
	}
	extensions := profiles.SystemExtensionsEditorSaveRequest{EnrolmentID: enrolment, DisplayName: "System extensions", ProfileIdentifier: "com.example.mdmcat.revise.sysext", Payload: []byte(`{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`)}
	created, err := f.service.SaveSystemExtensionsEditor(ctx, f.owner, extensions, "mdmcat-revise-sysext-key")
	if err != nil {
		t.Fatal(err)
	}
	extensions.DocumentID, extensions.DisplayName = created.Document.ID, "System extensions 2"
	useCtx, session, _ = f.admit(t, f.owner)
	changed, err := f.service.SaveSystemExtensionsEditor(useCtx, session, extensions, "mdmcat-revise-sysext-agent")
	if err != nil || changed.Document.ID != created.Document.ID || changed.Document.RevisionID == created.Document.RevisionID {
		t.Fatalf("agent revising a system extensions document by id: %+v %v", changed.Document, err)
	}
}

// An agent that retries an editor save with the same key and payload after
// its credential was rotated reaches the byte-identical no-op: the receipt
// digest includes the token, the editor's document identity does not. It gets
// the same document and assignment back, as a receipt replay would.
func TestMdmcatAgentGrantEditorRetryAfterRotationReturnsTheDocument(t *testing.T) {
	t.Parallel()
	f := newAgentProfileFixture(t, true)
	enrolment := f.target.String()
	type saved struct{ document, assignmentDocument, assignment string }
	saves := map[string]func(context.Context, auth.Session) (saved, error){
		"pppc": func(c context.Context, s auth.Session) (saved, error) {
			out, err := f.service.SavePPPCEditor(c, s, profiles.PPPCEditorSaveRequest{EnrolmentID: enrolment, DisplayName: "Privacy", ProfileIdentifier: "com.example.mdmcat.rotate.pppc",
				Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.agent","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.agent and anchor apple generic","Authorization":"Allow"}]}}`)}, "mdmcat-rotate-pppc-key")
			return saved{out.Document.ID, out.Assignment.DocumentID, out.Assignment.LayerAssignmentID}, err
		},
		"sysext": func(c context.Context, s auth.Session) (saved, error) {
			out, err := f.service.SaveSystemExtensionsEditor(c, s, profiles.SystemExtensionsEditorSaveRequest{EnrolmentID: enrolment, DisplayName: "System extensions", ProfileIdentifier: "com.example.mdmcat.rotate.sysext",
				Payload: []byte(`{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`)}, "mdmcat-rotate-sysext-key")
			return saved{out.Document.ID, out.Assignment.DocumentID, out.Assignment.LayerAssignmentID}, err
		},
	}
	for name, save := range saves {
		t.Run(name, func(t *testing.T) {
			firstCtx, firstSession, _ := f.admit(t, f.owner)
			first, err := save(firstCtx, firstSession)
			if err != nil || first.document == "" || first.assignment == "" {
				t.Fatalf("first save: %+v %v", first, err)
			}
			// A second credential of the same Owner: a new token, so no receipt.
			retryCtx, retrySession, _ := f.admit(t, f.owner)
			retry, err := save(retryCtx, retrySession)
			if err != nil {
				t.Fatalf("retry after rotation: %v", err)
			}
			if retry != first {
				t.Fatalf("retry after rotation returned %+v, want the first save's %+v", retry, first)
			}
		})
	}
}
