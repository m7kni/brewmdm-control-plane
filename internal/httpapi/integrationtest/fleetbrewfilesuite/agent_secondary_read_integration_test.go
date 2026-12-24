package fleetbrewfilesuite

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

func TestAgentStandingSecondaryReads(t *testing.T) {
	t.Parallel()
	var authoring *layercompose.Authoring
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.tokens.EnableReadScopes()
		kit.withGroups(config)
		authoring = mountLibraryLayerRoutes(t, kit, config)
	})
	profile, replacement := seedCheckedLibraryPair(t, kit)
	group := uuid.MustParse(kit.group("Excluded devices"))
	declaration, revision := uuid.New(), uuid.New()
	db := kit.h.MigrationPool()
	if _, err := db.Exec(kit.ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'activation','com.apple.activation.simple','com.example.standing')`, declaration); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(kit.ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,payload_digest,server_token) VALUES($1,$2,'{"StandardConfigurations":[]}'::jsonb,decode(repeat('00',32),'hex'),'')`, revision, declaration); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(kit.ctx, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision); err != nil {
		t.Fatal(err)
	}

	const previewPath = checkedLayerPath + "/mobile-preview"
	selector := fmt.Sprintf(`{"kind":"all-devices","platform":"ios","excludeGroupIds":["%s"]}`, group)
	native := fmt.Sprintf(`{"authoringKind":"native-declaration","selector":%s,"displayName":"Activation","claim":{"declarationId":"%s"}}`, selector, declaration)
	pin := fmt.Sprintf(`{"authoringKind":"profile","selector":%s,"displayName":"Saved profile","claim":{"libraryProfileId":"%s"}}`, selector, profile)
	preview := fmt.Sprintf(`{"libraryProfileId":"%s","excludeGroupIds":["%s"]}`, profile, group)
	for _, tc := range []struct {
		name, body string
		pinned     uuid.UUID
	}{{"native", native, revision}, {"profile", pin, profile}} {
		w := kit.bearer(kit.grant.Secret, http.MethodPost, checkedLayerPath, tc.body, "standing-exclusions-"+tc.name)
		use := kit.lastUse("POST " + checkedLayerPath)
		if w.Code != http.StatusCreated {
			t.Errorf("admitted %s with exclusions: got %d %s, want 201", tc.name, w.Code, w.Body)
			continue
		}
		var created layercompose.AssignmentRevision
		kit.decode(w, &created)
		kit.attributed("POST "+checkedLayerPath, created.AssignmentID.String())
		var linked bool
		if err := kit.pool.QueryRow(kit.ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_layer_assignment_revisions r JOIN mdm_standing_profile_exclusions x USING(assignment_id)
 WHERE r.assignment_id=$1 AND r.revision=1 AND x.group_id=$2 AND r.actor_user_id=$3
 AND r.agent_use_id=$4 AND r.actor_session_id IS NULL AND COALESCE(r.profile_id,r.declaration_revision_id)=$5)`, created.AssignmentID, group, kit.owner.UserID, use, tc.pinned).Scan(&linked); err != nil || !linked {
			t.Fatalf("%s: missing exclusion, pin or attribution: %v", tc.name, err)
		}
	}
	// Start from a browser assignment so a refused create cannot mask a broken re-pin.
	var saved layercompose.AssignmentRevision
	kit.decode(expectCheckedHTTP(t, kit.console(http.MethodPost, checkedLayerPath, pin, "standing-browser-original"), http.StatusCreated, ""), &saved)
	revisePath := checkedLayerPath + "/" + saved.AssignmentID.String() + "/revisions"
	repin := fmt.Sprintf(`{"claim":{"libraryProfileId":"%s"}}`, replacement)
	if w := kit.bearer(kit.grant.Secret, http.MethodPost, revisePath, repin, "standing-agent-repin"); w.Code != http.StatusAccepted {
		t.Errorf("library re-pin: got %d %s, want 202", w.Code, w.Body)
	} else {
		kit.attributed("POST "+checkedLayerPath+"/{assignmentId}/revisions", saved.AssignmentID.String())
		var pinned uuid.UUID
		if err := kit.pool.QueryRow(kit.ctx, `SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=2`, saved.AssignmentID).Scan(&pinned); err != nil || pinned != replacement {
			t.Fatalf("replacement pin: %s, %v", pinned, err)
		}
	}
	browser := expectCheckedHTTP(t, kit.console(http.MethodPost, previewPath, preview, "standing-browser-preview"), http.StatusOK, `"eligible":0`)
	agent := kit.bearer(kit.grant.Secret, http.MethodPost, previewPath, preview, "standing-agent-preview")
	kit.lastUse("POST " + previewPath)
	if agent.Code != browser.Code || agent.Body.String() != browser.Body.String() {
		t.Errorf("admitted preview: got %d %s, want %d %s", agent.Code, agent.Body, browser.Code, browser.Body)
	}

	scoped, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "Preview read only", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	refused := append(kit.lostOwnerGrants(), scoped)
	before := kit.snapshot("mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_standing_profile_exclusions", "api_agent_resource_effects")
	for _, grant := range refused {
		for _, request := range []struct{ path, body string }{{checkedLayerPath, native}, {checkedLayerPath, pin}, {previewPath, preview}, {revisePath, repin}} {
			expectCheckedHTTP(t, kit.bearer(grant.Secret, http.MethodPost, request.path, request.body, uuid.NewString()), http.StatusForbidden, "")
		}
	}
	// A valid but different use must not stand in for the request's own admission.
	ctx, actor := kit.admit("POST "+previewPath, authz.OperationsCreate)
	_, other := kit.admit("POST "+previewPath, authz.OperationsCreate)
	if _, err := authoring.PreviewStandingMobile(ctx, other, profile, []uuid.UUID{group}); !errors.Is(err, layercompose.ErrForbidden) {
		t.Errorf("other admitted use: %v", err)
	}
	if _, err := authoring.PreviewStandingMobile(kit.ctx, actor, profile, []uuid.UUID{group}); !errors.Is(err, layercompose.ErrForbidden) {
		t.Errorf("missing admission: %v", err)
	}
	readCtx, reader := kit.admit("GET "+checkedLayerPath, authz.OperationsRead)
	if _, err := authoring.PreviewStandingMobile(readCtx, reader, profile, []uuid.UUID{group}); !errors.Is(err, layercompose.ErrForbidden) {
		t.Errorf("wrong primary: %v", err)
	}
	kit.revoke()
	if _, err := authoring.PreviewStandingMobile(ctx, actor, profile, []uuid.UUID{group}); !errors.Is(err, layercompose.ErrForbidden) {
		t.Errorf("revoked after admission: %v", err)
	}
	expectCheckedHTTP(t, kit.bearer(kit.grant.Secret, http.MethodPost, previewPath, preview, "standing-revoked-preview"), http.StatusUnauthorized, "")
	kit.unchanged(before)
}
