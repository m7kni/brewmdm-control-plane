package fleetbrewfilesuite

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

func TestBearerAllDevicesLibraryAssignment(t *testing.T) {
	t.Parallel()
	var afterAdmission *standingLibraryAdmissionHook
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.tokens.EnableReadScopes()
		afterAdmission = &standingLibraryAdmissionHook{MDMLayerAuthoringService: mountLibraryLayerRoutes(t, kit, config)}
		config.MDMLayer.Authoring = afterAdmission
	})
	profile, _ := seedCheckedLibraryPair(t, kit)
	const route = "POST " + checkedLayerPath
	body := func(selector string) string {
		return fmt.Sprintf(`{"authoringKind":"profile","selector":%s,"displayName":"Standing library profile","claim":{"libraryProfileId":"%s"}}`, selector, profile)
	}
	const crossPlatform = `{"kind":"all-devices"}`
	// Match the browser's payload, but present only the agent credential.
	expectCheckedHTTP(t, kit.console(http.MethodPost, checkedLayerPath, body(crossPlatform), "browser-standing-library"), http.StatusCreated, "")
	for _, tc := range []struct{ name, selector, platform string }{
		{"cross-platform", crossPlatform, ""},
		{"ios", `{"kind":"all-devices","platform":"ios"}`, "ios"},
		{"macos", `{"kind":"all-devices","platform":"macos"}`, "macos"},
	} {
		w := kit.bearer(kit.grant.Secret, http.MethodPost, checkedLayerPath, body(tc.selector), "agent-standing-library-"+tc.name)
		use := kit.lastUse(route) // Prove the router admitted the credential even on red.
		if w.Code != http.StatusCreated {
			t.Fatalf("admitted full-access Owner agent, selector %s + libraryProfileId: HTTP %d, want 201: %s", tc.selector, w.Code, w.Body)
		}
		var created layercompose.AssignmentRevision
		kit.decode(w, &created)
		if created.AssignmentID == uuid.Nil || created.Revision != 1 {
			t.Fatalf("%s: missing first assignment revision: %+v", tc.name, created)
		}
		var linked bool
		if err := kit.pool.QueryRow(kit.ctx, `SELECT EXISTS (
  SELECT 1 FROM mdm_layer_assignments a
  JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
  JOIN api_agent_resource_effects e ON e.use_event_id=r.agent_use_id AND e.resource_id=a.id
  WHERE a.id=$1 AND a.authoring_kind='profile' AND a.selector_kind='all-devices'
    AND COALESCE(a.selector_platform,'')=$2 AND a.created_by_user_id=$3
    AND r.revision=1 AND r.state='claim' AND r.profile_id=$4 AND r.actor_user_id=$3
    AND r.actor_session_id IS NULL AND r.agent_use_id=$5
)`, created.AssignmentID, tc.platform, kit.owner.UserID, profile, use).Scan(&linked); err != nil || !linked {
			t.Fatalf("%s: assignment or revision is not linked to its profile and exact audited agent use: %v", tc.name, err)
		}
	}

	scoped, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "fixture fleet read", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	before := kit.snapshot("mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers", "api_agent_resource_effects")
	expectCheckedHTTP(t, kit.bearer(scoped.Secret, http.MethodPost, checkedLayerPath, body(crossPlatform), "scoped-standing-library"), http.StatusForbidden, `"error":"forbidden"`)
	// Revoke after real bearer admission but before the authoring transaction.
	afterAdmission.beforeCreate = kit.revoke
	expectCheckedHTTP(t, kit.bearer(kit.grant.Secret, http.MethodPost, checkedLayerPath, body(crossPlatform), "late-revoked-standing-library"), http.StatusForbidden, `"error":"forbidden"`)
	// A new request with the revoked token fails authentication, not authorisation.
	expectCheckedHTTP(t, kit.bearer(kit.grant.Secret, http.MethodPost, checkedLayerPath, body(crossPlatform), "revoked-standing-library"), http.StatusUnauthorized, "")
	kit.unchanged(before)
}

// standingLibraryAdmissionHook lets the test place revocation between real
// route admission and the real authoring call without a race or auth stub.
type standingLibraryAdmissionHook struct {
	httpapi.MDMLayerAuthoringService
	beforeCreate func()
}

func (h *standingLibraryAdmissionHook) Create(ctx context.Context, actor auth.Session, input layercompose.AssignmentInput, key string) (layercompose.AssignmentRevision, error) {
	if h.beforeCreate != nil {
		h.beforeCreate()
	}
	return h.MDMLayerAuthoringService.Create(ctx, actor, input, key)
}
