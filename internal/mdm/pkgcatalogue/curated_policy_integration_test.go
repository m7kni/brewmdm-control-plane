package pkgcatalogue_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// The first release is active and pinned. The next was staged under manual policy.
func testCuratedPolicy(t *testing.T, f deliveryFixture, first, staged pkgcatalogue.Revision, release func(string, func())) {
	t.Helper()
	router := chi.NewRouter()
	pool := f.h.ApplicationPool()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{Sessions: auth.NewStore(pool), Service: f.service, ExpectedOrigin: policyConsoleOrigin}); err != nil {
		t.Fatal(err)
	}
	call := f.catalogueCall(t, router, f.owner.ID)
	read := f.catalogueCall(t, router, f.auditor.ID)
	const path = "/curated-policy"
	const enable = `{"policy":"follow-latest","curatedTitleId":"google-chrome","expectedPolicyChangeId":null}`
	const importBody = `{"curatedTitleId":"google-chrome"}`
	type policy struct {
		Policy string  `json:"policy"`
		Title  *string `json:"curatedTitleId"`
		Change *string `json:"policyChangeId"`
	}
	var initial, enabled, again policy
	read(http.MethodGet, path, "", 200, &initial)
	if initial.Policy != "manual" || initial.Title != nil || initial.Change != nil {
		t.Fatalf("unexpected default: %+v", initial)
	}
	read(http.MethodPost, path, enable, 403, nil)
	call(http.MethodPost, path, `{"policy":"follow-latest","curatedTitleId":"google-chrome"}`, 400, nil)
	call(http.MethodPost, path, `{"policy":"follow-latest","curatedTitleId":"google-chrome","expectedPolicyChangeId":"00000000-0000-0000-0000-000000000000"}`, 400, nil)
	f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '2 days' WHERE id=$1`, f.owner.ID)
	call(http.MethodPost, path, enable, 403, nil)
	f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, f.owner.ID)
	admin := session(f.ctx, t, f.h, "admin")
	f.catalogueCall(t, router, admin.ID)(http.MethodPost, path, enable, 403, nil)
	call(http.MethodPost, path, `{"policy":"follow-latest","curatedTitleId":"mozilla-firefox","expectedPolicyChangeId":null}`, 409, nil)
	call(http.MethodPost, path, enable, 200, &enabled)
	read(http.MethodGet, path, "", 200, &again)
	if enabled.Change == nil || again.Change == nil || *again.Change != *enabled.Change || again.Title == nil || *again.Title != "google-chrome" || again.Policy != "follow-latest" {
		t.Fatal("follow-latest consent not readable")
	}
	call(http.MethodPost, path, enable, 409, nil)
	call(http.MethodPost, "/release-check", "{}", 200, nil)
	assertActive := func(id string, promotions int) {
		t.Helper()
		detail, err := f.service.ReadItem(f.ctx, f.auditor, f.item, nil)
		if err != nil || detail.Item.ActiveRevision == nil || detail.Item.ActiveRevision.ID != id || len(detail.Promotions) != promotions {
			t.Fatalf("want active %s, %d promotions: %+v %v", id, promotions, detail, err)
		}
	}
	assertActive(first.ID, 1)
	var approved pkgcatalogue.Revision
	call(http.MethodPost, "/revisions", importBody, 200, &approved)
	if approved.ID != staged.ID || !approved.Active || approved.Approval == nil || approved.Approval.ByUserID != f.owner.UserID {
		t.Fatalf("verified staged revision was not promoted: %+v", approved)
	}
	assertActive(staged.ID, 2)
	if f.count(t, `SELECT count(*) FROM audit_events a JOIN audit_events c ON c.data->>'policyChangeId'=a.data->>'policyChangeId'
 WHERE a.event_type='mdm.package-catalogue.curated-policy-applied' AND c.event_type='mdm.package-catalogue.curated-policy-changed'
 AND a.subject_id=$1 AND c.subject_id=$1 AND a.actor_user_id=$2 AND c.actor_user_id=$2 AND a.data->>'sessionId'=$3 AND c.data->>'sessionId'=$3
 AND a.data->>'policyChangeId'=$4 AND a.data->>'previousRevisionId'=$5 AND a.data->>'revisionId'=$6 AND a.data->>'packageSha256'=$7`, f.item, f.owner.UserID, f.owner.ID, *enabled.Change, first.ID, staged.ID, staged.PackageSHA256) != 1 {
		t.Fatal("missing linked browser consent and application")
	}
	for _, v := range []string{"10.2.4", "10.2.2", "10.3"} {
		release(v, nil)
		call(http.MethodPost, "/revisions", importBody, 409, nil)
	}
	release("10.2.5", func() {
		f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '2 days' WHERE id=$1`, f.owner.ID)
	})
	call(http.MethodPost, "/revisions", importBody, 403, nil)
	f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, f.owner.ID)
	withdrawPolicy := func(id string) policy {
		var result policy
		call(http.MethodPost, path, fmt.Sprintf(`{"policy":"manual","curatedTitleId":"google-chrome","expectedPolicyChangeId":%q}`, id), 200, &result)
		if result.Policy != "manual" || result.Title != nil || result.Change == nil || *result.Change == id {
			t.Fatal("withdrawal did not replace consent")
		}
		return result
	}
	var renewed policy
	release("10.2.5", func() {
		manual := withdrawPolicy(*enabled.Change)
		call(http.MethodPost, path, fmt.Sprintf(`{"policy":"follow-latest","curatedTitleId":"google-chrome","expectedPolicyChangeId":%q}`, *manual.Change), 200, &renewed)
	})
	call(http.MethodPost, "/revisions", importBody, 409, nil)
	assertActive(staged.ID, 2)
	release("10.2.5", nil)
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "Fixture writer", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal("fixture grant not issued")
	}
	admitted, err := tokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/mdm/package-catalogue/items/{itemId}/revisions")
	if err != nil {
		t.Fatal("fixture use not admitted")
	}
	actor := auth.Session{UserID: admitted.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: authz.SoftwareManage}}
	revision, created, err := f.service.ImportCuratedRevision(auth.WithAdmittedAgent(f.ctx, actor), actor, f.item, "google-chrome")
	if err != nil || !created || !revision.Active || revision.Approval == nil || revision.TargetVersion != "10.2.5" {
		t.Fatalf("agent advance: %+v %v", revision, err)
	}
	assertActive(revision.ID, 3)
	if renewed.Change == nil || f.count(t, `SELECT count(*) FROM audit_events a JOIN api_agent_resource_effects e ON e.resource_id=(a.data->>'revisionId')::uuid AND e.use_event_id=$1
 WHERE a.event_type='mdm.package-catalogue.curated-policy-applied' AND a.data->>'agentCredentialId'=$2 AND a.data->>'agentUseId'=$3
 AND NOT (a.data ? 'sessionId') AND a.data->>'policyChangeId'=$4 AND a.data->>'revisionId'=$5 AND a.data->>'previousRevisionId'=$6 AND a.actor_user_id=$7`, admitted.UseID, admitted.TokenID, admitted.UseID.String(), *renewed.Change, revision.ID, staged.ID, f.owner.UserID) != 1 {
		t.Fatal("missing exact agent use and revision effect")
	}
	// A manual promotion during fetch invalidates the import even when
	// the candidate would be newer than both revisions.
	release("10.2.6", func() {
		call(http.MethodPost, "/promotion", fmt.Sprintf(`{"revisionId":%q,"packageSha256":%q}`, staged.ID, staged.PackageSHA256), 200, nil)
	})
	call(http.MethodPost, "/revisions", importBody, 409, nil)
	assertActive(staged.ID, 4)
	call(http.MethodPost, "/promotion", fmt.Sprintf(`{"revisionId":%q,"packageSha256":%q}`, revision.ID, revision.PackageSHA256), 200, nil)
	if f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE item_id=$1`, f.item) != 3 ||
		f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.package-catalogue.curated-policy-applied'`, f.item) != 2 {
		t.Fatal("refused imports left a revision or application audit behind")
	}
	withdrawPolicy(*renewed.Change)
	release("10.2.6", nil)
	var manual pkgcatalogue.Revision
	call(http.MethodPost, "/revisions", importBody, 201, &manual)
	if manual.Active || manual.Approval != nil {
		t.Fatal("withdrawn consent advanced another revision")
	}
	assertActive(revision.ID, 5)

	// A new credential use can change the choice, but cannot promote the
	// pending manual revision just by doing so.
	var withdrawn policy
	read(http.MethodGet, path, "", 200, &withdrawn)
	if withdrawn.Change == nil || withdrawn.Policy != "manual" {
		t.Fatal("manual withdrawal was not retained")
	}
	changeUse, err := tokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/mdm/package-catalogue/items/{itemId}/curated-policy")
	if err != nil {
		t.Fatal("fixture policy use not admitted")
	}
	actor.AgentGrant.UseID, actor.AgentGrant.Capability = changeUse.UseID, authz.OperationsCreate
	changed, err := f.service.SetCuratedPolicy(auth.WithAdmittedAgent(f.ctx, actor), actor, f.item, "follow-latest", "google-chrome", uuid.MustParse(*withdrawn.Change))
	if err != nil || changed.ChangeID == nil || f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.package-catalogue.curated-policy-changed'
 AND data->>'agentCredentialId'=$2 AND data->>'agentUseId'=$3 AND data->>'policyChangeId'=$4 AND NOT (data ? 'sessionId')`, f.item, admitted.TokenID, changeUse.UseID.String(), changed.ChangeID.String()) != 1 {
		t.Fatalf("missing attributed agent policy change: %v", err)
	}
	assertActive(revision.ID, 5)
}
