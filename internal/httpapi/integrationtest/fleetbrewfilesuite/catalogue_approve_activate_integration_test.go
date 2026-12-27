package fleetbrewfilesuite

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestCatalogueApproveAndActivateHTTP(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/git"}}
	licences := []string{"GPL-3.0-only"}
	input, err := policy.NewAuthoringInputWithTerms(section, section, &licences, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("catalogue fixture baseline"))
	initial, err := policy.NewActivationRequest(f.owner.UserID, f.owner.ID, 0, digest[:], digest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.policy.Activate(f.ctx, initial); err != nil {
		t.Fatal(err)
	}
	service, err := catalogue.NewPostgresBrowserServiceWithActivation(pool, catalogue.BrowserServiceLimits{PageItems: 1}, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	actor := f.owner
	mount := func() {
		signInOwnershipBrowser(t, f, actor)
		f.router = f.composeWith(false, func(config *httpapi.RouterConfig) {
			config.BrowserOrigin = "https://console.example.test"
			config.BrowserSessions = auth.NewStore(pool)
			config.Catalogue = &httpapi.CatalogueBrowserRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: actor}, Service: service, ExpectedOrigin: "https://console.example.test", JustificationUTF8Bytes: 1024, RejectionReasonUTF8Bytes: 1024, CursorUTF8Bytes: 4096}
		})
	}
	mount()
	const requests = "/api/v1/catalogue/requests"
	type requestView struct {
		RequestID, State, ProposedPolicyRevisionID string
		ActivatedPolicyRevision                    *int64
	}
	create := func(identity string) string {
		t.Helper()
		response := ownershipBrowserPost(f, requests, `{"kind":"formula","identity":"`+identity+`","justification":"Fixture request"}`, uuid.NewString())
		var item requestView
		if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &item) != nil || item.RequestID == "" {
			t.Fatalf("create request: %d %s", response.Code, response.Body)
		}
		return item.RequestID
	}
	plain := create("fixture/tools/fixture-tool")
	if response := ownershipBrowserPost(f, requests+"/"+plain+"/approve", `{}`, uuid.NewString()); response.Code != http.StatusOK {
		t.Fatalf("approve only: %d %s", response.Code, response.Body)
	}
	combined := create("fixture/tools/fixture-tool") // An equal draft is not this proposal.
	path := requests + "/" + combined + "/approve"
	key := uuid.NewString()
	confirm := `{"activateAgainstRevision":1}`
	var proposalID string
	for range 2 {
		response := ownershipBrowserPost(f, path, confirm, key)
		var item requestView
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &item) != nil || item.RequestID != combined || item.State != "approved" || item.ActivatedPolicyRevision == nil || *item.ActivatedPolicyRevision != 2 {
			t.Fatalf("combined decision: %d %s, want approval and exact activated revision 2", response.Code, response.Body)
		}
		if proposalID != "" && proposalID != item.ProposedPolicyRevisionID {
			t.Fatal("replay returned a different proposal")
		}
		proposalID = item.ProposedPolicyRevisionID
		var preserved bool
		if err := pool.QueryRow(f.ctx, `SELECT b.canonical_payload = p.canonical_payload AND convert_from(b.canonical_payload, 'UTF8')::jsonb->'forbiddenLicences' = '["GPL-3.0-only"]'::jsonb
FROM policy_baselines b JOIN catalogue_request_policy_proposals p ON p.id = b.id WHERE b.revision = 2 AND p.id = $1`, item.ProposedPolicyRevisionID).Scan(&preserved); err != nil || !preserved {
			t.Fatalf("published draft differed or dropped policy terms: %v", err)
		}
	}
	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		return ownershipBrowserPost(f, path, "", "", func(request *http.Request) {
			request.Method = http.MethodGet
			request.Header.Del("Content-Type")
		})
	}
	proposalResponse := get(requests + "/proposals/" + proposalID)
	var proposal struct {
		Status                  string
		ActivatedPolicyRevision int64
	}
	if proposalResponse.Code != http.StatusOK || json.Unmarshal(proposalResponse.Body.Bytes(), &proposal) != nil || proposal.Status != "active" || proposal.ActivatedPolicyRevision != 2 {
		t.Fatalf("read activated proposal: %d %s", proposalResponse.Code, proposalResponse.Body)
	}
	fresh := create("fixture/tools/fixture-fresh")
	if response := ownershipBrowserPost(f, requests+"/"+fresh+"/approve", `{}`, uuid.NewString()); response.Code != http.StatusOK {
		t.Fatalf("approve on the current baseline: %d %s", response.Code, response.Body)
	}
	stale := create("fixture/tools/fixture-stale")
	stalePath := requests + "/" + stale + "/approve"
	if response := ownershipBrowserPost(f, stalePath, confirm, uuid.NewString()); response.Code != http.StatusConflict {
		t.Fatalf("stale approval: %d %s, want conflict", response.Code, response.Body)
	}
	actor = seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Operator)
	testdb.AssignCustomRole(t, f.h, f.owner.UserID, actor.UserID, string(authz.CatalogueRequestsManage), string(authz.CatalogueRequestsRead), string(authz.PolicyRead))
	mount()
	if response := ownershipBrowserPost(f, stalePath, `{"activateAgainstRevision":2}`, uuid.NewString()); response.Code != http.StatusForbidden {
		t.Fatalf("request manager without policy activation: %d %s, want forbidden", response.Code, response.Body)
	}
	actor = seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Auditor)
	mount()
	if response := ownershipBrowserPost(f, stalePath, `{"activateAgainstRevision":2}`, uuid.NewString()); response.Code != http.StatusForbidden {
		t.Fatalf("reader without request management: %d %s, want forbidden", response.Code, response.Body)
	}
	var state string
	var current int
	if err := pool.QueryRow(f.ctx, `SELECT r.state, s.current_baseline_revision FROM catalogue_requests r CROSS JOIN policy_state s WHERE r.id=$1 AND s.singleton`, stale).Scan(&state, &current); err != nil || state != "pending" || current != 2 {
		t.Fatalf("refused mutation changed request or baseline: %s, %d, %v", state, current, err)
	}
	// An approved draft awaits activation until a revision is activated from it,
	// whether or not the baseline has since moved on. The stale-base draft stays
	// listed so the row badge and the filter agree and an admin can find it.
	for _, sort := range []string{"createdAt", "identity"} {
		var got []string
		cursor := ""
		for page := 0; page < 4; page++ {
			target := requests + "?state=approved-awaiting-activation&sort=" + sort
			if cursor != "" {
				target += "&cursor=" + cursor
			}
			response := get(target)
			var list struct {
				Items      []requestView
				NextCursor *string
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &list) != nil {
				t.Fatalf("pending-activation page %d by %s: %d %s", page, sort, response.Code, response.Body)
			}
			for _, item := range list.Items {
				got = append(got, item.RequestID)
			}
			if list.NextCursor == nil {
				break
			}
			cursor = *list.NextCursor
		}
		if len(got) != 2 || got[0] == got[1] || (got[0] != fresh && got[1] != fresh) || (got[0] != plain && got[1] != plain) {
			t.Fatalf("pending-activation list by %s: %v, want the current-base draft %s and the stale-base draft %s", sort, got, fresh, plain)
		}
	}
}
