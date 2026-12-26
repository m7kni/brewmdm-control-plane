package fleetbrewfilesuite

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestCatalogueApprovedProposalHTTP(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		service, err := catalogue.NewPostgresBrowserService(kit.pool, catalogue.BrowserServiceLimits{PageItems: 50})
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogue = &httpapi.CatalogueBrowserRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin, JustificationUTF8Bytes: 1024, RejectionReasonUTF8Bytes: 1024, CursorUTF8Bytes: 4096}
	})
	seedAgentCataloguePolicy(kit.ctx, t, kit.h, kit.owner.UserID)
	const requests = "/api/v1/catalogue/requests"
	const proposals = requests + "/proposals/"
	const identity = "homebrew/core/fixture-formula"
	approved := func() (requestID, proposalID string) {
		t.Helper()
		response := kit.console(http.MethodPost, requests, `{"kind":"formula","identity":"`+identity+`","justification":"Fixture request"}`, uuid.NewString())
		if response.Code != http.StatusCreated {
			t.Fatalf("create fixture request: status %d: %s", response.Code, response.Body)
		}
		var created struct{ RequestID string }
		kit.decode(response, &created)
		response = kit.console(http.MethodPost, requests+"/"+created.RequestID+"/approve", `{}`, uuid.NewString())
		if response.Code != http.StatusOK {
			t.Fatalf("approve fixture request: status %d: %s", response.Code, response.Body)
		}
		var decision struct{ ProposedPolicyRevisionID string }
		kit.decode(response, &decision)
		if decision.ProposedPolicyRevisionID == "" {
			t.Fatal("approval did not return its stored proposal ID")
		}
		return created.RequestID, decision.ProposedPolicyRevisionID
	}
	requestID, proposalID := approved()
	otherRequestID, otherProposalID := approved() // Same package, different proposal.
	path := proposals + proposalID

	type proposalView struct {
		ProposalID, RequestID, Kind, Identity, Status string
		BaseRevision                                  int64
		Payload                                       json.RawMessage
	}
	read := func() proposalView {
		t.Helper()
		response := kit.console(http.MethodGet, path, "", "")
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("read exact approved proposal: status %d: %s", response.Code, response.Body)
		}
		var proposal proposalView
		kit.decode(response, &proposal)
		return proposal
	}
	awaiting := read()
	if awaiting.ProposalID != proposalID || awaiting.RequestID != requestID || awaiting.Kind != "formula" || awaiting.Identity != identity || awaiting.Status != "awaiting-activation" || awaiting.BaseRevision != 1 {
		t.Fatalf("proposal = %+v, want the first request's draft against revision 1", awaiting)
	}
	var payload struct{ Formulae struct{ Allowed []string } }
	if err := json.Unmarshal(awaiting.Payload, &payload); err != nil || len(payload.Formulae.Allowed) != 2 || payload.Formulae.Allowed[0] != identity || payload.Formulae.Allowed[1] != "homebrew/core/git" {
		t.Fatalf("proposed payload = %s: %v", awaiting.Payload, err)
	}
	agent := kit.bearer(kit.grant.Secret, http.MethodGet, proposals+otherProposalID, "", "")
	if agent.Code != http.StatusOK {
		t.Fatalf("Owner agent proposal read: status %d: %s", agent.Code, agent.Body)
	}
	var other proposalView
	kit.decode(agent, &other)
	if other.ProposalID != otherProposalID || other.RequestID != otherRequestID || other.ProposalID == awaiting.ProposalID {
		t.Fatalf("second proposal = %+v, want the exact second request's draft", other)
	}
	if response := kit.console(http.MethodGet, proposals+uuid.NewString(), "", ""); response.Code != http.StatusNotFound {
		t.Fatalf("missing proposal: status %d, want 404", response.Code)
	}

	// A separately activated baseline with identical bytes is not activation
	// of this proposal. Read the original draft and report its outdated base.
	fleetMetaExec(kit, `INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest)
SELECT $1, 2, $2, clock_timestamp(), 1, canonical_payload, canonical_payload_digest
FROM catalogue_request_policy_proposals WHERE id = $3`, uuid.New(), kit.owner.UserID, proposalID)
	fleetMetaExec(kit, `UPDATE policy_state SET current_baseline_revision = 2 WHERE singleton`)
	stale := read()
	if stale.ProposalID != proposalID || stale.Status != "stale-base" || stale.BaseRevision != 1 || string(stale.Payload) != string(awaiting.Payload) {
		t.Fatalf("after unrelated policy activation: %+v, want the unchanged draft against stale revision 1", stale)
	}

	seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Owner) // Keep an Owner while changing the fixture reader.
	roleID := uuid.New()
	fleetMetaExec(kit, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1, 'Proposal read fixture', 1, $2, clock_timestamp(), $2, clock_timestamp())`, roleID, kit.owner.UserID)
	fleetMetaExec(kit, `UPDATE access_assignments SET role = 'custom', custom_role_id = $2 WHERE user_id= $1`, kit.owner.UserID, roleID)
	for _, capability := range []authz.Capability{authz.CatalogueRequestsRead, authz.PolicyRead} {
		fleetMetaExec(kit, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, roleID, capability)
		if response := kit.console(http.MethodGet, path, "", ""); response.Code != http.StatusForbidden {
			t.Fatalf("with only %s: status %d, want 403", capability, response.Code)
		}
		fleetMetaExec(kit, `DELETE FROM custom_role_capabilities WHERE role_id = $1 AND capability = $2`, roleID, capability)
	}
	fleetMetaExec(kit, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2), ($1, $3)`, roleID, authz.CatalogueRequestsRead, authz.PolicyRead)
	if proposal := read(); proposal.ProposalID != proposalID {
		t.Fatalf("custom role with both reads received %q, want %q", proposal.ProposalID, proposalID)
	}
}

func TestCatalogueRebaseStaleProposalHTTP(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		service, err := catalogue.NewPostgresBrowserService(kit.pool, catalogue.BrowserServiceLimits{PageItems: 50})
		if err != nil {
			t.Fatal(err)
		}
		config.Catalogue = &httpapi.CatalogueBrowserRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin, JustificationUTF8Bytes: 1024, RejectionReasonUTF8Bytes: 1024, CursorUTF8Bytes: 4096}
	})
	seedAgentCataloguePolicy(kit.ctx, t, kit.h, kit.owner.UserID)
	const requests = "/api/v1/catalogue/requests"
	const proposals = requests + "/proposals/"
	const identity = "homebrew/core/fixture-formula"

	createResp := kit.console(http.MethodPost, requests, `{"kind":"formula","identity":"`+identity+`","justification":"Fixture request"}`, uuid.NewString())
	if createResp.Code != http.StatusCreated {
		t.Fatalf("create request: %d %s", createResp.Code, createResp.Body)
	}
	var created struct{ RequestID string }
	kit.decode(createResp, &created)

	// Pending requests cannot be rebased.
	if resp := kit.console(http.MethodPost, requests+"/"+created.RequestID+"/rebase", `{}`, uuid.NewString()); resp.Code != http.StatusConflict {
		t.Fatalf("pending rebase status=%d body=%s, want 409", resp.Code, resp.Body)
	}

	approveResp := kit.console(http.MethodPost, requests+"/"+created.RequestID+"/approve", `{}`, uuid.NewString())
	if approveResp.Code != http.StatusOK {
		t.Fatalf("approve request: %d %s", approveResp.Code, approveResp.Body)
	}
	var approved struct {
		ProposedPolicyRevisionID string
	}
	kit.decode(approveResp, &approved)
	firstProposalID := approved.ProposedPolicyRevisionID

	// Current-base drafts cannot be rebased.
	if resp := kit.console(http.MethodPost, requests+"/"+created.RequestID+"/rebase", `{}`, uuid.NewString()); resp.Code != http.StatusConflict {
		t.Fatalf("current-base rebase status=%d body=%s, want 409", resp.Code, resp.Body)
	}

	// Advance policy baseline to revision 2 with an additional allowed formula.
	v2Payload, err := protocol.CanonicalizeEffectivePolicyPayloadV2(protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae:       protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/another-tool", "homebrew/core/git"}},
		Casks:          protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	})
	if err != nil {
		t.Fatal(err)
	}
	v2Digest := sha256.Sum256(v2Payload)
	fleetMetaExec(kit, `INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest)
VALUES ($1, 2, $2, clock_timestamp(), 1, $3, $4)`, uuid.New(), kit.owner.UserID, v2Payload, v2Digest[:])
	fleetMetaExec(kit, `UPDATE policy_state SET current_baseline_revision = 2 WHERE singleton`)

	// Auditor without catalogue.requests.manage is forbidden.
	auditorKit := consoleKitForRole(kit, authz.Auditor)
	if resp := auditorKit.console(http.MethodPost, requests+"/"+created.RequestID+"/rebase", `{}`, uuid.NewString()); resp.Code != http.StatusForbidden {
		t.Fatalf("auditor rebase status=%d body=%s, want 403", resp.Code, resp.Body)
	}

	// Admin with catalogue.requests.manage (and no policy.activate) can rebase the stale draft.
	adminKit := consoleKitForRole(kit, authz.Admin)
	rebaseKey := uuid.NewString()
	var secondProposalID string
	for range 2 {
		resp := adminKit.console(http.MethodPost, requests+"/"+created.RequestID+"/rebase", `{}`, rebaseKey)
		if resp.Code != http.StatusOK {
			t.Fatalf("admin rebase status=%d body=%s", resp.Code, resp.Body)
		}
		var rebased struct {
			RequestID                string
			State                    string
			ProposedPolicyRevisionID string
			ActivatedPolicyRevision  *int64
		}
		kit.decode(resp, &rebased)
		if rebased.RequestID != created.RequestID || rebased.State != "approved" || rebased.ProposedPolicyRevisionID == "" || rebased.ProposedPolicyRevisionID == firstProposalID || rebased.ActivatedPolicyRevision != nil {
			t.Fatalf("rebased request = %+v, want approved with fresh proposal ID", rebased)
		}
		if secondProposalID != "" && secondProposalID != rebased.ProposedPolicyRevisionID {
			t.Fatalf("rebase replay returned different proposal %q vs %q", rebased.ProposedPolicyRevisionID, secondProposalID)
		}
		secondProposalID = rebased.ProposedPolicyRevisionID
	}

	// Old proposal is superseded and no longer the request's linked proposal; new proposal is awaiting activation on revision 2.
	if resp := kit.console(http.MethodGet, proposals+firstProposalID, "", ""); resp.Code != http.StatusNotFound {
		t.Fatalf("old proposal status=%d, want 404", resp.Code)
	}
	newResp := kit.console(http.MethodGet, proposals+secondProposalID, "", "")
	if newResp.Code != http.StatusOK {
		t.Fatalf("read rebased proposal status=%d body=%s", newResp.Code, newResp.Body)
	}
	var proposal struct {
		ProposalID   string
		Status       string
		BaseRevision int64
		Payload      struct {
			Formulae struct {
				Allowed []string
			}
		}
	}
	kit.decode(newResp, &proposal)
	if proposal.ProposalID != secondProposalID || proposal.Status != "awaiting-activation" || proposal.BaseRevision != 2 {
		t.Fatalf("rebased proposal = %+v, want awaiting-activation on revision 2", proposal)
	}
	wantAllowed := []string{"homebrew/core/another-tool", identity, "homebrew/core/git"}
	if len(proposal.Payload.Formulae.Allowed) != len(wantAllowed) {
		t.Fatalf("rebased payload allowed = %v, want %v", proposal.Payload.Formulae.Allowed, wantAllowed)
	}
	for _, want := range wantAllowed {
		found := false
		for _, got := range proposal.Payload.Formulae.Allowed {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("rebased payload allowed = %v, missing %q", proposal.Payload.Formulae.Allowed, want)
		}
	}

	// Re-rebasing an already rebased (current-base) draft returns 409 Conflict.
	if resp := adminKit.console(http.MethodPost, requests+"/"+created.RequestID+"/rebase", `{}`, uuid.NewString()); resp.Code != http.StatusConflict {
		t.Fatalf("re-rebase status=%d body=%s, want 409", resp.Code, resp.Body)
	}
}

func consoleKitForRole(kit *agentKit, role authz.Role) agentKit {
	kit.t.Helper()
	session := seedAPITokenBrowserSession(kit.ctx, kit.t, kit.h, role)
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		kit.t.Fatal(err)
	}
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := kit.pool.Exec(kit.ctx, "UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1", session.ID, tokenDigest[:], csrfDigest[:]); err != nil {
		kit.t.Fatal(err)
	}
	clone := *kit
	clone.owner = session
	clone.session = credentials.SessionToken
	clone.csrf = credentials.CSRFToken
	return clone
}
