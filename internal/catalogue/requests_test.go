package catalogue

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/store/cataloguedb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	requestID  = "11111111-1111-4111-8111-111111111111"
	ownerID    = "22222222-2222-4222-8222-222222222222"
	proposalID = "33333333-3333-4333-8333-333333333333"
	baselineID = "44444444-4444-4444-8444-444444444444"
)

func TestRequestServiceApprovalProducesOnlyAnImmutableDraft(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)
	service := RequestService{}
	request, err := service.NewPending(requestID, "formula", "homebrew/core/jq", Creator{Kind: "console-user", UserID: stringPointer(ownerID)}, "needed for a script", now)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	active := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/git"}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}}
	approved, proposal, err := service.Approve(request, ownerID, proposalID, baselineID, 7, active, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.State != RequestApproved || approved.ProposedPolicyRevisionID == nil || *approved.ProposedPolicyRevisionID != proposalID {
		t.Fatalf("approved request=%#v", approved)
	}
	if proposal.RequestID != requestID || proposal.ActiveBaselineRevision != 7 || proposal.ProposedByUserID != ownerID || len(proposal.CanonicalPayloadDigest) != 32 {
		t.Fatalf("proposal=%#v", proposal)
	}
	var draft protocol.EffectivePolicyPayloadV2
	if err := json.Unmarshal(proposal.CanonicalPayload, &draft); err != nil {
		t.Fatalf("decode draft: %v", err)
	}
	if !contains(draft.Formulae.Allowed, "homebrew/core/jq") {
		t.Fatalf("draft did not add requested formula: %#v", draft)
	}
}

func TestRequestServiceTerminalAndWithdrawAuthority(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)
	service := RequestService{}
	creator := Creator{Kind: "console-user", UserID: stringPointer(ownerID)}
	request, err := service.NewPending(requestID, "formula", "homebrew/core/jq", creator, "needed", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Withdraw(request, Creator{Kind: "console-user", UserID: stringPointer(baselineID)}, now); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("wrong creator error=%v", err)
	}
	withdrawn, err := service.Withdraw(request, creator, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Reject(withdrawn, ownerID, "no", now.Add(2*time.Minute)); !errors.Is(err, ErrTerminalRequest) {
		t.Fatalf("terminal error=%v", err)
	}
}

func TestRequestServiceRefusesProposalWhenActivePolicyAlreadyPermitsPackage(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)
	request, err := (RequestService{}).NewPending(requestID, "formula", "homebrew/core/jq", Creator{Kind: "console-user", UserID: stringPointer(ownerID)}, "needed", now)
	if err != nil {
		t.Fatal(err)
	}
	active := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}}
	_, _, err = (RequestService{}).Approve(request, ownerID, proposalID, baselineID, 1, active, now.Add(time.Minute))
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("error=%v", err)
	}
}

// Homebrew reads example/homebrew-tools/widget as example/tools/widget, so a
// prohibition under either name covers a request under the other.
func TestRequestServiceRefusesAProhibitedPackageUnderItsOtherName(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)
	for requested, prohibited := range map[string]string{"example/homebrew-tools/widget": "example/tools/widget", "example/tools/widget": "example/homebrew-tools/widget"} {
		request, err := (RequestService{}).NewPending(requestID, "formula", requested, Creator{Kind: "console-user", UserID: stringPointer(ownerID)}, "needed", now)
		if err != nil {
			t.Fatal(err)
		}
		canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2",
			Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Prohibited: []string{prohibited}},
			Casks:    protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(canonical)
		active, err := baselinePayload(cataloguedb.LockCurrentCataloguePolicyBaselineRow{ID: canonicalUUID(baselineID), Revision: 1, CanonicalPayload: canonical, CanonicalPayloadDigest: digest[:]})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := (RequestService{}).Approve(request, ownerID, proposalID, baselineID, 1, active, now.Add(time.Minute)); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("approving %s while %s is prohibited: error = %v, want ErrInvalidRequest", requested, prohibited, err)
		}
	}
}

func TestRequestServiceRebaseReplacesStaleProposalAndRefusesNonStaleOrDisallowedStates(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)
	service := RequestService{}
	pending, err := service.NewPending(requestID, "formula", "homebrew/core/jq", Creator{Kind: "console-user", UserID: stringPointer(ownerID)}, "needed for a script", now)
	if err != nil {
		t.Fatal(err)
	}
	baseV1 := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/git"}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}}
	approved, _, err := service.Approve(pending, ownerID, proposalID, baselineID, 1, baseV1, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rebasedProposalID := "55555555-5555-4555-8555-555555555555"
	rebaserID := "66666666-6666-4666-8666-666666666666"
	baseV2 := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/git", "homebrew/core/ripgrep"}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}}
	rebased, proposal, err := service.Rebase(approved, 1, false, rebaserID, rebasedProposalID, baselineID, 2, baseV2, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("rebase stale draft: %v", err)
	}
	if rebased.State != RequestApproved || rebased.ProposedPolicyRevisionID == nil || *rebased.ProposedPolicyRevisionID != rebasedProposalID {
		t.Fatalf("rebased request = %#v", rebased)
	}
	if rebased.StateChangedByUserID == nil || *rebased.StateChangedByUserID != ownerID || !rebased.StateChangedAt.Equal(approved.StateChangedAt) {
		t.Fatalf("rebase overwrote approval attribution: %#v", rebased)
	}
	if proposal.ID != rebasedProposalID || proposal.ActiveBaselineRevision != 2 || proposal.ProposedByUserID != rebaserID {
		t.Fatalf("rebased proposal = %#v", proposal)
	}
	var draft protocol.EffectivePolicyPayloadV2
	if err := json.Unmarshal(proposal.CanonicalPayload, &draft); err != nil {
		t.Fatalf("decode rebased draft: %v", err)
	}
	if !contains(draft.Formulae.Allowed, "homebrew/core/ripgrep") || !contains(draft.Formulae.Allowed, "homebrew/core/jq") {
		t.Fatalf("rebased draft lost active baseline terms or requested package: %#v", draft)
	}
	if _, _, err := service.Rebase(pending, 1, false, rebaserID, rebasedProposalID, baselineID, 2, baseV2, now.Add(2*time.Minute)); !errors.Is(err, ErrTerminalRequest) {
		t.Fatalf("pending rebase error = %v, want terminal", err)
	}
	if _, _, err := service.Rebase(approved, 2, false, rebaserID, rebasedProposalID, baselineID, 2, baseV2, now.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("current-base rebase error = %v, want conflict", err)
	}
	if _, _, err := service.Rebase(approved, 1, true, rebaserID, rebasedProposalID, baselineID, 2, baseV2, now.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("activated rebase error = %v, want conflict", err)
	}
	prohibited := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Prohibited: []string{"homebrew/core/jq"}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}}
	if _, _, err := service.Rebase(approved, 1, false, rebaserID, rebasedProposalID, baselineID, 2, prohibited, now.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("prohibited rebase error = %v, want conflict", err)
	}
}
