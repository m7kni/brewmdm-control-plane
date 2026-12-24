package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/tap"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Every route that starts work says why it refused when each Mac holds a lost
// key, and keeps its other refusals.
func TestEachRouteNamesALostPolicyKey(t *testing.T) {
	t.Parallel()
	for name, route := range map[string]struct {
		write    func(http.ResponseWriter, error)
		conflict error
	}{
		"operations": {func(w http.ResponseWriter, err error) {
			writeOwnerOperationFailure(w, classifyOwnerOperationCommandError(err))
		}, command.ErrConflict},
		"campaigns":    {func(w http.ResponseWriter, err error) { writeOwnerCampaignFailure(w, classifyOwnerCampaignError(err)) }, campaign.ErrConflict},
		"taps":         {writeTapOperationFailure, tap.ErrConflict},
		"commands":     {ownerCommandRoutes{}.failure, command.ErrConflict},
		"saved checks": {vettedCommandRoutes{}.failure, command.ErrConflict},
	} {
		lost, other := httptest.NewRecorder(), httptest.NewRecorder()
		route.write(lost, fmt.Errorf("%w: %w", route.conflict, policy.ErrPolicyKeyLost))
		if lost.Code != http.StatusConflict || !strings.Contains(lost.Body.String(), `"error":"policy-key-lost"`) {
			t.Errorf("%s: lost key = %d %s", name, lost.Code, lost.Body)
		}
		route.write(other, errors.New("CANARY-private"))
		if other.Code != http.StatusServiceUnavailable || strings.Contains(other.Body.String(), "CANARY") {
			t.Errorf("%s: other failure = %d %s", name, other.Code, other.Body)
		}
	}
}

// A tap operation may miss a requested Mac only when it names it as left out.
func TestTapRoutesAcceptOnlyNamedMissingMacs(t *testing.T) {
	t.Parallel()
	const kept, lost = "123e4567-e89b-42d3-a456-426614174031", "123e4567-e89b-42d3-a456-426614174032"
	routes := tapRoutes{config: TapRoutesConfig{MaximumTargets: 2}}
	input := tap.AuthorInput{TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: []string{kept, lost}}
	operation := tap.Operation{
		ID: "123e4567-e89b-42d3-a456-426614174033", TapName: input.TapName, GitRemoteURL: input.GitRemoteURL,
		ConnectionTrust: tap.ConnectionTrust, CredentialHandoff: tap.CredentialHandoff, CreatedAt: time.Unix(1, 0),
		Targets: []protocol.OperationTargetSnapshotEntryV1{{
			TargetBinding:  protocol.TargetBindingV1{EndpointID: kept, DeviceKeyID: "123e4567-e89b-42d3-a456-426614174034", DeviceKeyFingerprint: testTapHTTPDigest(0x42), AuthorityVersion: 1},
			PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: testTapHTTPDigest(0x43)},
		}},
	}
	if routes.validAuthoredOperation(operation, input) {
		t.Error("a Mac went missing without a word")
	}
	operation.LeftOut = []policy.LeftOutMac{{EndpointID: lost, Reason: policy.LeftOutPolicyKeyLost}}
	if !routes.validAuthoredOperation(operation, input) {
		t.Error("a named Mac was refused")
	}
	operation.LeftOut[0].EndpointID = kept
	if routes.validAuthoredOperation(operation, input) {
		t.Error("one Mac was both a target and left out")
	}
}
