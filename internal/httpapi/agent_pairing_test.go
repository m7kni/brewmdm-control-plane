package httpapi

import (
	"bytes"
	"context"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

func TestInteractivePairChallengeDispatch(t *testing.T) {
	p := enrollmentcommitment.ReaderPairProposal{InstanceID: agentInstanceID, DeviceID: agentDeviceID, KeyID: agentKeyID, ClaimID: agentClaimID, EnrolmentID: uuid.NewString(), AuthenticationGeneration: uuid.NewString()}
	raw, err := enrollmentcommitment.EncodePairedProposal(p)
	if err != nil {
		t.Fatal(err)
	}
	config := agentRouteConfig(agentClaimsStub{})
	var dispatched bool
	config.Challenges = agentChallengeFunc(func(_ context.Context, r endpoint.ClaimConsumptionChallengeRequest) (endpoint.ClaimConsumptionChallenge, error) {
		dispatched = r.ClaimID == p.ClaimID && bytes.Equal(raw, r.UnsignedBody)
		return endpoint.ClaimConsumptionChallenge{}, endpoint.ErrClaimUnavailable
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := agentClaimRequest(string(raw))
	request.URL.Path = "/agent/v1/enrollment/challenges"
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if !dispatched {
		t.Fatal("canonical paired proposal never reached claim authority")
	}
	if response.Code < 400 {
		t.Fatal("proposal alone authorised a challenge")
	}
}
