package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

type agentPreauthorizedClaimFunc func(context.Context, endpoint.PreauthorizedClaimInitiationInput) (endpoint.PreauthorizedClaimInitiationResult, error)

func (fn agentPreauthorizedClaimFunc) InitiatePreauthorized(ctx context.Context, input endpoint.PreauthorizedClaimInitiationInput) (endpoint.PreauthorizedClaimInitiationResult, error) {
	return fn(ctx, input)
}

// The body's one protocolVersion chooses its decoder. Bytes the chosen decoder
// refuses are never tried with the other one.
func TestAgentClaimRouteChoosesOneDecoderByVersion(t *testing.T) {
	t.Parallel()
	const (
		member   = `"messageType":"preauthorized-claim-initiation","endpointUpdateVariant":"test","proposedDeviceName":"Studio Mac","publicKey":"BCGNIhp3zprMOdNnrIA6Qyq1RgmQZoxCP6PmvCSkqwVLuSwmNQJ211u6gWAdIlKvMoW7q2hY4blGApFX5opo4Wk","preAuthorization":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk"`
		custody  = `,"platform":"macos","deviceIdentityCustody":"system-keychain-root-helper/v1"`
		identity = `,"serialNumber":"SYNTHETIC1","hardwareUuid":"66666666-6666-4666-8666-666666666666"`
	)
	for _, item := range []struct {
		name, body string
		platform   string
		serial     string
		status     int
	}{
		{"version 2", `{"protocolVersion":2,` + member + identity + `}`, "", "SYNTHETIC1", http.StatusForbidden},
		{"version 3", `{"protocolVersion":3,` + member + custody + `}`, "macos", "", http.StatusForbidden},
		{"version 3 with the Mac's identity", `{` + member + custody + identity + `, "protocolVersion" : 3 }`, "macos", "SYNTHETIC1", http.StatusForbidden},
		{"version 2 with a platform", `{"protocolVersion":2,` + member + custody + `}`, "", "", http.StatusBadRequest},
		{"version 3 without a platform", `{"protocolVersion":3,` + member + `}`, "", "", http.StatusBadRequest},
		{"no version", `{` + member + custody + `}`, "", "", http.StatusBadRequest},
		{"two versions", `{"protocolVersion":2,"protocolVersion":3,` + member + custody + `}`, "", "", http.StatusBadRequest},
		{"version 3 twice", `{"protocolVersion":3,"protocolVersion":3,` + member + custody + `}`, "", "", http.StatusBadRequest},
		{"version 3 as text", `{"protocolVersion":"3",` + member + custody + `}`, "", "", http.StatusBadRequest},
		{"another version", `{"protocolVersion":4,` + member + custody + `}`, "", "", http.StatusBadRequest},
		{"version 3 of the claim a person approves", strings.Replace(`{"protocolVersion":3,`+member+custody+`}`, "preauthorized-claim", "interactive-claim", 1), "", "", http.StatusBadRequest},
	} {
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()
			var got []endpoint.PreauthorizedClaimInitiationInput
			config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
				t.Error("the claim reached the approval queue")
				return endpoint.ClaimInitiationResult{}, endpoint.ErrClaimUnavailable
			}})
			config.PreauthorizedClaims = agentPreauthorizedClaimFunc(func(_ context.Context, input endpoint.PreauthorizedClaimInitiationInput) (endpoint.PreauthorizedClaimInitiationResult, error) {
				got = append(got, input)
				return endpoint.PreauthorizedClaimInitiationResult{}, endpoint.ErrPreauthorizedEnrollmentForbidden
			})
			router := chi.NewRouter()
			if err := MountAgentRoutes(router, config); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/claims", bytes.NewBufferString(item.body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != item.status {
				t.Fatalf("status = %d %s, want %d", response.Code, response.Body, item.status)
			}
			if item.status == http.StatusBadRequest {
				if len(got) != 0 {
					t.Fatalf("a refused body reached the token service as %#v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Platform != item.platform || (got[0].DeviceIdentityCustody != "") != (item.platform != "") ||
				got[0].SerialNumber != item.serial || got[0].ProposedName != "Studio Mac" {
				t.Fatalf("token service got %#v", got)
			}
		})
	}
}
