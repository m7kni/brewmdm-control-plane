package httpapi

import (
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The serving composition delegates device work on the full Owner grant,
// not a second command permission. Only the secret operation adds a scope.
func TestAgentDeviceAuthorityOnServingRouter(t *testing.T) {
	t.Parallel()
	type granted interface{ agentGrant() apitoken.Scope }
	type expectation struct {
		capability authz.Capability
		grant      apitoken.Scope
	}
	want := map[string]expectation{
		"POST /api/v1/mdm/enrolments/{enrolmentId}/destructive-commands":               {capability: authz.DeviceDestructive},
		"POST /api/v1/mdm/enrolments/{enrolmentId}/lost-mode":                          {capability: authz.MDMLostModeManage},
		"POST /api/v1/mdm/enrolments/{enrolmentId}/remote-operations":                  {}, // Existing full Owner agent grant; human authority is command-specific.
		"POST " + mdmCancelOnePath:                                                     {capability: authz.MDMCommandsCancel},
		"POST " + mdmCancelAllPath:                                                     {capability: authz.MDMCommandsCancel},
		"POST /api/v1/mdm/enrolments/{enrolmentId}/declarative-management/sync":        {capability: authz.MDMRemoteOperations},
		"POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal": {authz.DeviceSecretsReveal, apitoken.AgentDeviceSecrets},
		"POST " + mdmFileVaultRevealPath:                                               {authz.DeviceSecretsReveal, apitoken.AgentDeviceSecrets},
		"POST " + mdmLocalAdminRevealPath:                                              {authz.DeviceSecretsReveal, apitoken.AgentDeviceSecrets},
		"POST " + mdmLocalAdminRotationsPath:                                           {authz.DeviceSecretsReveal, apitoken.AgentDeviceSecrets},
	}
	blocked := map[string]bool{
		"PUT /api/v1/oidc/admission":             true,
		"POST " + mdmFileVaultRevealApprovalPath: true,
		"POST /api/v1/session/logout":            true,
	}
	absent := map[string]bool{
		"POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal-challenge": true,
		"POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal-challenge":     true,
	}
	router := composeFullManifestRouter(t, oidcOnlyManifestConfig(t))
	if err := chi.Walk(router.(chi.Routes), func(method, path string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		route := method + " " + path
		op, enabled := handler.(registeredAgentOperation)
		if expected, ok := want[route]; ok {
			delete(want, route)
			if !enabled {
				t.Errorf("%s does not admit an Owner credential", route)
				return nil
			}
			if op.agentCapability() != expected.capability {
				t.Errorf("%s delegates %q, browser needs %q", route, op.agentCapability(), expected.capability)
			}
			var scope apitoken.Scope
			if addon, ok := handler.(granted); ok {
				scope = addon.agentGrant()
			}
			if scope != expected.grant {
				t.Errorf("%s needs add-on %q, want %q", route, scope, expected.grant)
			}
		}
		if blocked[route] {
			delete(blocked, route)
			if _, _, admitted, err := agentAdmission(routeAuthorityManifest[route], handler); admitted || err != nil {
				t.Errorf("%s delegates session custody, identity admission or a person's approval", route)
			}
		}
		if absent[route] {
			t.Errorf("%s interactive ceremony is mounted in the serving router", route)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for route := range want {
		t.Errorf("%s is not mounted", route)
	}
	for route := range blocked {
		t.Errorf("negative control %s is not mounted", route)
	}
}
