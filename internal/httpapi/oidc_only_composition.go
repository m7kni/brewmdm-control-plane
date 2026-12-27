package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// The OIDC-only composition (#1669, slice 4 of the external identity provider
// design #1656) is the router a deployment serves once the identity provider is
// the only way a person signs in. It mounts no route that could mint a local
// credential, and it does not serve without startup-bound sign-in. The
// serving binary selects it at its single router boundary.

// retiredHumanRoutes are the human sign-in, enrolment, recovery and per-reveal
// proof routes the OIDC-only composition does not mount. "*" is every method.
var retiredHumanRoutes = map[string][]string{
	"/api/v1/bootstrap/registration/options":                                            {http.MethodPost},
	"/api/v1/bootstrap/registration/verify":                                             {http.MethodPost},
	"/api/v1/authentication/options":                                                    {http.MethodPost},
	"/api/v1/authentication/verify":                                                     {http.MethodPost},
	"/api/v1/auth/sign-in-options":                                                      {http.MethodGet},
	"/api/v1/authentication/credentials":                                                {http.MethodGet},
	"/api/v1/authentication/credentials/registration/options":                           {http.MethodPost},
	"/api/v1/authentication/credentials/registration/verify":                            {http.MethodPost},
	"/api/v1/authentication/credentials/{credentialId}/revoke":                          {http.MethodPost},
	"/api/v1/authentication/magic-link/request":                                         {http.MethodPost},
	string(obs.RouteMagicLinkConfirmation):                                              {"*"},
	"/api/v1/authentication/recovery/request":                                           {http.MethodPost},
	"/api/v1/authentication/recovery/consume":                                           {http.MethodPost},
	"/api/v1/authentication/recovery/address":                                           {http.MethodGet, http.MethodPut},
	"/api/v1/authentication/recovery/registration/options":                              {http.MethodPost},
	"/api/v1/authentication/recovery/registration/verify":                               {http.MethodPost},
	"/api/v1/access/invitations":                                                        {http.MethodGet},
	"/api/v1/invitations":                                                               {http.MethodPost},
	"/api/v1/invitations/{invitationId}/resend":                                         {http.MethodPost},
	"/api/v1/invitations/acceptance/begin":                                              {http.MethodPost},
	"/api/v1/invitations/acceptance/finish":                                             {http.MethodPost},
	"/api/v1/development/session":                                                       {http.MethodPost},
	"/api/v1/oidc/connection":                                                           {http.MethodPost},
	"/api/v1/oidc/connection/rotate":                                                    {http.MethodPost},
	"/api/v1/access/users/{userId}/display-name":                                        {http.MethodPut},
	"/api/v1/session/step-up/options":                                                   {http.MethodPost},
	"/api/v1/session/step-up/verify":                                                    {http.MethodPost},
	"/api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal-challenge":     {http.MethodPost},
	"/api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal-challenge": {http.MethodPost},
}

func retiredHumanRoute(method, pattern string) bool {
	for _, retired := range retiredHumanRoutes[pattern] {
		if retired == "*" || retired == method {
			return true
		}
	}
	return false
}

// requireOIDCOnlyComposition refuses a configuration that would serve two ways
// to establish a person's identity, or OIDC sign-in that does not enforce the
// startup binding and its emergency selector. Neither OIDC sign-in nor browser
// sessions is allowed: such a router (the fleet apply tests build one) has no
// way to establish a person's identity at all.
func requireOIDCOnlyComposition(config RouterConfig) error {
	if config.BrowserOrigin != "" {
		return errors.New("OIDC-only sign-in cannot be composed with local browser sessions")
	}
	if config.OIDC == nil {
		if config.BrowserSessions != nil {
			return errors.New("OIDC-only browser sessions require OIDC sign-in")
		}
		return nil
	}
	if !config.OIDC.StartupBound() {
		return errors.New("OIDC-only sign-in requires the startup-bound composition")
	}
	return nil
}

// refuseRetiredHumanRoutes is the last check of the composition: whatever
// mounted it, a retired route stops the router being built.
func refuseRetiredHumanRoutes(router chi.Routes) error {
	return chi.Walk(router, func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if retiredHumanRoute(method, pattern) {
			return fmt.Errorf("OIDC-only sign-in mounts the retired route %s %s", method, pattern)
		}
		return nil
	})
}

// retireHumanOpenAPI removes the retired operations and contracts from a
// document assembled for both compositions.
func retireHumanOpenAPI(document map[string]any) {
	paths, _ := document["paths"].(map[string]any)
	for pattern := range retiredHumanRoutes {
		item, ok := paths[pattern].(map[string]any)
		if !ok {
			continue
		}
		operations := 0
		for method := range item {
			if method == "head" || retiredHumanRoute(strings.ToUpper(method), pattern) {
				continue
			}
			operations++
		}
		if operations == 0 {
			delete(paths, pattern)
			continue
		}
		for method := range item {
			if retiredHumanRoute(strings.ToUpper(method), pattern) {
				delete(item, method)
			}
		}
	}
	_, schemas := openAPIComponents(document)
	if session, ok := schemas["BrowserSessionView"].(map[string]any); ok {
		role := session["properties"].(map[string]any)["role"].(map[string]any)
		role["enum"] = append(role["enum"].([]any), string(authz.Custom))
	}
	const window = "Requires device-secrets.reveal (Owner and Admin presets only, never custom roles) and the session's shared step-up window: an identity-provider confirmation inside the fresh-authentication lifetime. An older one is refused 403 step-up-required and the console confirms in place, after which further reveals in the window do not ask again. The body carries the reason alone. "
	retireRevealCeremony(paths, mdmFileVaultRevealPath, "For browser sessions: "+window+"Only the current key attested in the device's live authentication generation is ever returned. One mdm.filevault.prk-revealed audit event with no key material and revealed_since_rotation commit before the key is returned. The response is never cached.")
	describeFileVaultRevealBearer(paths)
	retireRevealCeremony(paths, mdmActivationLockServerRevealPath, window+"The server code is returned only after a source-specific audit commits. Response is Cache-Control: no-store.")
	retireRevealCeremony(paths, mdmActivationLockRevealPath, window+"One mdm.activation-lock.bypass-code-revealed audit event (escrow id, reason code, step-up step-up-window, never the code) is appended in the reveal transaction; if it cannot be written the reveal fails and returns nothing. Works for a disabled, checked-out or retired enrolment. Response is Cache-Control: no-store.")
	describeOIDCMDMRecoveryAuthority(paths)
}

// The mounted route, not a second environment switch, decides whether the
// serving schema describes the explicit bearer alternative.
func describeFileVaultRevealBearer(paths map[string]any) {
	item, _ := paths[mdmFileVaultRevealPath].(map[string]any)
	operation, _ := item["post"].(map[string]any)
	if _, admitsAgent := operation["x-agent-credential-grant"]; !admitsAgent {
		return
	}
	operation["description"] = operation["description"].(string) + " A live Owner- or Admin-issued agent credential with the explicit Device secrets grant can instead submit only approvalId, from the same issuer's one-use approval for this device and escrow generation. Do not send cookies, CSRF, Origin or Fetch Metadata headers with the bearer. The server rechecks and consumes the approval in the reveal transaction."
	browserBody := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	bearerBody := closedOpenAPIObject([]string{"approvalId"}, map[string]any{"approvalId": map[string]any{"type": "string", "format": "uuid"}})
	operation["requestBody"] = jsonRequest(map[string]any{"oneOf": []any{browserBody, bearerBody}})
	responses := operation["responses"].(map[string]any)
	responses["401"].(map[string]any)["description"] = "Invalid browser session, CSRF or agent credential"
	responses["403"].(map[string]any)["description"] = "Device-secrets reveal and current step-up for a browser session, or a live Device secrets agent grant with an eligible one-use approval. Only a browser session can receive step-up-required."
}

const mdmFreshNativeOwnerOpenAPI = "Requires a fresh native Owner or Admin session"

func describeOIDCMDMRecoveryAuthority(paths map[string]any) {
	const ownerProof = "Requires a live Owner or Admin browser session with recent confirmation from the identity provider"
	for _, path := range []string{mdmRecoveryLockChangesPath, mdmRecoveryLockRevealPath, mdmLocalAdminPoliciesPath} {
		item, _ := paths[path].(map[string]any)
		operation, ok := item["post"].(map[string]any)
		if !ok {
			continue
		}
		operation["description"] = strings.Replace(operation["description"].(string), mdmFreshNativeOwnerOpenAPI, ownerProof, 1)
		operation["responses"].(map[string]any)["403"].(map[string]any)["description"] = "Owner or Admin role and recent identity-provider confirmation required. If only the confirmation is missing or too old, returns step-up-required; confirm in place before retrying."
	}

	item, _ := paths[mdmLockReadinessPath].(map[string]any)
	readiness, _ := item["get"].(map[string]any)
	if _, admitsAgent := readiness["x-agent-credential-capability"]; admitsAgent {
		readiness["description"] = readiness["description"].(string) + " For a direct read, use a live Owner- or Admin-issued agent credential admitted for this operation as a bearer instead of a browser session. Do not send cookies, CSRF, Origin or Fetch Metadata headers. The server rechecks the agent grant in the read transaction."
		responses := readiness["responses"].(map[string]any)
		responses["401"].(map[string]any)["description"] = "Invalid browser session, CSRF or agent credential"
		responses["403"].(map[string]any)["description"] = "fleet.read required for browser sessions; a live grant for this operation required for agent credentials"
	}
}

func retireRevealCeremony(paths map[string]any, path, description string) {
	item, ok := paths[path].(map[string]any)
	if !ok {
		return
	}
	operation := item["post"].(map[string]any)
	operation["description"] = description
	operation["requestBody"] = jsonRequest(closedOpenAPIObject([]string{"reasonCode"}, map[string]any{
		"reasonCode": operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)["reasonCode"],
	}))
	operation["responses"].(map[string]any)["403"].(map[string]any)["description"] = "device-secrets.reveal and a current step-up window required; error step-up-required when only the window has closed"
}

// MountOIDCBrowserSessionRoutes mounts the browser session surface of the
// OIDC-only composition against the canonical public origin, with no
// credential management: the session read, refresh, sign-out and elevated mode.
func MountOIDCBrowserSessionRoutes(router chi.Router, store *auth.Store, expectedOrigin string) error {
	if router == nil || store == nil {
		return errors.New("OIDC browser session routes require a router and a session store")
	}
	return mountBrowserSessionRoutes(router, browserSessionRoutesTestConfig{Store: store, ExpectedOrigin: expectedOrigin, OIDCOnly: true})
}
