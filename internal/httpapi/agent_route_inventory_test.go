package httpapi

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type agentInventoryEntry struct {
	availability string
	gap          string
}

// personOnlyRoutes is every console route an Owner's or Admin's agent credential cannot
// use, and why. Ruling R7 gives a credential its issuer's authority everywhere
// else, and agentAdmission opens a new route to it by default. Adding a line
// here narrows that ruling, so it needs one of its reasons.
var personOnlyRoutes = map[string]personOnlyReason{
	// The browser session itself: sign-in state, step-up, refresh and logout.
	"GET /api/v1/session":                                   personBrowserSession,
	"POST /api/v1/session/logout":                           personBrowserSession,
	"POST /api/v1/session/refresh":                          personBrowserSession,
	"GET /api/v1/session/step-up":                           personBrowserSession,
	"POST /api/v1/session/step-up/end":                      personBrowserSession,
	"POST /api/v1/session/step-up/identity-provider/cancel": personBrowserSession,
	"POST /api/v1/session/step-up/identity-provider/start":  personBrowserSession,
	// A person reviews and clears the exact recorded containment breach.
	"GET /api/v1/devices/{deviceId}/compliance/homebrew/breach":        personBrowserSession,
	"POST /api/v1/devices/{deviceId}/compliance/homebrew/breach/clear": personBrowserSession,
	// Which identities may sign in, the emergency Owner among them.
	"PUT /api/v1/oidc/admission": personIdentityBinding,
	// The identity provider's own secret. It has no expiry and names no creator,
	// so it would outlive the credential that made it.
	"POST /api/v1/scim/credentials/rotate": personIdentityBinding,
	// A person approves one device's return to an existing enrolment.
	"POST " + mdmRebindApprovalPath: personApprovesAgent,
	// A person's approval of a credential's own request for a recovery key.
	"POST " + mdmFileVaultRevealApprovalPath: personApprovesAgent,
	// Emergency browser use and the Owner's acknowledgement.
	"GET /api/v1/audit-events/emergency":                        personEmergencyAccess,
	"POST /api/v1/audit-events/emergency/{eventID}/acknowledge": personEmergencyAccess,
	// A person explicitly approves the stages and their exact scopes.
	"POST " + configurationRolloutsPath:             personRolloutApproval,
	"POST " + configurationRolloutPath + "/approve": personRolloutApproval,
}

func TestPersonOnlyRoutesAreDeliberate(t *testing.T) {
	t.Parallel()
	for key, decl := range routeAuthorityManifest {
		if want := personOnlyRoutes[key]; decl.personOnly != want {
			t.Errorf("%s is person-only for %q, want %q: an agent credential has its issuer's authority on every other route (ruling R7)", key, decl.personOnly, want)
		}
	}
	for key := range personOnlyRoutes {
		if _, ok := routeAuthorityManifest[key]; !ok {
			t.Errorf("person-only route %s is not in the route manifest", key)
		}
	}
}

// A route needs nothing but its declaration to admit a credential, and only a
// person-only one refuses it before the handler runs.
func TestNewConsoleRouteAdmitsAgentCredentialsByDefault(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, test := range []struct {
		name       string
		decl       routeAuthority
		capability authz.Capability
		admitted   bool
		invalid    bool
	}{
		{"capability", needs(authz.PolicyActivate), authz.PolicyActivate, true, false},
		{"Owner or Admin", administrative(), "", true, false},
		{"Owner or Admin with a capability", administrative(authz.IdentityManage), authz.IdentityManage, true, false},
		{"person-only", administrative().forPersonOnly(personIdentityBinding), "", false, false},
		{"browser session", browserSessionOnly, "", false, false},
		{"portal", portalSession, "", false, false},
		{"device", devicePrincipal, "", false, false},
		{"public", unauthenticated, "", false, false},
		{"several capabilities", needs(authz.FleetRead, authz.ReportsRead), "", false, true},
		{"opt-in permission", needs(authz.DeviceSecretsReveal).withAgentGrant(apitoken.AgentDeviceSecrets), "", false, false},
	} {
		capability, grant, admitted, err := agentAdmission(test.decl, handler)
		if capability != test.capability || grant != "" || admitted != test.admitted || (err != nil) != test.invalid {
			t.Errorf("%s: capability %q grant %q admitted %t error %v, want %q admitted %t invalid %t", test.name, capability, grant, admitted, err, test.capability, test.admitted, test.invalid)
		}
	}
	if _, _, _, err := agentAdmission(administrative().forPersonOnly(personIdentityBinding), agentOperation{"", handler}); err == nil {
		t.Error("a person-only route was accepted as an agent operation")
	}
}

// Compare the operator's list to the actual handler for each mounted serving
// route. A new human route needs an explicit availability decision in the inventory.
func TestAgentCredentialRouteInventory(t *testing.T) {
	t.Parallel()
	t.Run("startup-bound OIDC composition", func(t *testing.T) {
		handler := composeFullManifestRouter(t, oidcOnlyManifestConfig(t))
		documented := readPublishedAgentCredentialInventory(t)
		assertPublishedAgentCredentialDiscovery(t, handler, documented)
		assertAgentCredentialAvailability(t, handler, documented)
	})
	t.Run("full legacy inventory", func(t *testing.T) {
		documented := readPublishedAgentCredentialInventory(t)
		delete(documented, "POST "+mdmFileVaultRevealApprovalPath)
		documented["POST "+mdmFileVaultRevealPath] = agentInventoryEntry{availability: "unavailable", gap: "session"}
		// The full router still mounts retired operations. Check their original
		// authority and availability without publishing them as served routes.
		legacy, err := os.Open("testdata/legacy-agent-credential-routes.csv")
		if err != nil {
			t.Fatal(err)
		}
		readAgentCredentialInventory(t, legacy, documented)
		assertAgentCredentialAvailability(t, composeFullManifestRouter(t, fullManifestRouterConfig(t)), documented)
	})
}

// The top-level OpenAPI index advertises Owner bearer admission. A plain
// capability (without any optional add-on) is mapped to each admitted route;
// add-ons belong to the individual OpenAPI operations.
func assertPublishedAgentCredentialDiscovery(t *testing.T, handler http.Handler, documented map[string]agentInventoryEntry) {
	t.Helper()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI discovery: got HTTP %d, want 200", response.Code)
	}
	var contract struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &contract); err != nil {
		t.Fatalf("decode OpenAPI discovery: %v", err)
	}
	for key, entry := range documented {
		got, found := contract.Operations[key]
		if entry.availability == "unavailable" {
			if found {
				t.Errorf("%s is advertised as bearer-capable but stays unavailable (%s)", key, entry.gap)
			}
		} else {
			want, _, _ := strings.Cut(entry.availability, "+")
			// The inventory's legacy owner marker denotes the empty capability.
			// The operation's presets decide the issuer's eligibility.
			if want == "owner" {
				want = ""
			}
			if !found || got != want {
				t.Errorf("%s OpenAPI bearer capability = %q (present: %t), want %q", key, got, found, want)
			}
		}
	}
	for key := range contract.Operations {
		if _, ok := documented[key]; !ok {
			t.Errorf("%s is advertised for Owner bearers without a published inventory entry", key)
		}
	}
}

func readPublishedAgentCredentialInventory(t *testing.T) map[string]agentInventoryEntry {
	t.Helper()
	file, err := os.Open("../../docs/agent-credential-routes.csv")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]agentInventoryEntry{}
	readAgentCredentialInventory(t, file, documented)
	return documented
}

func readAgentCredentialInventory(t *testing.T, file *os.File, documented map[string]agentInventoryEntry) {
	t.Helper()
	defer func() { _ = file.Close() }()
	reader := csv.NewReader(file)
	reader.FieldsPerRecord = 6
	rows, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("%s: %v", file.Name(), err)
	}
	if len(rows) < 2 {
		t.Fatalf("%s: empty agent route inventory", file.Name())
	}
	for _, row := range rows[1:] {
		key := row[0] + " " + row[1]
		if _, ok := documented[key]; ok {
			t.Fatalf("duplicate route %s", key)
		}
		decl := routeAuthorityManifest[key]
		caps := make([]string, 0, len(decl.capabilities))
		for _, c := range decl.capabilities {
			caps = append(caps, string(c))
		}
		if row[3] != string(decl.kind) || row[4] != strings.Join(caps, " ") {
			t.Errorf("%s browser authority differs from the route manifest", key)
		}
		if gap := row[5]; (row[2] == "unavailable") != (gap != "") || gap != string(decl.personOnly) {
			t.Errorf("%s: availability %q with gap %q, manifest says person-only for %q", key, row[2], gap, decl.personOnly)
		}
		documented[key] = agentInventoryEntry{availability: row[2], gap: row[5]}
	}
}

func assertAgentCredentialAvailability(t *testing.T, handler http.Handler, documented map[string]agentInventoryEntry) {
	t.Helper()
	err := chi.Walk(handler.(chi.Routes), func(method, path string, h http.Handler, _ ...func(http.Handler) http.Handler) error {
		key := method + " " + path
		declaration := routeAuthorityManifest[key]
		capability, grant, enabled, err := agentAdmission(declaration, h)
		if err != nil {
			t.Errorf("%s: %v", key, err)
		}
		switch declaration.kind {
		case routeCapability, routeStructural, routeSession:
			expected, found := documented[key]
			if !found {
				t.Errorf("%s is mounted without an inventory entry", key)
				return nil
			}
			if declaration.agentStructural && (!enabled || capability != "") {
				t.Errorf("%s must use its declared structural bearer authority", key)
			}
			actual := "unavailable"
			if enabled {
				actual = string(capability)
				if actual == "" {
					actual = "owner"
					var owner, admin bool
					for _, clause := range buildRouteOperation(key, declaration).AnyOf {
						if !clause.PersonOnly {
							for _, preset := range clause.Presets {
								owner = owner || preset == authz.Owner
								admin = admin || preset == authz.Admin
							}
						}
					}
					if !owner || !admin {
						t.Errorf("%s does not admit both Owner and Admin issuers", key)
					}
					if !declaration.agentStructural && (declaration.kind != routeStructural || len(declaration.capabilities) != 0) {
						t.Errorf("%s uses structural authority instead of the declared browser authority", key)
					}
				}
				if grant != "" {
					actual += "+" + string(grant)
				}
			}
			if expected.availability != actual {
				t.Errorf("%s documents %q, router provides %q", key, expected.availability, actual)
			}
			delete(documented, key)
		default:
			if enabled {
				t.Errorf("unexpected delegated non-user route %s", key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for route := range documented {
		t.Errorf("unmounted inventory entry %s", route)
	}
}
