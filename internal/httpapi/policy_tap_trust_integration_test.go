package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestPolicyTapTrustPublicationHTTP(t *testing.T) {
	t.Parallel()
	const original = `,"tapTrustTerms":[{"identity":"example/tools","remote":"https://git.example/example/tools.git"}]`
	const replacement = `,"tapTrustTerms":[{"identity":"example/tools","remote":"https://other.example/example/tools.git"}]`
	const withdrawal = `,"tapTrustTerms":[]`
	const allowed = `["example/tools"]`
	pair := protocol.TapTrustPairV1{Identity: "example/tools", Remote: "https://git.example/example/tools.git"}
	// Homebrew reads this name as example/tools, the name admitted taps keep.
	const longName = "example/homebrew-tools"
	const longAllowed = `["example/homebrew-tools"]`
	const longOriginal = `,"tapTrustTerms":[{"identity":"example/homebrew-tools","remote":"https://git.example/example/tools.git"}]`
	longPair := protocol.TapTrustPairV1{Identity: longName, Remote: pair.Remote}
	for _, scenario := range []string{"omitted", "withdrawn", "replaced", "brewfile removal", "long brewfile removal", "fleet pin after device Brewfile", "unreadable Brewfile remote",
		"long Brewfile name", "fleet pin after long device Brewfile", "long fleet pin after device Brewfile", "pin kept under the short name"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFleetApplyFixture(t)
			credentials := removalBrowserCredentials(f)
			pool := f.h.ApplicationPool()
			sessions := auth.NewStore(pool)
			router := chi.NewRouter()
			if err := MountPolicyTermRoutes(router, &PolicyTermRoutesConfig{
				Sessions: sessions, AgentAuthority: policyTermAgentAuthorityStub{}, Evidence: policyTermEvidenceStub{}, Activation: f.policy,
				Conformance: policyTermConformanceStub{}, Remediation: ownerOperationServiceStub{}, Ceilings: versionCeilingsStub{}, CeilingAuthoring: f.policy,
				ExpectedOrigin: endpointTestOrigin, ResponseBytes: 1 << 20,
			}); err != nil {
				t.Fatal(err)
			}
			if err := MountEffectivePolicyExplainerRoutes(router, EffectivePolicyExplainerRoutesConfig{Sessions: sessions, Explainer: f.policy, ExpectedOrigin: endpointTestOrigin, ResponseBytes: 1 << 20}); err != nil {
				t.Fatal(err)
			}
			if err := MountBrewfileRoutes(router, &BrewfileRoutesConfig{Sessions: sessions, Service: brewfile.NewService(pool, f.policy, audit.NewPostgresAppender()), ExpectedOrigin: endpointTestOrigin}); err != nil {
				t.Fatal(err)
			}
			calls := 0
			call := func(method, path, body string, want int) []byte {
				t.Helper()
				calls++
				r := endpointSecretOwnerRequest(method, path, body)
				r.Header.Del("Cookie")
				r.Header.Del("Idempotency-Key")
				if method == http.MethodGet {
					r.Header.Del("Content-Type")
					r.Body = http.NoBody
				} else if strings.HasSuffix(path, "/activate") {
					r.Header.Set("Idempotency-Key", fmt.Sprintf("tap-policy-publication-%d", calls))
				}
				addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
				}
				return w.Body.Bytes()
			}
			publish := func(revision int, licences, taps, terms string) {
				t.Helper()
				const section = `{"admission":"open","allowed":[],"required":[],"prohibited":[]}`
				body := fmt.Sprintf(`{"expectedRevision":%d,"formulae":%s,"casks":%s,"forbiddenLicences":%s,"forbiddenPackages":[],"allowedTaps":%s%s}`, revision, section, section, licences, taps, terms)
				call(http.MethodPost, "/api/v1/policy/terms/activate", body, http.StatusOK)
			}
			check := func(device, selector string, wantTaps []string, want ...protocol.TapTrustPairV1) policy.EffectivePolicyTapTrust {
				t.Helper()
				raw := call(http.MethodGet, "/api/v1/devices/"+device+"/effective-policy", "", http.StatusOK)
				var result policy.EffectivePolicyExplanation
				if err := json.Unmarshal(raw, &result); err != nil || result.Source.Selector != selector {
					t.Fatalf("selector %q, want %q: %v", result.Source.Selector, selector, err)
				}
				var got []protocol.TapTrustPairV1
				var taps []string
				for _, entry := range result.Entries {
					switch {
					case strings.HasPrefix(entry.Path, "allowedTaps["):
						var tap string
						if err := json.Unmarshal(entry.Value, &tap); err != nil {
							t.Fatal(err)
						}
						taps = append(taps, tap)
					case strings.HasPrefix(entry.Path, "tapTrustTerms["):
						var term protocol.TapTrustPairV1
						if err := json.Unmarshal(entry.Value, &term); err != nil || len(entry.Source.Brewfiles) != 0 {
							t.Fatalf("policy term: %+v, %v", entry, err)
						}
						got = append(got, term)
					}
				}
				if !slices.Equal(got, want) || !slices.Equal(taps, wantTaps) {
					t.Fatalf("selector=%s admitted=%v pairs=%v, want admitted=%v pairs=%v", selector, taps, got, wantTaps, want)
				}
				if result.TapTrust.Supported || result.TapTrust.Delivered || result.TapTrust.Report != nil {
					t.Fatalf("a device with no signed policy claims tap trust: %+v", result.TapTrust)
				}
				return result.TapTrust
			}
			trusted := func(got policy.EffectivePolicyTapTrust, want ...policy.EffectivePolicyTrustedTap) {
				t.Helper()
				if len(got.Refused) != 0 || !slices.EqualFunc(got.Taps, want, func(a, b policy.EffectivePolicyTrustedTap) bool {
					return a.Identity == b.Identity && a.Remote == b.Remote && slices.Equal(a.Sources, b.Sources) &&
						slices.EqualFunc(a.Brewfiles, b.Brewfiles, func(x, y policy.EffectivePolicyExplanationBrewfile) bool { return x.Name == y.Name })
				}) {
					t.Fatalf("trusted taps = %+v, refused %+v, want %+v", got.Taps, got.Refused, want)
				}
			}
			byPolicy := func(remote string) policy.EffectivePolicyTrustedTap {
				return policy.EffectivePolicyTrustedTap{Identity: pair.Identity, Remote: remote, Sources: []string{"allowed-policy"}}
			}
			// The default is the remote Homebrew clones for a bare tap name.
			const defaultRemote = "https://github.com/example/homebrew-tools"
			fromBrewfile := []policy.EffectivePolicyExplanationBrewfile{{Name: "Tools"}}
			fleet := f.endpoint()
			switch scenario {
			case "long Brewfile name":
				publish(0, `[]`, allowed, "")
				var created brewfile.Set
				body := `{"name":"Tools","authoritative":false,"source":"tap \"example/homebrew-tools\", \"https://git.example/example/tools.git\"\n"}`
				if err := json.Unmarshal(call(http.MethodPost, "/api/v1/brewfiles", body, http.StatusCreated), &created); err != nil {
					t.Fatal(err)
				}
				call(http.MethodPost, "/api/v1/brewfiles/"+created.ID+"/activate", `{"expectedRevision":1}`, http.StatusOK)
				trusted(check(fleet, "fleet", []string{pair.Identity}),
					policy.EffectivePolicyTrustedTap{Identity: pair.Identity, Remote: pair.Remote, Sources: []string{"delivered-brewfile"}, Brewfiles: fromBrewfile})
				return
			case "pin kept under the short name":
				publish(0, `[]`, longAllowed, longOriginal)
				publish(1, `[]`, allowed, "")
				trusted(check(fleet, "fleet", []string{pair.Identity}, longPair), byPolicy(pair.Remote))
				return
			}
			if source, ok := map[string]string{
				"fleet pin after device Brewfile":      `tap "example/tools", "https://other.example/example/tools.git"`,
				"fleet pin after long device Brewfile": `tap "example/homebrew-tools", "https://other.example/example/tools.git"`,
				"long fleet pin after device Brewfile": `tap "example/tools", "https://other.example/example/tools.git"`,
				"unreadable Brewfile remote":           `tap "example/tools", %q(https://other.example/example/tools.git)`,
			}[scenario]; ok {
				publish(0, `[]`, `[]`, "")
				device := f.endpoint()
				body := fmt.Sprintf(`{"name":"Tools","authoritative":false,"source":%q,"targetDeviceId":%q}`, source+"\n", device)
				var created brewfile.Set
				if err := json.Unmarshal(call(http.MethodPost, "/api/v1/brewfiles", body, http.StatusCreated), &created); err != nil {
					t.Fatal(err)
				}
				call(http.MethodPost, "/api/v1/brewfiles/"+created.ID+"/activate", `{"expectedRevision":0}`, http.StatusOK)
				taps, fleetAllowed, fleetTerms, fleetPair := []string{pair.Identity}, allowed, original, pair
				if scenario == "long fleet pin after device Brewfile" {
					fleetAllowed, fleetTerms, fleetPair = longAllowed, longOriginal, longPair
				}
				reason := "remote-unreadable"
				if scenario != "unreadable Brewfile remote" {
					reason = "remote-conflict"
					trusted(check(device, "device", taps), policy.EffectivePolicyTrustedTap{Identity: pair.Identity, Remote: "https://other.example/example/tools.git", Sources: []string{"delivered-brewfile"}, Brewfiles: fromBrewfile})
					publish(1, `[]`, fleetAllowed, fleetTerms)
					trusted(check(fleet, "fleet", taps, fleetPair), byPolicy(pair.Remote))
				}
				if got := check(device, "device", taps); len(got.Taps) != 0 || !slices.Equal(got.Refused, []policy.EffectivePolicyRefusedTap{{Identity: pair.Identity, Reason: reason}}) {
					t.Fatalf("trusted a disputed or unreadable remote: %+v, want refusal %s", got, reason)
				}
				return
			}
			publish(0, `[]`, allowed, original)
			ownerTaps := []string{pair.Identity}
			trusted(check(fleet, "fleet", ownerTaps, pair), byPolicy(pair.Remote))
			if scenario == "omitted" {
				publish(1, `["MIT"]`, allowed, "")
				check(fleet, "fleet", ownerTaps, pair)
				publish(2, `["MIT"]`, `[]`, "")
				trusted(check(fleet, "fleet", nil))
				publish(3, `["MIT"]`, allowed, "")
				trusted(check(fleet, "fleet", ownerTaps), byPolicy(defaultRemote))
				return
			}
			device := f.endpoint()
			body := fmt.Sprintf(`{"name":"Tools","authoritative":false,"source":"brew \"wget\"\n","targetDeviceId":%q}`, device)
			expected := 0
			removal := strings.HasSuffix(scenario, "brewfile removal")
			if removal {
				body = `{"name":"Tools","authoritative":false,"source":"tap \"example/tools\"\ntap \"example/only-brewfile\"\n"}`
				if scenario == "long brewfile removal" {
					body = strings.ReplaceAll(body, "example/", "example/homebrew-")
				}
				expected = 1
			}
			var created brewfile.Set
			if err := json.Unmarshal(call(http.MethodPost, "/api/v1/brewfiles", body, http.StatusCreated), &created); err != nil {
				t.Fatal(err)
			}
			path := "/api/v1/brewfiles/" + created.ID
			call(http.MethodPost, path+"/activate", fmt.Sprintf(`{"expectedRevision":%d}`, expected), http.StatusOK)
			if removal {
				trusted(check(fleet, "fleet", []string{"example/only-brewfile", pair.Identity}, pair),
					policy.EffectivePolicyTrustedTap{Identity: "example/only-brewfile", Remote: "https://github.com/example/homebrew-only-brewfile", Sources: []string{"delivered-brewfile"}, Brewfiles: fromBrewfile},
					policy.EffectivePolicyTrustedTap{Identity: pair.Identity, Remote: pair.Remote, Sources: []string{"allowed-policy", "delivered-brewfile"}, Brewfiles: fromBrewfile})
				call(http.MethodPut, path, `{"name":"Tools","authoritative":false,"expectedConfigurationRevision":1,"source":"brew \"wget\"\n"}`, http.StatusOK)
				call(http.MethodPost, path+"/activate", `{"expectedRevision":2}`, http.StatusOK)
				trusted(check(fleet, "fleet", ownerTaps, pair), byPolicy(pair.Remote))
				return
			}
			trusted(check(device, "device", ownerTaps, pair), byPolicy(pair.Remote))
			if scenario == "withdrawn" {
				publish(1, `[]`, allowed, withdrawal)
				trusted(check(fleet, "fleet", ownerTaps), byPolicy(defaultRemote))
			} else {
				const remote = "https://other.example/example/tools.git"
				publish(1, `[]`, allowed, replacement)
				trusted(check(fleet, "fleet", ownerTaps, protocol.TapTrustPairV1{Identity: pair.Identity, Remote: remote}), byPolicy(remote))
			}
			// The device's own policy and the fleet no longer agree on a remote,
			// so the default must not stand in for either.
			if held := check(device, "device", ownerTaps); len(held.Taps) != 0 || !slices.Equal(held.Refused, []policy.EffectivePolicyRefusedTap{{Identity: pair.Identity, Reason: "remote-absent"}}) {
				t.Fatalf("a withheld remote was replaced: %+v", held)
			}
		})
	}
}
