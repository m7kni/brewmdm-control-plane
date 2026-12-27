package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

func TestPolicyTermsAcceptUpgradeSafety(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	credentials := removalBrowserCredentials(f)
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes' WHERE id=$1`, f.owner.ID)
	sessions := auth.NewStore(f.h.ApplicationPool())
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "upgrade-safety-test", Ready: fleetHTTPReady{}, OIDCSessionAuthority: true,
		OwnerWaveTwo: &OwnerWaveTwoRoutesConfig{
			Sessions: sessions, Reads: ownerread.NewService(f.h.ApplicationPool(), 50, 1<<20), Activation: f.policy,
			Compliance: ownerWaveTwoServiceStub{}, ExpectedOrigin: endpointTestOrigin, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20,
		},
		PolicyTerms: &PolicyTermRoutesConfig{
			Sessions: sessions, AgentAuthority: policyTermAgentAuthorityStub{}, Evidence: policyTermEvidenceStub{}, Activation: f.policy,
			Conformance: policyTermConformanceStub{list: func(context.Context, auth.Session) (conformance.Page, error) { return conformance.Page{}, nil }},
			Remediation: ownerOperationServiceStub{}, Ceilings: versionCeilingsStub{}, CeilingAuthoring: f.policy,
			ExpectedOrigin: endpointTestOrigin, ResponseBytes: 1 << 20,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, key, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := endpointSecretOwnerRequest(method, path, body)
		request.Header.Del("Cookie")
		if method == http.MethodGet {
			request.Header.Del("Content-Type")
			request.Header.Del("Idempotency-Key")
			request.Body = http.NoBody
		} else {
			request.Header.Set("Idempotency-Key", key)
		}
		addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	const section = `{"admission":"open","allowed":[],"required":["homebrew/core/hello"],"prohibited":[]}`
	const empty = `{"admission":"open","allowed":[],"required":[],"prohibited":[]}`
	rule := func(offset string) string {
		return `"upgradeSafety":{"quietHours":{"startMinute":60,"endMinute":120,"timeZone":"Europe/London"},"packages":[{"package":{"kind":"formula","identity":"homebrew/core/hello"},"targetVersion":"2.0.0","blockingBehavior":"proceed","blockingProcesses":[],"deadlineOffsetSeconds":` + offset + `}]}`
	}
	const path = "/api/v1/policy/terms/activate"
	const pair = `{"identity":"example/tools","remote":"https://git.example/example/tools.git"}`
	terms := func(revision int, pairs string) string {
		return fmt.Sprintf(`{"expectedRevision":%d,"formulae":%s,"casks":%s,"forbiddenLicences":[],"forbiddenPackages":[],"allowedTaps":["example/tools","homebrew/core"],"tapTrustTerms":%s}`, revision, section, empty, pairs)
	}
	for i, invalid := range []string{
		`null`, `[` + pair + `,` + pair + `]`,
		`[{"identity":"example/other","remote":"https://git.example/example/other.git"}]`,
		`[{"identity":"homebrew/core","remote":"https://git.example/example/tools.git"}]`,
		`[{"identity":"example/tools","remote":"http://git.example/example/tools.git"}]`,
		`[{"identity":"example/tools","remote":"https://git.example/example/tools.git","sources":["delivered-brewfile"]}]`,
	} {
		if response := call(http.MethodPost, path, fmt.Sprintf("invalid-tap-trust-%d", i), terms(0, invalid)); response.Code != http.StatusBadRequest {
			t.Fatalf("invalid tap trust case %d: %d %s", i, response.Code, response.Body.String())
		}
	}
	initial := terms(0, `[`+pair+`]`)
	if response := call(http.MethodPost, path, "ordinary-policy-terms", initial); response.Code != http.StatusOK {
		t.Fatalf("routine policy terms required upgrade proof: %d %s", response.Code, response.Body.String())
	}
	publish := func(revision int, key, extra string, want int) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{"expectedRevision":%d,%s}`, revision, extra)
		response := call(http.MethodPost, path, "upgrade-authoring-"+key, body)
		if response.Code != want {
			t.Fatalf("publish %s = %d %s; want %d", key, response.Code, response.Body.String(), want)
		}
		return response
	}
	refusal := publish(1, "null", rule(`null`), http.StatusForbidden)
	if !strings.Contains(refusal.Body.String(), `"error":"step-up-required"`) {
		t.Fatalf("missing in-session step-up refusal: %s", refusal.Body.String())
	}
	publish(0, "stale-before-proof", rule(`0`), http.StatusConflict)
	publish(1, "invalid-before-proof", rule(`-1`), http.StatusBadRequest)
	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, f.owner.ID)
	for i, offset := range []string{"null", "0", fmt.Sprint(upgradesafety.MaximumUpgradeDeadlineHorizonSeconds)} {
		publish(i+1, offset, rule(offset), http.StatusOK)
		response := call(http.MethodGet, "/api/v1/policy", "", "")
		var body ownerread.PolicyResponse
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Policy.UpgradeSafety == nil || len(body.Policy.UpgradeSafety.Packages) != 1 || body.Policy.Revision != uint64(i+2) { // #nosec G115 -- i is bounded by the fixture's offset list.
			t.Fatalf("readback = %d %s", response.Code, response.Body.String())
		}
		readRule := body.Policy.UpgradeSafety.Packages[0]
		readOffset, err := json.Marshal(readRule.DeadlineOffsetSeconds)
		if err != nil || string(readOffset) != offset || readRule.TargetVersion != "2.0.0" || readRule.Package.Identity != "homebrew/core/hello" || strings.Contains(response.Body.String(), "upgradeRequirementId") || strings.Contains(response.Body.String(), "deadlineAt") {
			t.Fatalf("unexpected authored readback = %s", response.Body.String())
		}
	}
	invalid := []string{
		rule(fmt.Sprint(upgradesafety.MaximumUpgradeDeadlineHorizonSeconds + 1)), rule(`0.1`), rule(`-1`), rule(`"0"`),
		rule(`0,"deadlineAt":0`), rule(`0,"upgradeRequirementId":"00000000-0000-4000-8000-000000000000"`), rule(`0,"deadlineOffsetSeconds":1`),
		rule(`0`) + "," + rule(`null`), strings.Replace(rule(`0`), `,"deadlineOffsetSeconds":0`, "", 1),
	}
	for i, bad := range invalid {
		publish(4, fmt.Sprintf("bad-%d", i), bad, http.StatusBadRequest)
	}
	publish(4, "not-required", strings.Replace(rule(`0`), "homebrew/core/hello", "homebrew/core/tree", 1), http.StatusBadRequest)
	publish(4, "mixed-terms", rule(`0`)+`,"allowedTaps":[]`, http.StatusBadRequest)
	publish(1, "null", rule(`null`), http.StatusOK) // replay after step-up, no second publication
	exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, f.owner.UserID)
	exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes' WHERE id=$1`, f.owner.ID)
	refusal = publish(4, "admin", rule(`0`), http.StatusForbidden)
	if !strings.Contains(refusal.Body.String(), "step-up-required") {
		t.Fatalf("an Admin was not offered step-up: %s", refusal.Body.String())
	}
	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, f.owner.ID)
	read := call(http.MethodGet, "/api/v1/policy", "", "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), "upgradeSafety") {
		t.Fatalf("Admin policy read omitted the upgrade editor's settings: %d %s", read.Code, read.Body.String())
	}
	if want := `"tapTrustTerms":[{"identity":"example/tools","remote":"https://git.example/example/tools.git"}]`; !strings.Contains(read.Body.String(), want) {
		t.Fatalf("policy read did not return the explicit tap remote: %s", read.Body.String())
	}
	var initialPayload, finalPayload []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT original.canonical_payload, latest.canonical_payload FROM policy_baselines original, policy_baselines latest WHERE original.revision=1 AND latest.revision=4`).Scan(&initialPayload, &finalPayload); err != nil || !bytes.Equal(initialPayload, finalPayload) {
		t.Fatalf("upgrade-only save changed other policy terms: %v", err)
	}
	var revisions []int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT array_agg(baseline_revision ORDER BY baseline_revision) FROM policy_tap_trust_terms WHERE tap_identity='example/tools' AND git_remote_url='https://git.example/example/tools.git'`).Scan(&revisions); err != nil || !slices.Equal(revisions, []int64{1, 2, 3, 4}) {
		t.Fatalf("explicit policy remote not retained across safety-only publications: revisions=%v err=%v", revisions, err)
	}
	deviceID := f.endpoint()
	checkTerms := func(want string) {
		t.Helper()
		explanation, err := f.policy.Explain(f.ctx, deviceID)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		for _, entry := range explanation.Entries {
			if strings.HasPrefix(entry.Path, "tapTrustTerms[") {
				if len(entry.Source.Brewfiles) != 0 || entry.Source.PolicyRevision != explanation.BaselineRevision {
					t.Fatalf("incorrect policy provenance: %+v", entry.Source)
				}
				got += string(entry.Value)
			}
		}
		if got != want {
			t.Fatalf("policy tap remotes = %q, want %q", got, want)
		}
	}
	checkTerms(pair)
	var revision, operations, anchors int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT current_baseline_revision,(SELECT count(*) FROM operations),(SELECT count(*) FROM policy_upgrade_requirements) FROM policy_state`).Scan(&revision, &operations, &anchors); err != nil || revision != 4 || operations != 0 || anchors != 0 {
		t.Fatalf("authoring produced revision=%d operations=%d anchors=%d err=%v", revision, operations, anchors, err)
	}
	exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.owner.UserID)
	refusal = publish(4, "operator", rule(`0`), http.StatusForbidden)
	if strings.Contains(refusal.Body.String(), "step-up-required") {
		t.Fatalf("an Operator was offered step-up: %s", refusal.Body.String())
	}
	if read := call(http.MethodGet, "/api/v1/policy", "", ""); read.Code != http.StatusOK || strings.Contains(read.Body.String(), "upgradeSafety") {
		t.Fatalf("ordinary policy read exposed the editor settings: %d %s", read.Code, read.Body.String())
	}
	// A freshly confirmed Admin can publish the next revision.
	exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, f.owner.UserID)
	if response := call(http.MethodPost, path, "clear-policy-tap-terms", terms(4, `[]`)); response.Code != http.StatusOK {
		t.Fatalf("clear policy remotes: %d %s", response.Code, response.Body.String())
	}
	checkTerms("")
}
