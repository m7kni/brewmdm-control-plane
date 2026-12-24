package endpoint_test

import (
	"crypto/sha256"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	trustedTap       = "example/tools"
	defaultTapRemote = "https://github.com/example/homebrew-tools"
	movedTapRemote   = "https://git.example/example/tools.git"
	laterTapRemote   = "https://later.example/example/tools.git"
)

// What the console says about trusted taps, checked in every state that a
// publication, a sign-in, a fetch and a report can leave a Mac in.
func TestReaderPairTapTrustStates(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "tap-states")
}

// A Brewfile for one device moves no revision of that device until its Mac
// fetches, so the console still holds the Mac's report on the set before it.
func TestReaderPairOldTapReport(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "tap-old-report")
}

type tapTrustConsole struct {
	*projectionMac
	policies  *policy.Service
	published uint64
}

func mountTapTrustConsole(t *testing.T, m *projectionMac) *tapTrustConsole {
	t.Helper()
	policies, _ := mountProjectionAgent(t, m)
	if err := httpapi.MountTapTrustReportRoutes(m.router, httpapi.TapTrustReportRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(m.f.harness.ApplicationPool()), Service: policies}); err != nil {
		t.Fatal(err)
	}
	return &tapTrustConsole{projectionMac: m, policies: policies}
}

// publish gives the fleet one trusted tap at a remote.
func (c *tapTrustConsole) publish(t *testing.T, remote string) {
	t.Helper()
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInputWithTerms(open, open, &[]string{}, &[]protocol.EffectivePolicyBundleV2PackageReference{}, &[]string{trustedTap})
	if err == nil && remote != defaultTapRemote {
		input, err = input.WithTapTrustTerms([]protocol.TapTrustPairV1{{Identity: trustedTap, Remote: remote}})
	}
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte{'f', byte(c.published)}) // #nosec G115 -- a small fixture revision.
	request, err := policy.NewActivationRequest(c.f.session.UserID, c.f.session.ID, c.published, digest[:], digest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := c.policies.Activate(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	c.published = receipt.Revision
}

func (c *tapTrustConsole) fetchAndReport(t *testing.T, token string) {
	t.Helper()
	bundle, standing := c.combined(t, token)
	c.report(t, token, tapReport(t, bundle, standing, protocol.TapTrustApplicationReportV2StateVerified, standing.RepairRows()), http.StatusOK, "committed")
}

func (c *tapTrustConsole) explain(t *testing.T) policy.EffectivePolicyTapTrust {
	t.Helper()
	explained, err := c.policies.Explain(t.Context(), c.device.String())
	if err != nil {
		t.Fatal(err)
	}
	return explained.TapTrust
}

// shows checks one state. It goes on after a failure, so one run names every
// state that is wrong.
func (c *tapTrustConsole) shows(t *testing.T, state, remote string, supported, delivered, reported bool) {
	t.Helper()
	got := c.explain(t)
	if len(got.Taps) != 1 || got.Taps[0].Identity != trustedTap || got.Taps[0].Remote != remote {
		t.Fatalf("%s: taps %+v, want %s at %s", state, got.Taps, trustedTap, remote)
	}
	if got.Supported != supported || got.Delivered != delivered || (got.Report != nil) != reported {
		t.Errorf("%s: console says supported %t, delivered %t, reported %t; want %t, %t, %t", state, got.Supported, got.Delivered, got.Report != nil, supported, delivered, reported)
	}
	if got.Report != nil && (got.Report.AppliedTaps == nil || len(*got.Report.AppliedTaps) != 1 || (*got.Report.AppliedTaps)[0] != trustedTap) {
		t.Errorf("%s: report %+v does not name the trusted tap", state, got.Report)
	}
}

func proveOldTapReport(t *testing.T, m *projectionMac) {
	t.Helper()
	c := mountTapTrustConsole(t, m)
	c.publish(t, defaultTapRemote)
	token := c.session(t, "tap-old-report", combinedCandidateSchema, combinedReaders)
	c.fetchAndReport(t, token)
	c.shows(t, "reported", defaultTapRemote, true, true, true)

	pool, device := c.f.harness.ApplicationPool(), c.device.String()
	brewfiles := brewfile.NewService(pool, c.policies, audit.NewPostgresAppender())
	created, err := brewfiles.Create(t.Context(), c.f.session, brewfile.CreateInput{Name: "Tools", Source: "tap \"" + trustedTap + "\", \"" + movedTapRemote + "\"\n", TargetDeviceID: &device})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := brewfiles.Activate(t.Context(), c.f.session, brewfile.ActivateInput{ID: created.ID, IdempotencyDigest: fixedDigest(41), RequestFingerprint: fixedDigest(42)}); err != nil {
		t.Fatal(err)
	}
	var current bool
	if err := pool.QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM tap_reader_reports r
		JOIN policy_device_heads h ON h.device_id=r.device_id AND h.highest_effective_revision=r.effective_revision WHERE r.device_id=$1)`, c.device).Scan(&current); err != nil || !current {
		t.Fatalf("the Mac's newest revision holds no report, so this test proves nothing: %v", err)
	}
	got := c.explain(t)
	if len(got.Taps) != 1 || got.Taps[0].Remote != movedTapRemote {
		t.Fatalf("taps %+v, want %s at %s", got.Taps, trustedTap, movedTapRemote)
	}
	if got.Report != nil {
		t.Fatalf("the console shows the Mac's report on %s beside %s", defaultTapRemote, movedTapRemote)
	}
	c.shows(t, "device Brewfile published", movedTapRemote, true, false, false)
	c.fetchAndReport(t, token)
	c.shows(t, "device Brewfile reported", movedTapRemote, true, true, true)
}

func proveTapTrustStates(t *testing.T, m *projectionMac) {
	t.Helper()
	c := mountTapTrustConsole(t, m)
	c.publish(t, defaultTapRemote)
	c.shows(t, "enrolled, never signed in", defaultTapRemote, false, false, false)
	token := c.session(t, "tap-states", combinedCandidateSchema, combinedReaders)
	c.shows(t, "signed in, nothing fetched", defaultTapRemote, true, false, false)
	c.combined(t, token)
	c.shows(t, "fetched, no report", defaultTapRemote, true, true, false)
	c.fetchAndReport(t, token)
	c.shows(t, "reported", defaultTapRemote, true, true, true)

	// The same set again. The Mac's trust and its report on it still stand.
	c.publish(t, defaultTapRemote)
	c.shows(t, "same set published again", defaultTapRemote, true, true, true)
	c.combined(t, token)
	c.shows(t, "same set fetched again, no report on that policy", defaultTapRemote, true, true, false)
	c.fetchAndReport(t, token)
	c.shows(t, "same set reported again", defaultTapRemote, true, true, true)

	c.publish(t, movedTapRemote)
	c.shows(t, "changed set published", movedTapRemote, true, false, false)
	c.combined(t, token)
	c.shows(t, "changed set fetched, no report", movedTapRemote, true, true, false)
	c.fetchAndReport(t, token)
	c.shows(t, "changed set reported", movedTapRemote, true, true, true)

	// An agent that signs in without tap trust gets none, whatever it had before.
	ordinary := c.session(t, "tap-states-ordinary", deviceauthv2.ReaderCapabilityCandidateSchemaIDV5, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1, protocol.VisibilityCapabilityV1})
	c.shows(t, "older agent signed in", movedTapRemote, false, false, false)
	c.fetch(t, ordinary, http.StatusOK)
	c.shows(t, "older agent fetched", movedTapRemote, false, false, false)
	c.publish(t, movedTapRemote)
	c.shows(t, "set published to an older agent", movedTapRemote, false, false, false)
	c.fetch(t, ordinary, http.StatusOK)
	token = c.session(t, "tap-states-current", combinedCandidateSchema, combinedReaders)
	c.shows(t, "current agent signed in after an older one fetched", movedTapRemote, true, false, false)
	c.fetchAndReport(t, token)
	c.shows(t, "current agent reported again", movedTapRemote, true, true, true)

	// Retention removes the sign-ins of a Mac that stays away. The policy it last
	// fetched then says what its agent can do.
	for _, statement := range []string{
		`DELETE FROM device_authority_receipts r USING device_sessions s JOIN device_authentication_challenges c ON c.id=s.authentication_challenge_id
			WHERE r.session_id=s.id AND s.device_id=$1 AND c.purpose='device-session'`,
		`DELETE FROM device_sessions s USING device_authentication_challenges c WHERE c.id=s.authentication_challenge_id AND s.device_id=$1 AND c.purpose='device-session'`,
	} {
		if tag, err := c.f.harness.MigrationPool().Exec(t.Context(), statement, c.device); err != nil || tag.RowsAffected() == 0 {
			t.Fatalf("remove old sign-ins: %v, %v", tag, err)
		}
	}
	c.shows(t, "away until its sign-ins were removed", movedTapRemote, true, true, true)
	c.publish(t, laterTapRemote)
	c.shows(t, "changed set published while away", laterTapRemote, true, false, false)
}
