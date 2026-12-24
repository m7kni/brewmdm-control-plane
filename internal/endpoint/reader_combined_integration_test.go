package endpoint_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// The reader that carries scripts, tap trust and group locks together. The
// literals are the wire contract, so a wrong constant cannot hide here.
const combinedCandidateSchema = "urn:brewmdm:protocol:reader-capability-candidate:v10"

var combinedReaders = []string{
	"local-homebrew-writes-reader/v1", "managed-scripts-reader/v3", "managed-tap-trust-reader/v3", "upgrade-safety-reader/v1",
	"version-ceilings-enforcement/v1", "version-locking-projection-reader/v1", "version-locking-visibility/v1",
}

// A Mac without a confirmed pair gets a named refusal for the combined reader,
// so its agent can ask again with a reader that needs no pair.
func TestReaderPairRefusesCombinedReader(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "combined-refusal")
}

func proveCombinedRefusal(t *testing.T, m *projectionMac) func() {
	t.Helper()
	mountProjectionAgent(t, m)
	return func() {
		t.Helper()
		requireCombinedRefusal(t, m)
	}
}

func requireCombinedRefusal(t *testing.T, m *projectionMac) {
	t.Helper()
	response := m.send(http.MethodPost, "/agent/v1/authentication/challenges", "", "", m.candidate(t, combinedCandidateSchema, combinedReaders))
	var refusal struct{ Error string }
	if err := json.Unmarshal(response.Body.Bytes(), &refusal); err != nil || response.Code != http.StatusConflict || refusal.Error != "reader-pair-required" {
		t.Fatalf("unpaired combined reader = %d %q, want 409 reader-pair-required", response.Code, refusal.Error)
	}
}

// One confirmed Mac gets its group lock and its trusted taps in one signed
// policy, reports what it trusts, and loses all of it with the pairing.
func TestReaderPairCombinedReader(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "combined")
}

// combined fetches twice and authenticates the bytes as an agent would.
func (m *projectionMac) combined(t *testing.T, token string) (protocol.EffectivePolicyBundleV12, protocol.AuthenticatedStandingPolicyV12) {
	t.Helper()
	raw := m.fetch(t, token, http.StatusOK)
	if !bytes.Equal(raw, m.fetch(t, token, http.StatusOK)) {
		t.Fatal("an unchanged policy was signed again")
	}
	if !bytes.Contains(raw, []byte(`"tapTrust":[`)) {
		t.Fatal("the policy does not state its tap trust")
	}
	standing, err := protocol.AuthenticateStandingPolicyV12(raw, combinedReaders, m.policyTrust(t))
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := protocol.DecodeEffectivePolicyTransportV12(raw, combinedReaders)
	if err != nil {
		t.Fatal(err)
	}
	var issuances int
	if err := m.f.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM policy_reader_issuances WHERE device_id=$1 AND effective_revision=$2 AND tier='combined' AND projection=$3 AND enrolment_id=$4 AND authentication_generation=$5`,
		m.device, bundle.EffectiveRevision, string(bundle.Payload.VersionLockProjection), m.enrol, m.generation).Scan(&issuances); err != nil || issuances != 1 {
		t.Fatalf("revision %d has %d issuances, want 1: %v", bundle.EffectiveRevision, issuances, err)
	}
	return bundle, standing
}

// tapReport says which signed rows the Mac trusts, observed as the policy was issued.
func tapReport(t *testing.T, bundle protocol.EffectivePolicyBundleV12, standing protocol.AuthenticatedStandingPolicyV12, state string, rows []protocol.TapTrustRepairRowV2) []byte {
	t.Helper()
	raw, err := protocol.EncodeTapTrustApplicationReportV2(protocol.TapTrustApplicationReportV2{
		SchemaID: protocol.TapTrustApplicationReportV2SchemaID, ProtocolVersion: protocol.TapTrustApplicationReportV2ProtocolVersion,
		InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, PolicyIdentity: standing.Identity(),
		ObservedAt: bundle.IssuedAt, State: state, AppliedTaps: rows,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (m *projectionMac) report(t *testing.T, token string, raw []byte, code int, status string) {
	t.Helper()
	response := m.send(http.MethodPost, "/agent/v1/tap-trust-application-reports", token, "", raw)
	var body struct{ Status string }
	if response.Code != code || (status != "" && (json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Status != status)) {
		t.Fatalf("tap trust report = %d %q, want %d %q", response.Code, body.Status, code, status)
	}
}

func proveCombinedReader(t *testing.T, m *projectionMac) func() {
	t.Helper()
	ctx, pool := t.Context(), m.f.harness.ApplicationPool()
	policies, locks := mountProjectionAgent(t, m)
	if err := httpapi.MountTapTrustReportRoutes(m.router, httpapi.TapTrustReportRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(pool), Service: policies}); err != nil {
		t.Fatal(err)
	}
	activate := func(expected uint64, taps ...string) {
		t.Helper()
		open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
		allowed := append([]string{}, taps...)
		input, err := policy.NewAuthoringInputWithTerms(open, open, &[]string{}, &[]protocol.EffectivePolicyBundleV2PackageReference{}, &allowed)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte{'c', byte(expected)}) // #nosec G115 -- a small fixture revision.
		request, err := policy.NewActivationRequest(m.f.session.UserID, m.f.session.ID, expected, digest[:], digest[:], input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := policies.Activate(ctx, request); err != nil {
			t.Fatal(err)
		}
	}
	group, _, manifests := seedProjectionGroups(t, m, locks)
	activate(0, "example/tools")
	token := m.session(t, "combined", combinedCandidateSchema, combinedReaders)

	first, original := m.combined(t, token)
	want := protocol.TapTrustEntryV1{Identity: "example/tools", Remote: "https://github.com/example/homebrew-tools"}
	if len(first.Payload.TapTrust) != 1 || first.Payload.TapTrust[0].Identity != want.Identity || first.Payload.TapTrust[0].Remote != want.Remote ||
		len(first.Payload.TapTrust[0].Sources) != 1 || first.Payload.TapTrust[0].Sources[0] != protocol.TapTrustV1SourceAllowedPolicy {
		t.Fatalf("tap trust = %+v, want %+v from policy", first.Payload.TapTrust, want)
	}
	if first.Payload.VersionLockProjection != protocol.VersionLockProjectionNoneV10 || first.Payload.ManagedScripts != nil {
		t.Fatal("a Mac with no lock and no script readiness was sent one")
	}

	if change, err := locks.SetGroupLock(ctx, m.f.session, group.String(), &manifests[0].Digest, 0); err != nil || !change.Changed {
		t.Fatalf("group lock = %+v, %v", change, err)
	}
	locked, standing := m.combined(t, token)
	if locked.EffectiveRevision <= first.EffectiveRevision || len(locked.Payload.TapTrust) != 1 {
		t.Fatal("the lock did not take a new revision, or dropped the tap")
	}
	trust := m.policyTrust(t)
	if err := protocol.VerifyVersionLockAssignmentReceiptBindingV12(standing, trust.InstanceID, trust.DeviceID, locked.EffectiveRevision, manifests[0].Digest, manifests[0].Manifest.Snapshot.ID); err != nil {
		t.Fatalf("assignment does not name the group's manifest: %v", err)
	}
	receipt := m.receipt(t, protocol.EffectivePolicyBundleV10{InstanceID: locked.InstanceID, DeviceID: locked.DeviceID, EffectiveRevision: locked.EffectiveRevision,
		Payload: protocol.EffectivePolicyPayloadV10{VersionLockAssignment: locked.Payload.VersionLockAssignment}})
	m.acknowledge(t, token, receipt, http.StatusOK, "committed")

	rows := standing.RepairRows()
	verified := tapReport(t, locked, standing, protocol.TapTrustApplicationReportV2StateVerified, rows)
	wrongRemote := []protocol.TapTrustRepairRowV2{{RepairKey: rows[0].RepairKey, Remote: "https://github.com/example/homebrew-other"}}
	m.report(t, token, tapReport(t, locked, standing, protocol.TapTrustApplicationReportV2StateVerified, wrongRemote), http.StatusBadRequest, "")
	m.report(t, token, verified, http.StatusOK, "committed")
	m.report(t, token, verified, http.StatusOK, "replayed")
	m.report(t, token, tapReport(t, locked, standing, protocol.TapTrustApplicationReportV2StateUnavailable, nil), http.StatusConflict, "")
	explained, err := policies.Explain(ctx, m.device.String())
	if err != nil {
		t.Fatal(err)
	}
	if !explained.TapTrust.Supported || !explained.TapTrust.Delivered || explained.TapTrust.Report == nil || explained.TapTrust.Report.AppliedTaps == nil ||
		len(*explained.TapTrust.Report.AppliedTaps) != 1 || (*explained.TapTrust.Report.AppliedTaps)[0] != want.Identity {
		t.Fatalf("console trust = %+v", explained.TapTrust)
	}

	// Another reader on the same Mac is never told about trust and cannot report it.
	ordinary := m.session(t, "ordinary-beside", deviceauthv2.ReaderCapabilityCandidateSchemaIDV5, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1, protocol.VisibilityCapabilityV1})
	if bytes.Contains(m.fetch(t, ordinary, http.StatusOK), []byte("tapTrust")) {
		t.Fatal("ordinary policy carried tap trust")
	}
	m.report(t, ordinary, verified, http.StatusUnauthorized, "")

	// Removing the tap signs an empty set, which is what withdraws it.
	activate(1)
	withdrawn, _ := m.combined(t, token)
	if withdrawn.EffectiveRevision <= locked.EffectiveRevision || withdrawn.Payload.TapTrust == nil || len(withdrawn.Payload.TapTrust) != 0 {
		t.Fatalf("withdrawn trust = %+v", withdrawn.Payload.TapTrust)
	}
	if withdrawn.Payload.VersionLockAssignment == nil {
		t.Fatal("withdrawing a tap dropped the group lock")
	}
	// A repeat of a stored report is answered; new evidence for an old policy is not.
	m.report(t, token, verified, http.StatusOK, "replayed")
	m.report(t, token, tapReport(t, first, original, protocol.TapTrustApplicationReportV2StateUnavailable, nil), http.StatusConflict, "")

	return func() {
		t.Helper()
		m.fetch(t, token, http.StatusUnauthorized)
		m.report(t, token, verified, http.StatusUnauthorized, "")
		m.acknowledge(t, token, receipt, http.StatusUnauthorized, "")
		requireCombinedRefusal(t, m)
	}
}
