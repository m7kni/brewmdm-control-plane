package pkgcatalogue_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	ack "github.com/m7kni/brewmdm-protocol/go/policyapplicationacknowledgement"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// setupDeliveryTranscriptPath holds the server half of the paired Go and Mac
// fixture for #2560: the exact public bytes a mounted Go fetch served before
// and after an MDM re-enrolment, in the macOS agent's paired input format.
// The macOS agent replays it through its real verifier and reporter.
const setupDeliveryTranscriptPath = "testdata/policy-redelivery-pair/go-delivery.json"

// setupMacAcknowledgementsPath holds the exact POST vector emitted by the
// macOS agent from go-delivery.json for the control plane to replay.
const setupMacAcknowledgementsPath = "testdata/policy-redelivery-pair/mac-acknowledgements.json"

// Set this variable to 1 to regenerate the committed transcript, then re-pair
// the macOS agent's copy.
const setupDeliveryTranscriptExport = "BREWMDM_TEST_POLICY_DELIVERY_EXPORT"

type setupMacAcknowledgement struct {
	DeliveryID string `json:"deliveryId"`
	Body       []byte `json:"body"`
}

type verifiedSetupMacPair struct {
	transcript       setupDeliveryTranscript
	posts            []setupMacAcknowledgement
	secondAckID      uuid.UUID
	secondOccurredAt time.Time
}

type setupDeliveryTranscript struct {
	Bootstrap         []byte                 `json:"bootstrap"`
	Policy            []byte                 `json:"policy"`
	EffectiveRevision uint64                 `json:"effectiveRevision"`
	FirstDeliveryID   string                 `json:"firstDeliveryId"`
	CurrentDeliveryID string                 `json:"currentDeliveryId"`
	Authority         setupDeliveryAuthority `json:"authority"`
}

type setupDeliveryAuthority struct {
	InstanceID                 string `json:"instanceId"`
	DeviceID                   string `json:"deviceId"`
	ActiveDeviceKeyFingerprint string `json:"activeDeviceKeyFingerprint"`
	DeviceAuthorityVersion     uint64 `json:"deviceAuthorityVersion"`
	CanonicalOrigin            string `json:"canonicalOrigin"`
	ExpectedPolicyKeyEpoch     uint64 `json:"expectedPolicyKeyEpoch"`
	PolicyRootFingerprint      string `json:"policyRootFingerprint"`
}

func TestCommittedSetupDeliveryTranscriptVerifies(t *testing.T) {
	if _, err := loadVerifiedSetupMacPair(); err != nil {
		t.Fatalf("committed paired transcript and Mac vector: %v", err)
	}
}

func loadSetupMacAcknowledgements() ([]setupMacAcknowledgement, error) {
	var posts []setupMacAcknowledgement
	raw, err := os.ReadFile(setupMacAcknowledgementsPath)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&posts); err != nil {
		return nil, err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("trailing data after the Mac acknowledgement vector")
	}
	return posts, nil
}

func loadVerifiedSetupMacPair() (verifiedSetupMacPair, error) {
	transcript, err := loadSetupDeliveryTranscript()
	if err != nil {
		return verifiedSetupMacPair{}, fmt.Errorf("transcript: %w", err)
	}
	if _, _, err := transcript.verified(); err != nil {
		return verifiedSetupMacPair{}, fmt.Errorf("transcript: %w", err)
	}
	posts, err := loadSetupMacAcknowledgements()
	if err != nil {
		return verifiedSetupMacPair{}, fmt.Errorf("mac vector: %w", err)
	}
	if len(posts) != 2 {
		return verifiedSetupMacPair{}, fmt.Errorf("mac vector has %d posts, want 2", len(posts))
	}
	if posts[0].DeliveryID != transcript.FirstDeliveryID || posts[1].DeliveryID != transcript.CurrentDeliveryID {
		return verifiedSetupMacPair{}, errors.New("mac vector delivery IDs do not match the committed transcript")
	}
	var ackIDs [2]uuid.UUID
	var occurred [2]time.Time
	for i, post := range posts {
		report, err := ack.DecodeV1(post.Body)
		if err != nil {
			return verifiedSetupMacPair{}, fmt.Errorf("mac vector[%d]: %w", i, err)
		}
		if report.EffectiveRevision != transcript.EffectiveRevision || report.Outcome != ack.OutcomeV1Applied {
			return verifiedSetupMacPair{}, fmt.Errorf("mac vector[%d] has revision=%d outcome=%q, want revision=%d outcome=%q",
				i, report.EffectiveRevision, report.Outcome, transcript.EffectiveRevision, ack.OutcomeV1Applied)
		}
		id, err := uuid.Parse(report.AcknowledgementID)
		if err != nil || id == uuid.Nil || id.String() != report.AcknowledgementID {
			return verifiedSetupMacPair{}, fmt.Errorf("mac vector[%d] acknowledgement ID must be a canonical non-nil UUID", i)
		}
		at, err := time.Parse(time.RFC3339, report.OccurredAt)
		if err != nil {
			return verifiedSetupMacPair{}, fmt.Errorf("mac vector[%d] occurredAt: %w", i, err)
		}
		ackIDs[i], occurred[i] = id, at
	}
	if ackIDs[0] == ackIDs[1] {
		return verifiedSetupMacPair{}, errors.New("mac vector reused the same acknowledgement ID across deliveries")
	}
	return verifiedSetupMacPair{
		transcript:       transcript,
		posts:            posts,
		secondAckID:      ackIDs[1],
		secondOccurredAt: occurred[1],
	}, nil
}

func loadSetupDeliveryTranscript() (setupDeliveryTranscript, error) {
	var transcript setupDeliveryTranscript
	raw, err := os.ReadFile(setupDeliveryTranscriptPath)
	if err != nil {
		return transcript, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&transcript); err != nil {
		return transcript, err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return transcript, errors.New("trailing data after the transcript")
	}
	return transcript, nil
}

// verified checks what the Mac checks before it reports, using only public
// material: the self-signed bootstrap names exactly the stated authority, and
// the policy root signs the effective document for that device and revision.
func (transcript setupDeliveryTranscript) verified() (protocol.PolicyTrustBootstrapV2, protocol.EffectivePolicyBundleV2, error) {
	trust, err := protocol.DecodePolicyTrustBootstrapTransportV2(transcript.Bootstrap)
	if err != nil {
		return trust, protocol.EffectivePolicyBundleV2{}, fmt.Errorf("bootstrap: %w", err)
	}
	if ok, err := protocol.VerifyPolicyTrustBootstrapSignatureV2(trust); err != nil || !ok {
		return trust, protocol.EffectivePolicyBundleV2{}, errors.New("bootstrap self-signature does not verify")
	}
	authority := transcript.Authority
	if (setupDeliveryAuthority{trust.InstanceID, trust.DeviceID, trust.DeviceKeyFingerprint, trust.DeviceAuthorityVersion,
		trust.CanonicalOrigin, trust.PolicyKeyEpoch, trust.PolicyRootFingerprint}) != authority {
		return trust, protocol.EffectivePolicyBundleV2{}, errors.New("bootstrap does not name the stated authority")
	}
	bundle, err := protocol.DecodeEffectivePolicyTransportV2(transcript.Policy)
	if err != nil {
		return trust, bundle, fmt.Errorf("policy: %w", err)
	}
	if bundle.InstanceID != authority.InstanceID || bundle.DeviceID != authority.DeviceID ||
		bundle.SigningKeyEpoch != authority.ExpectedPolicyKeyEpoch || bundle.EffectiveRevision != transcript.EffectiveRevision ||
		len(bundle.Signatures) != 1 || bundle.Signatures[0].Epoch != authority.ExpectedPolicyKeyEpoch {
		return trust, bundle, errors.New("policy does not match the bootstrap authority and stated revision")
	}
	envelope := protocol.EffectivePolicySignedEnvelopeV2{InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID,
		BaselineRevision: bundle.BaselineRevision, EffectiveRevision: bundle.EffectiveRevision, SigningKeyEpoch: bundle.SigningKeyEpoch,
		IssuedAt: bundle.IssuedAt, CanonicalPayloadSHA256: bundle.CanonicalPayloadSHA256, CanonicalPayloadLength: bundle.CanonicalPayloadLength}
	if ok, err := protocol.VerifyEffectivePolicySignatureV2(trust.PolicyRootPublicKey, bundle.Signatures[0].Signature, envelope); err != nil || !ok {
		return trust, bundle, errors.New("policy signature does not verify under the bootstrap root")
	}
	for _, id := range []string{transcript.FirstDeliveryID, transcript.CurrentDeliveryID} {
		parsed, err := uuid.Parse(id)
		if err != nil || parsed == uuid.Nil || parsed.Version() != 4 || parsed.String() != id {
			return trust, bundle, errors.New("delivery IDs must be canonical random v4 UUIDs")
		}
	}
	if transcript.FirstDeliveryID == transcript.CurrentDeliveryID {
		return trust, bundle, errors.New("re-enrolment did not change the delivery ID")
	}
	return trust, bundle, nil
}

// setupBootstrap seeds only the synthetic enrolment entitlement, then uses the
// unchanged mounted bootstrap route to obtain the public trust document.
func setupBootstrap(t *testing.T, f setupEvidenceFixture, router http.Handler, bearer string, epoch uint64) []byte {
	t.Helper()
	f.exec(t, `INSERT INTO policy_bootstrap_entitlements(device_id,key_id,enrollment_session_id,key_fingerprint,device_authority_version,expected_policy_key_epoch,canonical_origin,created_at)
		SELECT s.device_id,s.key_id,s.id,k.key_fingerprint,e.authority_version,$2,$3,now() FROM device_sessions s
		JOIN device_keys k ON s.device_id=k.device_id AND s.key_id=k.id JOIN managed_endpoints e ON s.device_id=e.id WHERE s.token_digest=$1`, f.token, epoch, setupPolicyOrigin)
	request := httptest.NewRequestWithContext(f.ctx, http.MethodPost, setupPolicyOrigin+"/agent/v1/policy/trust-bootstrap", nil)
	request.Header.Set("Authorization", "Bearer "+bearer)
	reply := httptest.NewRecorder()
	router.ServeHTTP(reply, request)
	if reply.Code != http.StatusOK || len(reply.Header().Values(setupDeliveryHeader)) != 0 {
		t.Fatalf("fixture bootstrap did not return public trust without delivery metadata: %d", reply.Code)
	}
	return reply.Body.Bytes()
}

// pinSetupDeliveryTranscript builds the transcript from this run's mounted
// responses and an authority read from the database, not from the bootstrap.
// The committed copy must still describe what the server serves: only the
// per-run identities, keys, signatures, issue time and delivery IDs may differ.
func pinSetupDeliveryTranscript(t *testing.T, f setupEvidenceFixture, router http.Handler, bearer string, first, second *httptest.ResponseRecorder, allowExport bool) {
	t.Helper()
	bundle, err := protocol.DecodeEffectivePolicyTransportV2(first.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := setupBootstrap(t, f, router, bearer, bundle.SigningKeyEpoch)
	live := setupDeliveryTranscript{Bootstrap: bootstrap, Policy: second.Body.Bytes(), EffectiveRevision: bundle.EffectiveRevision,
		FirstDeliveryID: setupDeliveryID(t, first), CurrentDeliveryID: setupDeliveryID(t, second)}
	var fingerprint, root []byte
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT i.instance_id::text, b.key_fingerprint, b.device_authority_version,
		b.canonical_origin, b.expected_policy_key_epoch, r.public_key_fingerprint FROM policy_bootstrap_entitlements b
		JOIN policy_signing_roots r ON r.epoch=b.expected_policy_key_epoch AND r.state='active'
		CROSS JOIN brewmdm_instance_identity i WHERE b.device_id=$1`, f.endpointID).Scan(&live.Authority.InstanceID, &fingerprint,
		&live.Authority.DeviceAuthorityVersion, &live.Authority.CanonicalOrigin, &live.Authority.ExpectedPolicyKeyEpoch, &root); err != nil {
		t.Fatal(err)
	}
	live.Authority.DeviceID = f.endpointID.String()
	live.Authority.ActiveDeviceKeyFingerprint = base64.RawURLEncoding.EncodeToString(fingerprint)
	live.Authority.PolicyRootFingerprint = base64.RawURLEncoding.EncodeToString(root)
	liveTrust, liveBundle, err := live.verified()
	if err != nil {
		t.Fatalf("this run's mounted responses do not form a paired transcript: %v", err)
	}
	if allowExport && os.Getenv(setupDeliveryTranscriptExport) == "1" {
		encoded, err := json.MarshalIndent(live, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(setupDeliveryTranscriptPath, append(encoded, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := loadSetupDeliveryTranscript()
	if err != nil {
		t.Fatalf("committed paired transcript: %v", err)
	}
	trust, pinned, err := committed.verified()
	if err != nil {
		t.Fatalf("committed paired transcript: %v", err)
	}
	trust.InstanceID, trust.DeviceID, trust.DeviceKeyFingerprint = liveTrust.InstanceID, liveTrust.DeviceID, liveTrust.DeviceKeyFingerprint
	trust.PolicyRootPublicKey, trust.PolicyRootFingerprint, trust.Signature = liveTrust.PolicyRootPublicKey, liveTrust.PolicyRootFingerprint, liveTrust.Signature
	pinned.InstanceID, pinned.DeviceID, pinned.IssuedAt, pinned.Signatures = liveBundle.InstanceID, liveBundle.DeviceID, liveBundle.IssuedAt, liveBundle.Signatures
	if trust != liveTrust || !reflect.DeepEqual(pinned, liveBundle) {
		t.Fatalf("%s no longer matches what the server serves; regenerate it with %s=1 and re-pair the macOS agent's copy",
			setupDeliveryTranscriptPath, setupDeliveryTranscriptExport)
	}
}
