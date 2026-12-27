package policy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// A policy signed before the switch to script work may still carry a script. It
// is authenticated and replaced, never sent again and never an error that would
// leave the Mac without a policy.
func TestStoredAttributePolicyWithAScriptIsReplaced(t *testing.T) {
	t.Parallel()
	storedScriptPolicyIsReplaced(t, []string{"local-homebrew-writes-reader/v1", "managed-scripts-reader/v3", "upgrade-safety-reader/v1", "version-ceilings-enforcement/v1", "version-locking-visibility/v1"})
}

// The policy that also carries tap trust and the group lock keeps the same rule.
func TestStoredCombinedPolicyWithAScriptIsReplaced(t *testing.T) {
	t.Parallel()
	storedScriptPolicyIsReplaced(t, combinedReaders)
}

// noLockTx holds no group lock assignment, which is all that the check of a
// stored combined policy reads.
type noLockTx struct{ pgx.Tx }

func (noLockTx) QueryRow(context.Context, string, ...any) pgx.Row {
	return scriptIssuerRow{err: pgx.ErrNoRows}
}

func storedScriptPolicyIsReplaced(t *testing.T, caps []string) {
	t.Helper()
	const issued = 1_900_000_000
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	reader, err := newReaderProjectionV1(caps)
	if err != nil {
		t.Fatal(err)
	}
	root := sealedSigningRoot{Epoch: 1, PublicKey: public}
	instance, device := uuid.New(), uuid.New()
	baseline := policydb.PolicyBaseline{Revision: 1, SigningEpoch: 1}
	section := protocol.EffectivePolicySectionV2{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	inherited := protocol.EffectivePolicyPayloadV9{Formulae: section, Casks: section}
	terms := combinedTerms{inherited: inherited, group: versionlock.GroupProjection{State: versionlock.GroupNone}, taps: []protocol.TapTrustEntryV1{}}
	at := time.Unix(issued, 0)
	stored := func(revision int64, signed signedEffectiveTransport) policydb.PolicyEffectiveBundle {
		return policydb.PolicyEffectiveBundle{
			DeviceID: pgconv.UUID(device), EffectiveRevision: revision, BaselineRevision: 1, SigningEpoch: 1, IssuedAt: pgconv.Timestamptz(at.UTC()),
			ReaderCapabilitySetDigest: reader.digest[:], CanonicalPayloadDigest: signed.canonicalPayloadDigest,
			AuthenticatedEnvelopeDigest: signed.authenticatedEnvelopeDigest, Transport: signed.transport, TransportDigest: signed.transportDigest,
		}
	}
	check := func(head policydb.PolicyEffectiveBundle) error {
		if reader.combinedCapabilities != nil {
			return validateStoredCombined(t.Context(), noLockTx{}, head, head.EffectiveRevision, instance, device, baseline, root, reader, terms, false, at.Add(time.Minute))
		}
		return validateStoredAttributes(head, head.EffectiveRevision, instance, device, baseline, root, reader, inherited, false, at.Add(time.Minute))
	}

	old := scriptPolicy(t, instance, device, root, key, at, caps, inherited, terms, reader.combinedCapabilities != nil)
	if err := check(stored(1, old)); !errors.Is(err, errV9ProjectionChanged) {
		t.Fatalf("stored policy with a script: %v, want a new revision", err)
	}
	damaged := stored(1, old)
	damaged.CanonicalPayloadDigest = make([]byte, len(damaged.CanonicalPayloadDigest))
	if err := check(damaged); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("damaged policy with a script: %v, want unavailable", err)
	}
	var replacement signedEffectiveTransport
	if reader.combinedCapabilities != nil {
		replacement, err = buildCombinedTransport(instance, device, baseline, 2, root, key, at, caps, terms)
	} else {
		replacement, err = buildAttributeTransport(instance, device, baseline, 2, root, key, at, caps, inherited)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := check(stored(2, replacement)); err != nil {
		t.Fatalf("replacement was not reused: %v", err)
	}
}

// scriptPolicy signs the first revision the way the server did before scripts
// left the policy.
func scriptPolicy(t *testing.T, instance, device uuid.UUID, root sealedSigningRoot, key *ecdsa.PrivateKey, at time.Time, caps []string, inherited protocol.EffectivePolicyPayloadV9, terms combinedTerms, combined bool) signedEffectiveTransport {
	t.Helper()
	issued := uint64(at.Unix()) // #nosec G115 -- the test clock is after 1970.
	scripts := []protocol.ManagedScriptV3{{
		ScriptID: "00000000-0000-4000-8000-000000000001", SourceID: "00000000-0000-4000-8000-000000000001", ScriptRevision: 1,
		Purpose: protocol.ManagedScriptV1PurposeAdmin, Trigger: "assignment", ExecutionContext: "daemon-non-root", Interpreter: "zsh", Body: "# fixture",
		ExpiresAt: issued + 700, Schedule: protocol.ManagedScriptScheduleV1{Kind: protocol.ManagedScriptV1ScheduleOnce},
		RunLimits: protocol.ManagedScriptRunLimitsV1{TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096},
	}}
	sign := func(raw []byte) []protocol.EffectivePolicySignatureV2 {
		signature, err := signPolicyBytes(key, raw)
		if err != nil {
			t.Fatal(err)
		}
		return []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: signature}}
	}
	var transport, digest []byte
	var envelope string
	if combined {
		payload, err := terms.payload(1, at)
		if err != nil {
			t.Fatal(err)
		}
		payload.ManagedScripts = scripts
		frame, err := frameCombined(protocol.EffectivePolicyBundleV12{
			SchemaID: protocol.EffectivePolicySchemaIDV12, ProtocolVersion: protocol.EffectivePolicyProtocolVersionV12, InstanceID: instance.String(), DeviceID: device.String(),
			SigningKeyEpoch: root.Epoch, IssuedAt: issued, BaselineRevision: 1, EffectiveRevision: 1, Payload: payload,
		}, caps)
		if err != nil {
			t.Fatal(err)
		}
		frame.bundle.Signatures = sign(frame.frame)
		if transport, err = protocol.EncodeEffectivePolicyTransportV12(frame.bundle, caps); err != nil {
			t.Fatal(err)
		}
		decoded, standing, err := protocol.AuthenticateEffectivePolicyV12(transport, caps, attributeTrust(instance, device, root), issued)
		if err != nil || len(decoded.Payload.ManagedScripts) != 1 {
			t.Fatalf("the old policy does not carry its script: %v", err)
		}
		digest, envelope = frame.digest[:], standing.Identity().AuthenticatedEnvelopeDigest
	} else {
		payload := attributePayload(inherited)
		payload.ManagedScripts = scripts
		frame, err := frameAttributes(protocol.EffectivePolicyBundleV11{
			SchemaID: protocol.EffectivePolicySchemaIDV11, ProtocolVersion: protocol.EffectivePolicyProtocolVersionV11, InstanceID: instance.String(), DeviceID: device.String(),
			SigningKeyEpoch: root.Epoch, IssuedAt: issued, BaselineRevision: 1, EffectiveRevision: 1, Payload: payload,
		}, caps)
		if err != nil {
			t.Fatal(err)
		}
		frame.bundle.Signatures = sign(frame.frame)
		if transport, err = protocol.EncodeEffectivePolicyTransportV11(frame.bundle, caps); err != nil {
			t.Fatal(err)
		}
		decoded, identity, err := protocol.AuthenticateEffectivePolicyV11(transport, caps, attributeTrust(instance, device, root), issued)
		if err != nil || len(decoded.Payload.ManagedScripts) != 1 {
			t.Fatalf("the old policy does not carry its script: %v", err)
		}
		digest, envelope = frame.digest[:], identity.AuthenticatedEnvelopeDigest
	}
	authenticated, err := base64.RawURLEncoding.DecodeString(envelope)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(transport)
	return signedEffectiveTransport{transport: transport, canonicalPayloadDigest: digest, authenticatedEnvelopeDigest: authenticated, transportDigest: sum[:]}
}
