package managedscript

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// One policy carries a Run now that expires early beside an assignment. Each run
// is held to the expiry of its own entry, by when it started and not by when its
// result arrives.
func TestResultOutlivesAnExpiredSiblingRequest(t *testing.T) {
	t.Parallel()
	const issued = uint64(1_900_000_000)
	instance, device, library, request := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	entry := func(id uuid.UUID, trigger string, expires uint64) protocol.ManagedScriptV3 {
		return protocol.ManagedScriptV3{
			ScriptID: id.String(), SourceID: library.String(), ScriptRevision: 1, Purpose: protocol.ManagedScriptV1PurposeAdmin, Trigger: trigger,
			ExecutionContext: ContextDaemonNonRoot, Interpreter: "zsh", Body: "# fixture", ExpiresAt: expires,
			Schedule:  protocol.ManagedScriptScheduleV1{Kind: protocol.ManagedScriptV1ScheduleOnce},
			RunLimits: protocol.ManagedScriptRunLimitsV1{TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096},
		}
	}
	assigned := entry(library, TriggerAssignment, issued+protocol.ManagedScriptMaximumLifetimeSecondsV3)
	requested := entry(request, TriggerRunNow, issued+700)
	scripts := []protocol.ManagedScriptV3{assigned, requested}
	if requested.ScriptID < assigned.ScriptID {
		scripts = []protocol.ManagedScriptV3{requested, assigned}
	}

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	public, err := key.PublicKey.ECDH()
	must(err)
	caps := []string{"local-homebrew-writes-reader/v1", "managed-scripts-reader/v3", "upgrade-safety-reader/v1", "version-ceilings-enforcement/v1", "version-locking-visibility/v1"}
	section := protocol.EffectivePolicySectionV2{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	bundle := protocol.EffectivePolicyBundleV11{
		SchemaID: protocol.EffectivePolicySchemaIDV11, ProtocolVersion: protocol.EffectivePolicyProtocolVersionV11,
		InstanceID: instance.String(), DeviceID: device.String(), BaselineRevision: 1, EffectiveRevision: 1, SigningKeyEpoch: 1, IssuedAt: issued,
		Payload: protocol.EffectivePolicyPayloadV11{SchemaRevision: protocol.EffectivePolicyPayloadSchemaRevisionV11, Formulae: section, Casks: section, ManagedScripts: scripts},
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV11(bundle.Payload)
	must(err)
	payloadDigest := sha256.Sum256(canonical)
	bundle.CanonicalPayloadSHA256, bundle.CanonicalPayloadLength = base64.RawURLEncoding.EncodeToString(payloadDigest[:]), uint64(len(canonical))
	frame, err := protocol.BuildEffectivePolicySignedBytesV11(bundle, caps)
	must(err)
	digest := sha256.Sum256(frame)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	must(err)
	if order := elliptic.P256().Params().N; s.Cmp(new(big.Int).Rsh(order, 1)) > 0 {
		s.Sub(order, s)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: 1, Signature: base64.RawURLEncoding.EncodeToString(signature)}}
	transport, err := protocol.EncodeEffectivePolicyTransportV11(bundle, caps)
	must(err)
	_, identity, err := protocol.AuthenticateEffectivePolicyV11(transport, caps, protocol.ActiveEffectivePolicyTrust{
		InstanceID: instance.String(), DeviceID: device.String(), SigningKeyEpoch: 1, PublicKey: base64.RawURLEncoding.EncodeToString(public.Bytes()),
	}, issued)
	must(err)
	envelopeDigest, err := base64.RawURLEncoding.DecodeString(identity.AuthenticatedEnvelopeDigest)
	must(err)
	set, err := deviceauthv2.ReaderCapabilitySetDigestV9(caps)
	must(err)
	readerDigest, err := hex.DecodeString(set)
	must(err)

	at := func(offset uint64) time.Time { return time.Unix(int64(issued+offset), 0) } // #nosec G115 -- fixture times.
	accepted := func(entry protocol.ManagedScriptV3, transport []byte, started time.Time) bool {
		permit := scriptPermit{
			transport: transport, publicKey: public.Bytes(), readerDigest: readerDigest, payloadDigest: payloadDigest[:], envelopeDigest: envelopeDigest,
			capabilities: caps, epoch: 1, baseline: 1, issued: at(0), expires: at(entry.ExpiresAt - issued), trigger: entry.Trigger, source: library,
		}
		run := parsedResult{instance: instance, device: device, script: uuid.MustParse(entry.ScriptID), scriptRevision: 1, effective: 1, startedAt: started}
		got, ok := permit.authenticatedEntry(run)
		return ok && got.ScriptID == entry.ScriptID
	}
	if !accepted(assigned, transport, at(699)) || !accepted(requested, transport, at(699)) {
		t.Fatal("a run inside both windows was refused")
	}
	if !accepted(assigned, transport, at(701)) {
		t.Fatal("an expired request beside the assignment refused the assignment's run")
	}
	if accepted(requested, transport, at(700)) || accepted(assigned, transport, at(protocol.ManagedScriptMaximumLifetimeSecondsV3)) {
		t.Fatal("a run that started after its own entry expired was accepted")
	}
	tampered := append([]byte{}, transport...)
	tampered[len(tampered)/2] ^= 1
	if accepted(assigned, tampered, at(701)) {
		t.Fatal("a changed policy was accepted")
	}
}
