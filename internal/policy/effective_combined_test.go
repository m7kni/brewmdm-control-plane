package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// One signed policy carries tap trust and the group lock but no script, and an
// agent that authenticates it with the pinned key reads back exactly those terms.
func TestCombinedTransportCarriesEveryTerm(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	root := sealedSigningRoot{Epoch: 1, PublicKey: public}
	instance, device := uuid.MustParse("11111111-1111-4111-8111-111111111111"), uuid.MustParse("22222222-2222-4222-8222-222222222222")
	now := time.Unix(1_900_000_000, 0).UTC()
	section := func(required ...string) protocol.EffectivePolicySectionV2 {
		return protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: append([]string{}, required...), Prohibited: []string{}}
	}
	terms := combinedTerms{
		inherited: protocol.EffectivePolicyPayloadV9{Formulae: section(), Casks: section()},
		group:     versionlock.GroupProjection{State: versionlock.GroupAssigned, ManifestDigest: strings.Repeat("a", 64), SnapshotID: "snapshot-1"},
		taps:      []protocol.TapTrustEntryV1{{Identity: "example/tools", Remote: "https://github.com/example/homebrew-tools", Sources: []string{protocol.TapTrustV1SourceAllowedPolicy}}},
	}
	build := func(terms combinedTerms) (protocol.EffectivePolicyBundleV12, []byte) {
		t.Helper()
		signed, err := buildCombinedTransport(instance, device, policydb.PolicyBaseline{Revision: 3, SigningEpoch: 1}, 2, root, key, now, combinedReaders, terms)
		if err != nil {
			t.Fatal(err)
		}
		bundle, _, err := protocol.AuthenticateEffectivePolicyV12(signed.transport, combinedReaders, attributeTrust(instance, device, root), uint64(now.Unix())) // #nosec G115 -- the test clock is after 1970.
		if err != nil {
			t.Fatal(err)
		}
		return bundle, signed.transport
	}
	bundle, _ := build(terms)
	if bundle.Payload.ManagedScripts != nil ||
		len(bundle.Payload.TapTrust) != 1 || bundle.Payload.TapTrust[0].Remote != terms.taps[0].Remote ||
		bundle.Payload.VersionLockProjection != protocol.VersionLockProjectionAssignedV10 || bundle.Payload.VersionLockAssignment == nil ||
		bundle.Payload.VersionLockAssignment.ManifestDigest != terms.group.ManifestDigest || bundle.Payload.VersionLockAssignment.EffectiveRevision != 2 {
		t.Fatalf("signed terms = %+v", bundle.Payload)
	}

	// Withdrawing everything is said, not left out.
	withdrawn := terms
	withdrawn.taps, withdrawn.group = []protocol.TapTrustEntryV1{}, versionlock.GroupProjection{State: versionlock.GroupNone}
	bundle, raw := build(withdrawn)
	if !bytes.Contains(raw, []byte(`"tapTrust":[]`)) || bundle.Payload.TapTrust == nil || bundle.Payload.VersionLockProjection != protocol.VersionLockProjectionNoneV10 {
		t.Fatal("the policy does not state the withdrawal")
	}

	// Trust that was never evaluated must not be signed as an empty set.
	unread := terms
	unread.taps = nil
	if _, err := buildCombinedTransport(instance, device, policydb.PolicyBaseline{Revision: 3, SigningEpoch: 1}, 2, root, key, now, combinedReaders, unread); err == nil {
		t.Fatal("signed a policy without evaluating tap trust")
	}
}

func TestBoundTapTrustRefusesPastTheWireLimit(t *testing.T) {
	t.Parallel()
	candidates := []taptrust.Candidate{}
	for index := range protocol.TapTrustV1MaximumTaps + 1 {
		candidates = append(candidates, taptrust.Candidate{Identity: fmt.Sprintf("example/tap%04d", index), Source: taptrust.SourcePolicy})
	}
	selection, err := boundTapTrust(candidates, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	last := candidates[len(candidates)-1].Identity
	if uint64(len(selection.entries)) != protocol.TapTrustV1MaximumTaps || len(selection.refusals) != 1 || selection.refusals[0] != (taptrust.Refusal{Identity: last, Reason: taptrust.ReasonLimit}) {
		t.Fatalf("%d entries, refusals %+v", len(selection.entries), selection.refusals)
	}
}
