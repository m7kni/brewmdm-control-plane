package policy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// attributePayload is the v11 payload. No policy carries a script: a Mac gets
// its scripts as signed script work. The member is left out, not sent empty, and
// the authenticated reader set does not change.
func attributePayload(inherited protocol.EffectivePolicyPayloadV9) protocol.EffectivePolicyPayloadV11 {
	return protocol.EffectivePolicyPayloadV11{
		SchemaRevision: protocol.EffectivePolicyPayloadSchemaRevisionV11,
		Formulae:       inherited.Formulae, Casks: inherited.Casks, ForbiddenLicences: inherited.ForbiddenLicences,
		ForbiddenPackages: inherited.ForbiddenPackages, AllowedTaps: inherited.AllowedTaps,
		AdministratorContact: inherited.AdministratorContact, UpgradeSafety: inherited.UpgradeSafety,
		VersionLockAssignment: inherited.VersionLockAssignment, VersionCeilings: inherited.VersionCeilings,
		LocalHomebrewWrites: inherited.LocalHomebrewWrites,
	}
}

type attributeFrame struct {
	bundle           protocol.EffectivePolicyBundleV11
	canonical, frame []byte
	digest           [sha256.Size]byte
}

// frameAttributes builds the same frame for a fresh head and for a check of a
// stored one at its original revision and issuance time.
func frameAttributes(bundle protocol.EffectivePolicyBundleV11, caps []string) (attributeFrame, error) {
	bundle.Signatures = nil
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV11(bundle.Payload)
	if err != nil {
		return attributeFrame{}, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	bundle.CanonicalPayloadSHA256 = base64.RawURLEncoding.EncodeToString(digest[:])
	bundle.CanonicalPayloadLength = uint64(len(canonical))
	raw, err := protocol.BuildEffectivePolicySignedBytesV11(bundle, caps)
	if err != nil {
		return attributeFrame{}, ErrPolicyUnavailable
	}
	return attributeFrame{bundle: bundle, canonical: canonical, frame: raw, digest: digest}, nil
}

func attributeTrust(instanceID, deviceID uuid.UUID, root sealedSigningRoot) protocol.ActiveEffectivePolicyTrust {
	return protocol.ActiveEffectivePolicyTrust{InstanceID: instanceID.String(), DeviceID: deviceID.String(), SigningKeyEpoch: root.Epoch, PublicKey: base64.RawURLEncoding.EncodeToString(root.PublicKey)}
}

func buildAttributeTransport(instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, next int64, root sealedSigningRoot, key *ecdsa.PrivateKey, now time.Time, caps []string, inherited protocol.EffectivePolicyPayloadV9) (signedEffectiveTransport, error) {
	if now.Unix() < 0 || baseline.Revision <= 0 || next <= 0 {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	issued := uint64(now.Unix()) // #nosec G115 -- nonnegative above.
	bundle := protocol.EffectivePolicyBundleV11{
		SchemaID: protocol.EffectivePolicySchemaIDV11, ProtocolVersion: protocol.EffectivePolicyProtocolVersionV11,
		InstanceID: instanceID.String(), DeviceID: deviceID.String(), SigningKeyEpoch: root.Epoch, IssuedAt: issued,
		BaselineRevision: uint64(baseline.Revision), EffectiveRevision: uint64(next), // #nosec G115 -- positive above.
		Payload: attributePayload(inherited),
	}
	selected, err := frameAttributes(bundle, caps)
	if err != nil {
		return signedEffectiveTransport{}, err
	}
	bundle = selected.bundle
	signature, err := signPolicyBytes(key, selected.frame)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: signature}}
	raw, err := protocol.EncodeEffectivePolicyTransportV11(bundle, caps)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	decoded, identity, err := protocol.AuthenticateEffectivePolicyV11(raw, caps, attributeTrust(instanceID, deviceID, root), issued)
	if err != nil || decoded.CanonicalPayloadSHA256 != bundle.CanonicalPayloadSHA256 {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	envelope, err := base64.RawURLEncoding.DecodeString(identity.AuthenticatedEnvelopeDigest)
	if err != nil || len(envelope) != sha256.Size {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	transportDigest := sha256.Sum256(raw)
	return signedEffectiveTransport{transport: raw, canonicalPayloadDigest: selected.digest[:], authenticatedEnvelopeDigest: envelope, transportDigest: transportDigest[:]}, nil
}

func validateStoredAttributes(stored policydb.PolicyEffectiveBundle, highest int64, instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, root sealedSigningRoot, reader readerProjectionV1, inherited protocol.EffectivePolicyPayloadV9, inventoryDependent bool, now time.Time) error {
	issued, err := validateStoredEffectiveBundleIdentity(stored, highest, deviceID, baseline, root, reader)
	if err != nil || stored.SetupDeliveryPreissued || now.Unix() < 0 || now.Before(stored.IssuedAt.Time) {
		return ErrPolicyUnavailable
	}
	// Authenticate the historical head at issuance. One that still carries scripts
	// is replaced below, whether or not they have expired.
	bundle, id, err := protocol.AuthenticateEffectivePolicyV11(stored.Transport, reader.v9Capabilities, attributeTrust(instanceID, deviceID, root), issued)
	encode := base64.RawURLEncoding.EncodeToString
	if err != nil || bundle.IssuedAt != issued || !equalsStored(bundle.EffectiveRevision, highest) || !equalsStored(bundle.BaselineRevision, baseline.Revision) || bundle.CanonicalPayloadSHA256 != encode(stored.CanonicalPayloadDigest) || id.AuthenticatedEnvelopeDigest != encode(stored.AuthenticatedEnvelopeDigest) {
		return ErrPolicyUnavailable
	}
	want := attributePayload(inherited)
	expected := bundle
	expected.Payload = want
	selected, err := frameAttributes(expected, reader.v9Capabilities)
	if err != nil {
		return err
	}
	if bytes.Equal(selected.digest[:], stored.CanonicalPayloadDigest) {
		return nil
	}
	// Only scripts that leave, the fleet setting or derived safety may change
	// within this baseline. Never treat drift in inherited terms as a miss.
	adjusted := bundle.Payload
	adjusted.ManagedScripts = nil
	adjusted.LocalHomebrewWrites = want.LocalHomebrewWrites
	if inventoryDependent {
		adjusted.UpgradeSafety = want.UpgradeSafety
	}
	raw, err := protocol.CanonicalizeEffectivePolicyPayloadV11(adjusted)
	if err != nil || !bytes.Equal(raw, selected.canonical) {
		return ErrPolicyUnavailable
	}
	return errV9ProjectionChanged
}

// A delivery is the parent of an issuance. Both writes share the fetch
// transaction. A replay must find the original evidence intact; never repair or
// extend it from the current claim.
func recordAttributeDelivery(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, session lockedPolicyDeviceSession, issued issuedEffectiveBundle) error {
	deviceID := uuid.UUID(session.DeviceID.Bytes)
	if issued.fresh {
		if _, err := tx.Exec(ctx, `INSERT INTO policy_reader_issuances(device_id,effective_revision,session_id,instance_id,tier)
			VALUES($1,$2,$3,$4,'scripts')`, deviceID, issued.revision, session.ID, instanceID); err != nil {
			return ErrPolicyUnavailable
		}
	}
	var current bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM policy_reader_issuances i
		JOIN policy_effective_bundles b USING(device_id,effective_revision)
		JOIN policy_delivery_records d ON d.endpoint_id=i.device_id AND d.effective_revision=i.effective_revision AND d.baseline_revision=b.baseline_revision
		JOIN device_sessions s ON s.device_id=i.device_id AND s.id=$3
		JOIN device_authentication_challenges c ON c.id=s.authentication_challenge_id AND c.device_id=s.device_id AND c.key_id=s.key_id
		WHERE i.device_id=$1 AND i.effective_revision=$2 AND i.instance_id=$4 AND i.tier='scripts'
		AND s.status='active' AND least(s.idle_expires_at,s.absolute_expires_at)>clock_timestamp()
		AND c.status='consumed' AND c.purpose='device-session' AND c.consumed_at IS NOT NULL
		AND c.reader_capabilities=s.reader_capabilities AND s.reader_capabilities=$5
		AND current_script_reader(i.device_id,i.effective_revision))`, deviceID, issued.revision, session.ID, instanceID, session.ReaderCapabilities).Scan(&current)
	if err != nil || !current {
		return ErrPolicyUnavailable
	}
	return nil
}
