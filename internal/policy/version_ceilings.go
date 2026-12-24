package policy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"github.com/m7kni/brewmdm-protocol/go/versionlock"
)

// VersionCeilingAuthoring returns the authoring input that republishes the
// fleet baseline at expectedRevision unchanged apart from its version ceilings.
// A baseline is immutable, so the activation's own expected-revision check
// makes this safe against a concurrent policy edit. The caller's activation
// authority is checked before the baseline is read, so nobody else learns which
// revisions exist; the activation checks it again.
func (service *Service) VersionCeilingAuthoring(ctx context.Context, actor auth.Session, expectedRevision uint64, values []protocol.VersionCeilingV1) (AuthoringInput, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return AuthoringInput{}, ErrPolicyUnavailable
	}
	if err := service.requireActivationAuthority(ctx, actor); err != nil {
		return AuthoringInput{}, err
	}
	if expectedRevision > uint64(math.MaxInt64-1) {
		return AuthoringInput{}, ErrActivationConflict
	}
	var input AuthoringInput
	if expectedRevision == 0 {
		open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
		var err error
		if input, err = NewAuthoringInput(open, open); err != nil {
			return AuthoringInput{}, err
		}
	} else {
		var raw []byte
		err := store.WithTx(ctx, service.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT canonical_payload FROM policy_baselines WHERE revision=$1`, int64(expectedRevision)).Scan(&raw) // #nosec G115 -- bounded below MaxInt64 above.
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return AuthoringInput{}, ErrActivationConflict
		}
		if err != nil {
			return AuthoringInput{}, ErrPolicyUnavailable
		}
		var payload protocol.EffectivePolicyPayloadV2
		if json.Unmarshal(raw, &payload) != nil {
			return AuthoringInput{}, ErrPolicyUnavailable
		}
		canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
		if err != nil || !bytes.Equal(canonical, raw) {
			return AuthoringInput{}, ErrPolicyUnavailable
		}
		payload, renamed := policyname.Stored(payload)
		if renamed {
			if canonical, err = protocol.CanonicalizeEffectivePolicyPayloadV2(payload); err != nil {
				return AuthoringInput{}, ErrPolicyUnavailable
			}
		}
		input = AuthoringInput{payload: payload, canonical: canonical}
	}
	return input.WithVersionCeilings(values)
}

// requireActivationAuthority takes and releases the authority an activation by
// actor needs.
func (service *Service) requireActivationAuthority(ctx context.Context, actor auth.Session) error {
	owner, err := parseCanonicalUUID(actor.UserID)
	if err != nil {
		return ErrActivationForbidden
	}
	request := ActivationRequest{ownerUserID: owner}
	if actor.AgentGrant != nil {
		request.agent = &actor
	} else if request.sessionID, err = parseCanonicalUUID(actor.ID); err != nil {
		return ErrActivationForbidden
	}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, _, err := lockActivationAuthority(ctx, tx, policydb.New(tx), request)
		return err
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrActivationForbidden):
		return ErrActivationForbidden
	default:
		return ErrPolicyUnavailable
	}
}

// publishVersionCeilings stores the ceilings of a new baseline. An input that
// does not author ceilings keeps the current fleet set, for a fleet and for a
// scoped baseline alike: only an explicit edit may lift a hold. A policy that
// cannot be delivered with its ceilings is refused here, before it is active,
// not when an enforcing endpoint asks for it.
func (service *Service) publishVersionCeilings(ctx context.Context, tx pgx.Tx, input AuthoringInput, instanceID uuid.UUID, baseline policydb.PolicyBaseline, root sealedSigningRoot, privateKey *ecdsa.PrivateKey, now time.Time, fleetRevision int64) error {
	var ceilings []protocol.VersionCeilingV1
	if input.ceilings != nil {
		ceilings = *input.ceilings
	} else {
		var err error
		if ceilings, err = versionceiling.Load(ctx, tx, fleetRevision); err != nil {
			return publishFailure(err)
		}
	}
	if len(ceilings) == 0 && input.upgradeSafetyIntent == nil {
		return nil
	}
	// The largest bundle this baseline can become: the full payload, the largest
	// version-lock assignment (JSON escapes '<') and the largest revision.
	assignment := protocol.VersionLockAssignmentV1{
		SchemaID: versionLockAssignmentSchemaID, SchemaVersion: versionlock.FormatVersionV1,
		Semantic: "advisory-desired-state", RequiredConsumerCapability: protocol.VisibilityCapabilityV1,
		EffectiveRevision: versionlock.MaximumSafeIntegerV1, ManifestDigest: hex.EncodeToString(make([]byte, versionlock.DigestBytesV1)),
		SnapshotID: strings.Repeat("<", int(versionlock.TextUTF8BytesV1)), IssuedAt: now.UTC().Format(time.RFC3339Nano),
	}
	payload := input.payload
	if input.upgradeSafetyIntent != nil {
		payload.UpgradeSafety = largestUpgradeSafetyProjection(input.upgradeSafetyIntent)
		if _, err := protocol.CanonicalizeEffectivePolicyPayloadV3(effectivePayloadV3(payload, assignment)); err != nil {
			return ErrActivationInvalid
		}
	}
	if len(ceilings) == 0 {
		return nil
	}
	if privateKey == nil {
		var err error
		if privateKey, err = openSigningRoot(ctx, service.keys, instanceID, root); err != nil {
			return ErrPolicyUnavailable
		}
	}
	if _, err := buildEffectiveTransportV4(instanceID, uuid.Max, baseline, payload, ceilings, versionlock.MaximumSafeIntegerV1, root, privateKey, now, &assignment); err != nil {
		return ErrActivationInvalid
	}
	if err := versionceiling.Insert(ctx, tx, baseline.Revision, ceilings); err != nil {
		return publishFailure(err)
	}
	return nil
}

// readerVersionCeilings returns the ceilings this reader is served. A reader
// that does not advertise enforcement is never offered a ceiling it would
// ignore; it receives the rest of the same baseline.
func readerVersionCeilings(ctx context.Context, tx pgx.Tx, baselineRevision int64, reader readerProjectionV1) ([]protocol.VersionCeilingV1, error) {
	if !reader.versionCeilings {
		return nil, nil
	}
	ceilings, err := versionceiling.Load(ctx, tx, baselineRevision)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	return ceilings, nil
}

func policyPayloadV4(inherited protocol.EffectivePolicyPayloadV2, ceilings []protocol.VersionCeilingV1, assignment *protocol.VersionLockAssignmentV1) protocol.EffectivePolicyPayloadV4 {
	payload := protocol.EffectivePolicyPayloadV4{
		SchemaRevision: effectivePolicyPayloadSchemaV4, Formulae: inherited.Formulae, Casks: inherited.Casks,
		AdministratorContact: inherited.AdministratorContact, UpgradeSafety: inherited.UpgradeSafety, VersionLockAssignment: assignment,
	}
	// A present empty list is signed content, so it must stay non-nil.
	if inherited.ForbiddenLicences != nil {
		payload.ForbiddenLicences = append([]string{}, (*inherited.ForbiddenLicences)...)
	}
	if inherited.ForbiddenPackages != nil {
		payload.ForbiddenPackages = append([]protocol.EffectivePolicyBundleV2PackageReference{}, (*inherited.ForbiddenPackages)...)
	}
	if inherited.AllowedTaps != nil {
		payload.AllowedTaps = append([]string{}, (*inherited.AllowedTaps)...)
	}
	if len(ceilings) > 0 {
		payload.VersionCeilings = append([]protocol.VersionCeilingV1{}, ceilings...)
	}
	return payload
}

func canonicalPolicyPayloadV4(inherited protocol.EffectivePolicyPayloadV2, ceilings []protocol.VersionCeilingV1, assignment *protocol.VersionLockAssignmentV1) ([]byte, error) {
	return protocol.CanonicalizeEffectivePolicyPayloadV4(policyPayloadV4(inherited, ceilings, assignment))
}

func policyCapabilitiesV4(assignment *protocol.VersionLockAssignmentV1) []string {
	capabilities := []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1}
	if assignment != nil {
		capabilities = append(capabilities, protocol.VisibilityCapabilityV1)
	}
	return capabilities
}

func buildEffectiveTransportV4(instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, inherited protocol.EffectivePolicyPayloadV2, ceilings []protocol.VersionCeilingV1, effectiveRevision uint64, root sealedSigningRoot, privateKey *ecdsa.PrivateKey, now time.Time, assignment *protocol.VersionLockAssignmentV1) (signedEffectiveTransport, error) {
	issuedAt := now.Unix()
	if baseline.Revision <= 0 || issuedAt < 0 || len(ceilings) == 0 {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	capabilities := policyCapabilitiesV4(assignment)
	payload := policyPayloadV4(inherited, ceilings, assignment)
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV4(payload)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	bundle := protocol.EffectivePolicyBundleV4{
		SchemaID: effectivePolicySchemaIDV4, ProtocolVersion: 4, InstanceID: instanceID.String(), DeviceID: deviceID.String(),
		BaselineRevision: uint64(baseline.Revision), EffectiveRevision: effectiveRevision, SigningKeyEpoch: root.Epoch, IssuedAt: uint64(issuedAt), // #nosec G115 -- both are checked positive above.
		Payload: payload, CanonicalPayloadSHA256: base64.RawURLEncoding.EncodeToString(digest[:]), CanonicalPayloadLength: uint64(len(canonical)),
	}
	// The protocol helper validates signature shape although signatures are not
	// part of its preimage. Seed a valid low-S P1363 shape first.
	placeholder := make([]byte, 64)
	placeholder[31], placeholder[63] = 1, 1
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: base64.RawURLEncoding.EncodeToString(placeholder)}}
	signedBytes, err := protocol.BuildEffectivePolicySignedBytesV4(bundle, capabilities)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	signature, err := signPolicyBytes(privateKey, signedBytes)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: signature}}
	// Marshalling the model would drop present empty lists through omitempty and
	// break the signed digest, so the canonical payload itself is the wire payload.
	type bundleWithoutMethods protocol.EffectivePolicyBundleV4
	transport, err := json.Marshal(struct {
		Payload json.RawMessage `json:"payload"`
		*bundleWithoutMethods
	}{Payload: canonical, bundleWithoutMethods: (*bundleWithoutMethods)(&bundle)})
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV4(transport, capabilities)
	if err != nil || len(decoded.Signatures) != 1 || !slices.Equal(decoded.Payload.VersionCeilings, ceilings) {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	verified, err := protocol.VerifyEffectivePolicySignatureV4(base64.RawURLEncoding.EncodeToString(root.PublicKey), decoded.Signatures[0].Signature, decoded, capabilities)
	if err != nil || !verified {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	envelopeDigest, err := authenticatedEffectivePolicyEnvelopeDigest(signedBytes, bundle.Signatures)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	transportDigest := sha256.Sum256(transport)
	return signedEffectiveTransport{transport: transport, canonicalPayloadDigest: digest[:], authenticatedEnvelopeDigest: envelopeDigest[:], transportDigest: transportDigest[:]}, nil
}

// validateStoredEffectiveBundleV4 runs after the common stored-row checks, for
// a reader that must be served ceilings. A stored bundle without exactly these
// ceilings is not reusable authority.
func validateStoredEffectiveBundleV4(stored policydb.PolicyEffectiveBundle, instanceID, deviceID uuid.UUID, baselineRevision, effectiveRevision, issuedAt uint64, root sealedSigningRoot, projection effectivePayloadProjection, ceilings []protocol.VersionCeilingV1) ([]byte, error) {
	capabilities := []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1, protocol.VisibilityCapabilityV1}
	decoded, err := protocol.DecodeEffectivePolicyTransportV4(stored.Transport, capabilities)
	if err != nil || decoded.InstanceID != instanceID.String() || decoded.DeviceID != deviceID.String() || decoded.BaselineRevision != baselineRevision || decoded.EffectiveRevision != effectiveRevision || decoded.SigningKeyEpoch != root.Epoch || decoded.IssuedAt != issuedAt || len(decoded.Signatures) != 1 || decoded.Signatures[0].Epoch != root.Epoch || !slices.Equal(decoded.Payload.VersionCeilings, ceilings) {
		return nil, ErrPolicyUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV4(decoded.Payload)
	if err != nil || uint64(len(canonical)) != decoded.CanonicalPayloadLength {
		return nil, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	if !bytes.Equal(digest[:], stored.CanonicalPayloadDigest) {
		return nil, ErrPolicyUnavailable
	}
	inherited := protocol.EffectivePolicyPayloadV2{SchemaRevision: effectivePolicyPayloadSchema, Formulae: decoded.Payload.Formulae, Casks: decoded.Payload.Casks, AdministratorContact: decoded.Payload.AdministratorContact, UpgradeSafety: decoded.Payload.UpgradeSafety}
	if decoded.Payload.ForbiddenLicences != nil {
		inherited.ForbiddenLicences = &decoded.Payload.ForbiddenLicences
	}
	if decoded.Payload.ForbiddenPackages != nil {
		inherited.ForbiddenPackages = &decoded.Payload.ForbiddenPackages
	}
	if decoded.Payload.AllowedTaps != nil {
		inherited.AllowedTaps = &decoded.Payload.AllowedTaps
	}
	signedBytes, err := protocol.BuildEffectivePolicySignedBytesV4(decoded, capabilities)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	envelopeDigest, err := authenticatedEffectivePolicyEnvelopeDigest(signedBytes, decoded.Signatures)
	if err != nil || !bytes.Equal(envelopeDigest[:], stored.AuthenticatedEnvelopeDigest) {
		return nil, ErrPolicyUnavailable
	}
	verified, err := protocol.VerifyEffectivePolicySignatureV4(base64.RawURLEncoding.EncodeToString(root.PublicKey), decoded.Signatures[0].Signature, decoded, capabilities)
	if err != nil || !verified {
		return nil, ErrPolicyUnavailable
	}
	if err := projection.match(inherited); err != nil {
		return nil, err
	}
	return append([]byte(nil), stored.Transport...), nil
}
