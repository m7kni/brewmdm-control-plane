package upgradesafety

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	runtime "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// OperationAuthority binds an upgrade-safety status chain to the ordinary
// operation it describes. It reads the delivery attempt's immutable offer, the
// signed effective policy that offer names and, for a started status, the
// ordinary start receipt the server already accepted. It never creates,
// changes or completes an operation, so it cannot grant mutation.
//
// It does not require the attempt to be live: closures such as
// superseded-operation-invalidated describe an attempt that is no longer
// current. An attempt the server no longer retains resolves to a conflict.
type OperationAuthority struct{ pool *pgxpool.Pool }

func NewOperationAuthority(pool *pgxpool.Pool) *OperationAuthority {
	return &OperationAuthority{pool: pool}
}

var errUnboundOffer = errors.New("upgrade safety status names no retained upgrade offer")

// ResolveUpgradeSafetyOffer returns the offer binding for status from the
// server's own records: the delivery attempt for the status's device,
// operation and attempt, the effective bundle the offer was issued under, and
// that bundle's signed upgradeSafety entry for the offered package.
func (authority *OperationAuthority) ResolveUpgradeSafetyOffer(ctx context.Context, status Status) (OfferBinding, error) {
	if authority == nil || authority.pool == nil || ctx == nil {
		return OfferBinding{}, ErrUnavailable
	}
	device, deviceErr := canonicalid.Read(status.DeviceID)
	operation, operationErr := canonicalid.Read(status.OperationID)
	attempt, attemptErr := canonicalid.Read(status.DeliveryAttemptID)
	revision, revisionOK := boundedInt64(status.PolicyIdentity.EffectiveRevision)
	if deviceErr != nil || operationErr != nil || attemptErr != nil || !revisionOK || revision <= 0 {
		return OfferBinding{}, errUnboundOffer
	}
	var instanceID string
	var offerRaw, offerDigest, transport, envelopeDigest []byte
	err := authority.pool.QueryRow(ctx, `SELECT identity.instance_id::text, attempt.offer_json, attempt.offer_digest, bundle.transport, bundle.authenticated_envelope_digest
FROM operation_delivery_attempts AS attempt
JOIN policy_effective_bundles AS bundle ON bundle.device_id=attempt.endpoint_id AND bundle.effective_revision=$4
CROSS JOIN brewmdm_instance_identity AS identity
WHERE attempt.id=$1 AND attempt.operation_id=$2 AND attempt.endpoint_id=$3`, attempt, operation, device, revision).Scan(&instanceID, &offerRaw, &offerDigest, &transport, &envelopeDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return OfferBinding{}, errUnboundOffer
	}
	if err != nil {
		return OfferBinding{}, ErrUnavailable
	}
	offer, err := runtime.DecodeOperationOfferV1(offerRaw)
	if err != nil {
		return OfferBinding{}, errUnboundOffer
	}
	encodedEnvelope := base64.RawURLEncoding.EncodeToString(envelopeDigest)
	if offer.Operation != runtime.HomebrewPolicyOperationV1Upgrade || offer.OperationID != status.OperationID || offer.DeliveryAttemptID != status.DeliveryAttemptID ||
		offer.TargetBinding.EndpointID != status.DeviceID || offer.OfferDigest != base64.RawURLEncoding.EncodeToString(offerDigest) ||
		offer.PolicyIdentity.EffectiveRevision != status.PolicyIdentity.EffectiveRevision || offer.PolicyIdentity.AuthenticatedEnvelopeDigest != encodedEnvelope {
		return OfferBinding{}, errUnboundOffer
	}
	entry, ok := signedUpgradeSafetyEntry(transport, instanceID, status.DeviceID, status.PolicyIdentity.EffectiveRevision, encodedEnvelope, offer.Target)
	if !ok {
		return OfferBinding{}, errUnboundOffer
	}
	binding := OfferBinding{
		InstanceID: instanceID, DeviceID: status.DeviceID, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID,
		OfferDigest: offer.OfferDigest, EffectiveRevision: offer.PolicyIdentity.EffectiveRevision, EnvelopeDigest: encodedEnvelope,
		PackageKind: string(offer.Target.Kind), PackageIdentity: offer.Target.Identity, TargetVersion: entry.TargetVersion, RequirementID: entry.UpgradeRequirementID,
	}
	if entry.DeadlineAt != nil {
		deadline := *entry.DeadlineAt
		binding.DeadlineAt = &deadline
	}
	return binding, nil
}

// signedUpgradeSafetyEntry finds the offered package's upgradeSafety entry in a
// stored effective bundle the server issued for this instance, device and
// revision. A bundle without the member (a reader without the capability, or
// a policy that carries none) binds nothing.
func signedUpgradeSafetyEntry(transport []byte, instanceID, deviceID string, revision uint64, envelopeDigest string, target runtime.HomebrewPackageReferenceV1) (runtime.EffectivePolicyBundleV2UpgradeSafetyPackage, bool) {
	var safety *runtime.EffectivePolicyBundleV2UpgradeSafety
	if bundle, err := runtime.DecodeEffectivePolicyTransportV2(transport); err == nil {
		if bundle.InstanceID != instanceID || bundle.DeviceID != deviceID || bundle.EffectiveRevision != revision {
			return runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{}, false
		}
		safety = bundle.Payload.UpgradeSafety
	} else if bundle, err := runtime.DecodeEffectivePolicyTransportV3(transport, []string{runtime.VisibilityCapabilityV1}); err == nil {
		if bundle.InstanceID != instanceID || bundle.DeviceID != deviceID || bundle.EffectiveRevision != revision {
			return runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{}, false
		}
		safety = bundle.Payload.UpgradeSafety
	} else if bundle, err := runtime.DecodeEffectivePolicyTransportV4(transport, []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1, runtime.VisibilityCapabilityV1}); err == nil {
		if bundle.InstanceID != instanceID || bundle.DeviceID != deviceID || bundle.EffectiveRevision != revision {
			return runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{}, false
		}
		safety = bundle.Payload.UpgradeSafety
	} else {
		// Read the historical bundle named by the offer under the terms its
		// issuer can store, not a current session's reader set.
		var ok bool
		if safety, ok = readerUpgradeSafety(transport, instanceID, deviceID, revision, envelopeDigest); !ok {
			return runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{}, false
		}
	}
	if safety == nil {
		return runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{}, false
	}
	for _, entry := range safety.Packages {
		if string(entry.Package.Kind) == string(target.Kind) && entry.Package.Identity == target.Identity {
			return entry, true
		}
	}
	return runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{}, false
}

// readerUpgradeSafety reads the envelopes that carry the local-write term: v9,
// v10 (group version locks), v11 (expiring scripts) and v12 (both, with tap
// trust). Each binds only through the authenticated envelope digest that the
// offer recorded.
func readerUpgradeSafety(transport []byte, instanceID, deviceID string, revision uint64, envelopeDigest string) (*runtime.EffectivePolicyBundleV2UpgradeSafety, bool) {
	const (
		local    = deviceauthv2.LocalHomebrewWritesReaderCapabilityV1
		safe     = deviceauthv2.UpgradeSafetyReaderCapabilityV1
		ceilings = deviceauthv2.VersionCeilingsEnforcementCapabilityV1
		lock     = runtime.VisibilityCapabilityV1
	)
	var instance, device string
	var effective uint64
	var signed []byte
	var signatures []runtime.EffectivePolicySignatureV2
	var safety *runtime.EffectivePolicyBundleV2UpgradeSafety
	var err error
	v9 := []string{local, safe, ceilings, lock}
	v10 := []string{local, safe, deviceauthv2.VersionLockProjectionReaderCapabilityV1, lock}
	v11 := []string{local, deviceauthv2.ManagedScriptsReaderCapabilityV3, safe, ceilings, lock}
	v12 := []string{local, deviceauthv2.ManagedScriptsReaderCapabilityV3, deviceauthv2.ManagedTapTrustReaderCapabilityV3, safe, ceilings, deviceauthv2.VersionLockProjectionReaderCapabilityV1, lock}
	if bundle, decodeErr := runtime.DecodeEffectivePolicyTransportV9(transport, v9); decodeErr == nil {
		instance, device, effective = bundle.InstanceID, bundle.DeviceID, bundle.EffectiveRevision
		signatures, safety = bundle.Signatures, bundle.Payload.UpgradeSafety
		signed, err = runtime.BuildEffectivePolicySignedBytesV9(bundle, v9)
	} else if bundle, decodeErr := runtime.DecodeEffectivePolicyTransportV10(transport, v10); decodeErr == nil {
		instance, device, effective = bundle.InstanceID, bundle.DeviceID, bundle.EffectiveRevision
		signatures, safety = bundle.Signatures, bundle.Payload.UpgradeSafety
		signed, err = runtime.BuildEffectivePolicySignedBytesV10(bundle, v10)
	} else if bundle, decodeErr := runtime.DecodeEffectivePolicyTransportV11(transport, v11); decodeErr == nil {
		instance, device, effective = bundle.InstanceID, bundle.DeviceID, bundle.EffectiveRevision
		signatures, safety = bundle.Signatures, bundle.Payload.UpgradeSafety
		signed, err = runtime.BuildEffectivePolicySignedBytesV11(bundle, v11)
	} else if bundle, decodeErr := runtime.DecodeEffectivePolicyTransportV12(transport, v12); decodeErr == nil {
		instance, device, effective = bundle.InstanceID, bundle.DeviceID, bundle.EffectiveRevision
		signatures, safety = bundle.Signatures, bundle.Payload.UpgradeSafety
		signed, err = runtime.BuildEffectivePolicySignedBytesV12(bundle, v12)
	} else {
		return nil, false
	}
	if err != nil || instance != instanceID || device != deviceID || effective != revision {
		return nil, false
	}
	encoded, err := json.Marshal(signatures)
	if err != nil {
		return nil, false
	}
	digest := sha256.Sum256(append(signed, encoded...))
	if base64.RawURLEncoding.EncodeToString(digest[:]) != envelopeDigest {
		return nil, false
	}
	return safety, true
}

// VerifyOrdinaryStartReceipt proves that a started status observes the exact
// ordinary start receipt the server accepted for the same attempt, offer and
// policy identity. It reads that receipt and creates none.
func (authority *OperationAuthority) VerifyOrdinaryStartReceipt(ctx context.Context, status Status) error {
	if authority == nil || authority.pool == nil || ctx == nil {
		return ErrUnavailable
	}
	if status.OperationStartReceiptAcceptedAt == nil {
		return errUnboundOffer
	}
	device, deviceErr := canonicalid.Read(status.DeviceID)
	operation, operationErr := canonicalid.Read(status.OperationID)
	attempt, attemptErr := canonicalid.Read(status.DeliveryAttemptID)
	if deviceErr != nil || operationErr != nil || attemptErr != nil {
		return errUnboundOffer
	}
	var receiptRaw, offerDigest, envelopeDigest []byte
	var revision int64
	err := authority.pool.QueryRow(ctx, `SELECT receipt_json, offer_digest, policy_effective_revision, policy_envelope_digest FROM operation_starts WHERE delivery_attempt_id=$1 AND operation_id=$2 AND endpoint_id=$3`, attempt, operation, device).Scan(&receiptRaw, &offerDigest, &revision, &envelopeDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return errUnboundOffer
	}
	if err != nil {
		return ErrUnavailable
	}
	receipt, err := runtime.DecodeOperationStartReceiptV1(receiptRaw)
	storedRevision, revisionOK := nonnegativeUint64(revision)
	if err != nil || !revisionOK || receipt.OperationID != status.OperationID || receipt.DeliveryAttemptID != status.DeliveryAttemptID ||
		receipt.OfferDigest != status.OfferDigest || receipt.OfferDigest != base64.RawURLEncoding.EncodeToString(offerDigest) ||
		receipt.PolicyIdentity.EffectiveRevision != status.PolicyIdentity.EffectiveRevision || receipt.PolicyIdentity.EffectiveRevision != storedRevision ||
		receipt.PolicyIdentity.AuthenticatedEnvelopeDigest != status.PolicyIdentity.AuthenticatedEnvelopeDigest || receipt.PolicyIdentity.AuthenticatedEnvelopeDigest != base64.RawURLEncoding.EncodeToString(envelopeDigest) ||
		receipt.AcceptedAt != *status.OperationStartReceiptAcceptedAt {
		return errUnboundOffer
	}
	return nil
}
