package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func (service *Service) Bootstrap(ctx context.Context, sessionToken endpoint.SessionTokenDigest) ([]byte, error) {
	if service == nil || service.pool == nil || service.keys == nil || service.appender == nil || ctx == nil || len(sessionToken) != sha256.Size {
		return nil, ErrPolicyUnavailable
	}
	token := append(endpoint.SessionTokenDigest(nil), sessionToken...)
	var result []byte
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := policydb.New(tx)
		instanceRow, err := queries.LockPolicyInstance(ctx)
		if err != nil {
			return ErrPolicyUnavailable
		}
		instanceID, _, err := policyInstance(instanceRow)
		if err != nil {
			return err
		}
		origin, err := policyAgentOrigin(ctx, queries)
		if err != nil {
			return err
		}
		state, err := LockStateForShare(ctx, tx)
		if err != nil || state.CurrentBaselineRevision < 0 || state.ActiveSigningEpoch < 0 {
			return ErrPolicyUnavailable
		}
		session, err := lockPolicyDeviceSession(ctx, tx, token)
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return ErrPolicyUnauthorized
		}
		if err != nil || !validPolicyDeviceSession(session) {
			return ErrPolicyUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrPolicyUnavailable
		}
		if !policyTimestampAfter(session.IdleExpiresAt, now) || !policyTimestampAfter(session.AbsoluteExpiresAt, now) {
			return ErrPolicyUnauthorized
		}
		entitlement, err := queries.LockPolicyBootstrapEntitlement(ctx, session.DeviceID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPolicyUnauthorized
		}
		if err != nil || !bootstrapEntitlementMatches(entitlement, session, origin) {
			return ErrPolicyUnauthorized
		}
		// The key this Mac enrolled with, which a change since may have replaced.
		root, err := loadSigningRoot(ctx, queries, instanceID, entitlement.ExpectedPolicyKeyEpoch)
		if err != nil {
			return err
		}
		policyEpoch, validPolicyEpoch := signedPolicyEpoch(root.Epoch)
		if session.AuthorityVersion <= 0 || !validPolicyEpoch || entitlement.ExpectedPolicyKeyEpoch <= 0 || entitlement.ExpectedPolicyKeyEpoch != policyEpoch {
			return ErrPolicyUnavailable
		}
		authorityVersion := uint64(session.AuthorityVersion)
		privateKey, err := openSigningRoot(ctx, service.keys, instanceID, root)
		if err != nil {
			return ErrPolicyUnavailable
		}
		if entitlement.PolicyEpoch.Valid || len(entitlement.BootstrapTransport) != 0 || len(entitlement.BootstrapDigest) != 0 || entitlement.IssuedAt.Valid {
			validated, err := validateStoredBootstrap(entitlement, session, instanceID, origin, root)
			if err != nil {
				return err
			}
			if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, uuid.UUID(session.DeviceID.Bytes).String()); err != nil {
				return ErrPolicyUnavailable
			}
			result = validated
			return nil
		}
		bootstrap := protocol.PolicyTrustBootstrapV2{
			SchemaID: policyBootstrapSchemaID, ProtocolVersion: policyProtocolVersion,
			InstanceID: instanceID.String(), DeviceID: uuid.UUID(session.DeviceID.Bytes).String(),
			DeviceKeyFingerprint:   base64.RawURLEncoding.EncodeToString(session.KeyFingerprint),
			DeviceAuthorityVersion: authorityVersion, CanonicalOrigin: origin,
			PolicyKeyEpoch: root.Epoch, PolicyRootPublicKey: base64.RawURLEncoding.EncodeToString(root.PublicKey),
			PolicyRootFingerprint: base64.RawURLEncoding.EncodeToString(root.Fingerprint),
		}
		signedBytes, err := protocol.BuildPolicyTrustBootstrapSignedBytesV2(bootstrap)
		if err != nil {
			return ErrPolicyUnavailable
		}
		bootstrap.Signature, err = signPolicyBytes(privateKey, signedBytes)
		if err != nil {
			return ErrPolicyUnavailable
		}
		transport, err := json.Marshal(bootstrap)
		if err != nil {
			return ErrPolicyUnavailable
		}
		decoded, err := protocol.DecodePolicyTrustBootstrapTransportV2(transport)
		if err != nil {
			return ErrPolicyUnavailable
		}
		verified, err := protocol.VerifyPolicyTrustBootstrapSignatureV2(decoded)
		if err != nil || !verified {
			return ErrPolicyUnavailable
		}
		digest := sha256.Sum256(transport)
		rows, err := queries.StorePolicyBootstrapIssuance(ctx, policydb.StorePolicyBootstrapIssuanceParams{
			PolicyEpoch: pgtype.Int8{Int64: policyEpoch, Valid: true}, BootstrapTransport: transport,
			BootstrapDigest: digest[:], IssuedAt: pgconv.Timestamptz(now.UTC()), DeviceID: session.DeviceID,
		})
		if err != nil || rows != 1 {
			return ErrPolicyUnavailable
		}
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, uuid.UUID(session.DeviceID.Bytes).String()); err != nil {
			return ErrPolicyUnavailable
		}
		result = append([]byte(nil), transport...)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrPolicyUnauthorized) {
			return nil, ErrPolicyUnauthorized
		}
		return nil, ErrPolicyUnavailable
	}
	return append([]byte(nil), result...), nil
}

func validPolicyDeviceSession(session lockedPolicyDeviceSession) bool {
	return session.ID.Valid && session.DeviceID.Valid && session.KeyID.Valid && session.IdleExpiresAt.Valid && session.AbsoluteExpiresAt.Valid && session.AuthorityVersion > 0 && len(session.KeyFingerprint) == sha256.Size
}

func bootstrapEntitlementMatches(entitlement policydb.PolicyBootstrapEntitlement, session lockedPolicyDeviceSession, origin string) bool {
	return entitlement.DeviceID.Valid && entitlement.KeyID.Valid && entitlement.EnrollmentSessionID.Valid && entitlement.CreatedAt.Valid && entitlement.DeviceAuthorityVersion > 0 && entitlement.ExpectedPolicyKeyEpoch > 0 && entitlement.CanonicalOrigin != "" &&
		entitlement.DeviceID == session.DeviceID && entitlement.KeyID == session.KeyID && entitlement.EnrollmentSessionID == session.ID &&
		entitlement.DeviceAuthorityVersion == session.AuthorityVersion && entitlement.CanonicalOrigin == origin && bytes.Equal(entitlement.KeyFingerprint, session.KeyFingerprint)
}

func validateStoredBootstrap(entitlement policydb.PolicyBootstrapEntitlement, session lockedPolicyDeviceSession, instanceID uuid.UUID, origin string, root sealedSigningRoot) ([]byte, error) {
	policyEpoch, validPolicyEpoch := signedPolicyEpoch(root.Epoch)
	if session.AuthorityVersion <= 0 || !validPolicyEpoch || entitlement.ExpectedPolicyKeyEpoch <= 0 || !entitlement.PolicyEpoch.Valid || entitlement.PolicyEpoch.Int64 != entitlement.ExpectedPolicyKeyEpoch || entitlement.PolicyEpoch.Int64 != policyEpoch || len(entitlement.BootstrapTransport) == 0 || len(entitlement.BootstrapDigest) != sha256.Size || !entitlement.IssuedAt.Valid {
		return nil, ErrPolicyUnavailable
	}
	authorityVersion := uint64(session.AuthorityVersion)
	digest := sha256.Sum256(entitlement.BootstrapTransport)
	if !bytes.Equal(digest[:], entitlement.BootstrapDigest) {
		return nil, ErrPolicyUnavailable
	}
	decoded, err := protocol.DecodePolicyTrustBootstrapTransportV2(entitlement.BootstrapTransport)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	if decoded.InstanceID != instanceID.String() || decoded.DeviceID != uuid.UUID(session.DeviceID.Bytes).String() ||
		decoded.DeviceKeyFingerprint != base64.RawURLEncoding.EncodeToString(session.KeyFingerprint) || decoded.DeviceAuthorityVersion != authorityVersion ||
		decoded.CanonicalOrigin != origin || decoded.PolicyKeyEpoch != root.Epoch || decoded.PolicyRootPublicKey != base64.RawURLEncoding.EncodeToString(root.PublicKey) ||
		decoded.PolicyRootFingerprint != base64.RawURLEncoding.EncodeToString(root.Fingerprint) {
		return nil, ErrPolicyUnavailable
	}
	verified, err := protocol.VerifyPolicyTrustBootstrapSignatureV2(decoded)
	if err != nil || !verified {
		return nil, ErrPolicyUnavailable
	}
	return append([]byte(nil), entitlement.BootstrapTransport...), nil
}

func signedPolicyEpoch(epoch uint64) (int64, bool) {
	if epoch == 0 || epoch > math.MaxInt64 {
		return 0, false
	}
	return int64(epoch), true
}
