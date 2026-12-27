package endpoint

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
)

var ErrClaimUnavailable = errors.New("enrollment claim is unavailable")

type claimRecord struct {
	ClaimID, DeviceID, KeyID        string
	SecretDigest                    ClaimSecretDigest
	LocatorDigest                   LocatorDigest
	PublicKey                       PublicKey
	Fingerprint                     KeyFingerprint
	ProposedName, ProposedPlacement string
	EndpointUpdateVariant           updatevariant.Variant
	Custody                         claimCustody
	ChallengeID, ChallengePurpose   string
	ChallengeDigest                 ChallengeDigest
	BodyDigest                      BodyDigest
	ExpiresAt, ChallengeExpiresAt   time.Time
}

// CreatePendingClaim persists only digest authority and the P-256 public key.
// Raw claim credentials and proof bytes stay above this boundary.
func createPendingClaim(ctx context.Context, tx pgx.Tx, request claimRecord, now time.Time) error {
	if tx == nil || len(request.SecretDigest) == 0 || len(request.LocatorDigest) == 0 || len(request.PublicKey) == 0 || len(request.Fingerprint) == 0 || request.ProposedName == "" || !request.EndpointUpdateVariant.Valid() || request.ChallengeID == "" || request.ChallengePurpose != "preapproval" || len(request.ChallengeDigest) == 0 || len(request.BodyDigest) == 0 || request.ExpiresAt.IsZero() || request.ChallengeExpiresAt.IsZero() {
		return ErrClaimUnavailable
	}
	claimID, err := parseUUID(request.ClaimID)
	if err != nil {
		return ErrClaimUnavailable
	}
	deviceID, err := parseUUID(request.DeviceID)
	if err != nil {
		return ErrClaimUnavailable
	}
	keyID, err := parseUUID(request.KeyID)
	if err != nil {
		return ErrClaimUnavailable
	}
	challengeID, err := parseUUID(request.ChallengeID)
	if err != nil {
		return ErrClaimUnavailable
	}
	if now.IsZero() || !request.ExpiresAt.After(now) {
		return ErrClaimUnavailable
	}
	// I12 re-derivation: equality is intentional and safe in this shared
	// constructor. Both variants require each expiry to remain live at creation;
	// the pre-authorized path assigns one generated lifetime to both records,
	// while normal interactive construction retains its shorter challenge.
	// Approval provenance is assigned by the later approval transaction, so
	// accepting equality here does not change either variant's approval source.
	// Only a challenge that outlives its claim is invalid.
	if !request.ChallengeExpiresAt.After(now) || request.ChallengeExpiresAt.After(request.ExpiresAt) {
		return ErrClaimUnavailable
	}
	queries := endpointdb.New(tx)
	if err := queries.CreatePendingEnrollmentClaim(ctx, endpointdb.CreatePendingEnrollmentClaimParams{ID: claimID, ReservedDeviceID: deviceID, ReservedKeyID: keyID, SecretDigest: request.SecretDigest, LocatorDigest: request.LocatorDigest, PublicKey: request.PublicKey, KeyFingerprint: request.Fingerprint, ProposedName: request.ProposedName, ProposedPlacement: pgtype.Text{String: request.ProposedPlacement, Valid: request.ProposedPlacement != ""}, EndpointUpdateVariant: string(request.EndpointUpdateVariant), DeviceIdentityCustody: request.Custody.custody, Platform: request.Custody.platform, InitiationVersion: request.Custody.version, CreatedAt: pgconv.Timestamptz(now.UTC()), ExpiresAt: pgconv.Timestamptz(request.ExpiresAt.UTC())}); err != nil {
		return err
	}
	if _, err := queries.SupersedePendingDeviceAuthenticationChallenges(ctx, endpointdb.SupersedePendingDeviceAuthenticationChallengesParams{DeviceID: deviceID, KeyID: keyID, Now: pgconv.Timestamptz(now.UTC())}); err != nil {
		return err
	}
	_, err = queries.CreateDeviceAuthenticationChallenge(ctx, endpointdb.CreateDeviceAuthenticationChallengeParams{ID: challengeID, DeviceID: deviceID, KeyID: keyID, ChallengeDigest: request.ChallengeDigest, BodyDigest: request.BodyDigest, Purpose: request.ChallengePurpose, IssuedAt: pgconv.Timestamptz(now.UTC()), ExpiresAt: pgconv.Timestamptz(request.ChallengeExpiresAt.UTC())})
	return err
}

func parseUUID(value string) (pgtype.UUID, error) {
	parsed, err := canonicalid.Read(value)
	if err != nil {
		return pgtype.UUID{}, err
	}
	return pgtype.UUID{Bytes: parsed, Valid: true}, nil
}
