package endpoint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
)

func TestCreatePendingClaimAcceptsInteractiveEqualExpiryWithoutApprovalProvenance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)

	now := time.Date(2030, time.January, 2, 3, 4, 5, 6000, time.UTC)
	expiresAt := now.Add(5 * time.Minute)
	claimID, deviceID, keyID, challengeID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	record := claimRecord{
		ClaimID: claimID.String(), DeviceID: deviceID.String(), KeyID: keyID.String(),
		SecretDigest: bytes.Repeat([]byte{0x11}, sha256.Size), LocatorDigest: bytes.Repeat([]byte{0x12}, sha256.Size),
		PublicKey: []byte("interactive-public-key"), Fingerprint: bytes.Repeat([]byte{0x13}, sha256.Size),
		ProposedName: "equal-expiry-interactive", ProposedPlacement: "engineering/macos", EndpointUpdateVariant: updatevariant.Test,
		Custody:     macOSClaimV2,
		ChallengeID: challengeID.String(), ChallengePurpose: "preapproval",
		ChallengeDigest: bytes.Repeat([]byte{0x14}, sha256.Size), BodyDigest: bytes.Repeat([]byte{0x15}, sha256.Size),
		ExpiresAt: expiresAt, ChallengeExpiresAt: expiresAt,
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return createPendingClaim(ctx, tx, record, now)
	}); err != nil {
		t.Fatalf("createPendingClaim(equal interactive expiry): %v", err)
	}

	var claimStatus, challengeStatus, purpose string
	var claimCreatedAt, claimExpiresAt, challengeIssuedAt, challengeExpiresAt time.Time
	var approvals, authorizationUses int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT claim.status,claim.created_at,claim.expires_at,
		       challenge.status,challenge.purpose,challenge.issued_at,challenge.expires_at,
		       (SELECT count(*) FROM device_enrollment_approvals WHERE claim_id=claim.id),
		       (SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE claim_id=claim.id)
		FROM device_enrollment_claims AS claim
		JOIN device_authentication_challenges AS challenge
		  ON challenge.device_id=claim.reserved_device_id AND challenge.key_id=claim.reserved_key_id
		WHERE claim.id=$1`, claimID).Scan(
		&claimStatus, &claimCreatedAt, &claimExpiresAt,
		&challengeStatus, &purpose, &challengeIssuedAt, &challengeExpiresAt,
		&approvals, &authorizationUses,
	); err != nil {
		t.Fatal(err)
	}
	if claimStatus != "pending" || challengeStatus != "pending" || purpose != "preapproval" ||
		!claimCreatedAt.Equal(now) || !challengeIssuedAt.Equal(now) ||
		!claimExpiresAt.Equal(expiresAt) || !challengeExpiresAt.Equal(expiresAt) ||
		approvals != 0 || authorizationUses != 0 {
		t.Fatalf("shared interactive construction claim=%s/%s challenge=%s/%s/%s approvals=%d authorizationUses=%d", claimStatus, claimExpiresAt, challengeStatus, purpose, challengeExpiresAt, approvals, authorizationUses)
	}
}
