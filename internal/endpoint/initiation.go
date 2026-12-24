package endpoint

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

const locatorAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

type ClaimInitiationInput struct {
	ProposedName          string
	ProposedPlacement     string
	EndpointUpdateVariant updatevariant.Variant
	PublicKey             string
	UnsignedBody          []byte
}

type ClaimInitiationResult struct {
	InstanceID, ClaimID, DeviceID, KeyID, ChallengeID string
	ClaimSecret, LocatorCode, Challenge               string
	BodyDigest                                        BodyDigest
	IssuedAt, ClaimExpiresAt, ChallengeExpiresAt      time.Time
}

type ClaimInitiationService struct {
	pool   *pgxpool.Pool
	random io.Reader
}

func NewClaimInitiationService(pool *pgxpool.Pool, random io.Reader) *ClaimInitiationService {
	if random == nil {
		random = rand.Reader
	}
	return &ClaimInitiationService{pool: pool, random: random}
}

func (service *ClaimInitiationService) Initiate(ctx context.Context, input ClaimInitiationInput) (ClaimInitiationResult, error) {
	if service == nil || service.pool == nil || service.random == nil || !validInitiationInput(input) {
		return ClaimInitiationResult{}, ErrClaimUnavailable
	}
	var result ClaimInitiationResult
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentClaimInitiate)
	err := store.WithTx(txCtx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return ErrClaimUnavailable
		}
		var instanceID uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
			return ErrClaimUnavailable
		}
		claimID, err := uuid.NewRandomFromReader(service.random)
		if err != nil {
			return ErrClaimUnavailable
		}
		deviceID, err := uuid.NewRandomFromReader(service.random)
		if err != nil {
			return ErrClaimUnavailable
		}
		keyID, err := uuid.NewRandomFromReader(service.random)
		if err != nil {
			return ErrClaimUnavailable
		}
		challengeID, err := uuid.NewRandomFromReader(service.random)
		if err != nil {
			return ErrClaimUnavailable
		}
		secret, err := randomBytes(service.random, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
		if err != nil {
			return ErrClaimUnavailable
		}
		challenge, err := randomBytes(service.random, int(deviceauthv2.DeviceAuthenticationV2ChallengeBytes))
		if err != nil {
			return ErrClaimUnavailable
		}
		locator, err := randomLocator(service.random)
		if err != nil {
			return ErrClaimUnavailable
		}
		publicKey, err := base64.RawURLEncoding.DecodeString(input.PublicKey)
		if err != nil {
			return ErrClaimUnavailable
		}
		secretHash, locatorHash, challengeHash, bodyHash, keyHash := sha256.Sum256(secret), sha256.Sum256([]byte(locator)), sha256.Sum256(challenge), sha256.Sum256(input.UnsignedBody), sha256.Sum256(publicKey)
		if secretHash == locatorHash || secretHash == challengeHash || locatorHash == challengeHash {
			return ErrClaimUnavailable
		}
		claimExpiry := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2InteractiveClaimLifetimeSeconds) * time.Second)
		challengeExpiry := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2PreApprovalChallengeLifetimeSeconds) * time.Second)
		record := claimRecord{ClaimID: claimID.String(), DeviceID: deviceID.String(), KeyID: keyID.String(), SecretDigest: secretHash[:], LocatorDigest: locatorHash[:], PublicKey: publicKey, Fingerprint: keyHash[:], ProposedName: input.ProposedName, ProposedPlacement: input.ProposedPlacement, EndpointUpdateVariant: input.EndpointUpdateVariant, Custody: macOSClaimV2, ChallengeID: challengeID.String(), ChallengePurpose: "preapproval", ChallengeDigest: challengeHash[:], BodyDigest: bodyHash[:], ExpiresAt: claimExpiry, ChallengeExpiresAt: challengeExpiry}
		if err := createPendingClaim(ctx, tx, record, now); err != nil {
			return ErrClaimUnavailable
		}
		result = ClaimInitiationResult{InstanceID: instanceID.String(), ClaimID: claimID.String(), DeviceID: deviceID.String(), KeyID: keyID.String(), ChallengeID: challengeID.String(), ClaimSecret: base64.RawURLEncoding.EncodeToString(secret), LocatorCode: locator, Challenge: base64.RawURLEncoding.EncodeToString(challenge), BodyDigest: bodyHash[:], IssuedAt: now.UTC(), ClaimExpiresAt: claimExpiry.UTC(), ChallengeExpiresAt: challengeExpiry.UTC()}
		return nil
	})
	if err != nil {
		return ClaimInitiationResult{}, err
	}
	return result, nil
}

func validInitiationInput(input ClaimInitiationInput) bool {
	decoded, err := deviceauthv2.DecodeDeviceEnrollmentTransportV2(input.UnsignedBody)
	if err != nil {
		return false
	}
	placement := ""
	switch value := decoded["proposedPlacement"].(type) {
	case nil:
	case string:
		placement = value
	default:
		return false
	}
	return input.EndpointUpdateVariant.Valid() && decoded["messageType"] == "interactive-claim-initiation" && decoded["proposedDeviceName"] == input.ProposedName && placement == input.ProposedPlacement && decoded["endpointUpdateVariant"] == string(input.EndpointUpdateVariant) && decoded["publicKey"] == input.PublicKey
}

func randomBytes(reader io.Reader, size int) ([]byte, error) {
	value := make([]byte, size)
	_, err := io.ReadFull(reader, value)
	return value, err
}

func randomLocator(reader io.Reader) (string, error) {
	output := make([]byte, int(deviceauthv2.DeviceAuthenticationV2LocatorCodeCharacters))
	maximum := big.NewInt(int64(len(locatorAlphabet)))
	for index := range output {
		value, err := rand.Int(reader, maximum)
		if err != nil {
			return "", err
		}
		output[index] = locatorAlphabet[value.Int64()]
	}
	if len(output) == 0 {
		return "", errors.New("empty locator")
	}
	return string(output), nil
}
