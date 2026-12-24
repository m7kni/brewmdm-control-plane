package device

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupbinding"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceadmission"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

var (
	ErrDeviceAuthenticationUnavailable = errors.New("device authentication is unavailable")
	ErrDeviceAdmissionExceeded         = errors.New("device authentication admission exceeded")
	// ErrReaderPairRequired refuses the combined reader for a known device whose
	// enrolment pair is not confirmed. The device can still ask for a challenge
	// with a reader that needs no pair.
	ErrReaderPairRequired = errors.New("reader needs a confirmed enrolment pair")
	// ErrReaderPairBusy says that the pair could not be read without waiting.
	ErrReaderPairBusy = errors.New("reader enrolment pair is busy")
)

type preResolutionAdmissionDigest [sha256.Size]byte
type postResolutionAdmissionDigest [sha256.Size]byte

type AuthenticationChallengeRequest struct {
	UnsignedBody []byte
}

type AuthenticationChallenge struct {
	InstanceID      string
	DeviceID        string
	KeyID           string
	ChallengeID     string
	Challenge       string
	ChallengeDigest endpoint.ChallengeDigest
	BodyDigest      endpoint.BodyDigest
	IssuedAt        time.Time
	ExpiresAt       time.Time
}

type AuthenticationChallengeService struct {
	pool   *pgxpool.Pool
	random io.Reader
}

func NewAuthenticationChallengeService(pool *pgxpool.Pool, random io.Reader) *AuthenticationChallengeService {
	if random == nil {
		random = rand.Reader
	}
	return &AuthenticationChallengeService{pool: pool, random: random}
}

func (service *AuthenticationChallengeService) Issue(ctx context.Context, request AuthenticationChallengeRequest) (AuthenticationChallenge, error) {
	if service == nil || service.pool == nil || service.random == nil || len(request.UnsignedBody) == 0 || uint64(len(request.UnsignedBody)) > deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes {
		return AuthenticationChallenge{}, ErrDeviceAuthenticationUnavailable
	}
	raw := bytes.Clone(request.UnsignedBody)
	candidate, err := DecodeAuthenticationCandidate(raw)
	if err != nil {
		return AuthenticationChallenge{}, ErrDeviceAuthenticationUnavailable
	}
	presentedDeviceID, err := parseCanonicalUUID(candidate.DeviceID)
	if err != nil {
		return AuthenticationChallenge{}, ErrDeviceAuthenticationUnavailable
	}
	presentedKeyID, err := parseCanonicalUUID(candidate.KeyID)
	if err != nil {
		return AuthenticationChallenge{}, ErrDeviceAuthenticationUnavailable
	}
	readerCapabilities := append([]string{}, candidate.ReaderCapabilities...)
	var result AuthenticationChallenge
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		deviceQueries := devicedb.New(tx)
		instanceRecord, err := deviceQueries.LockDeviceAdmissionInstance(ctx)
		if err != nil || !instanceRecord.Valid {
			return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
		}
		instanceID := uuid.UUID(instanceRecord.Bytes)
		pre, err := derivePreResolutionAdmissionDigest(instanceID, candidate.DeviceID, candidate.KeyID)
		if err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		post := derivePostResolutionAdmissionDigest(instanceID, presentedDeviceID, presentedKeyID)
		if err := lockAdmissionKeys(ctx, deviceQueries, pre[:], post[:]); err != nil {
			return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
		}
		allowed, err := admissionAllowed(ctx, deviceQueries, pre[:], now)
		if err != nil {
			return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
		}
		if !allowed {
			return store.ExpectedRollback(ErrDeviceAdmissionExceeded)
		}
		locked, err := deviceQueries.LockActiveDeviceKeyForAuthentication(ctx, devicedb.LockActiveDeviceKeyForAuthenticationParams{DeviceID: pgUUID(presentedDeviceID), KeyID: pgUUID(presentedKeyID)})
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ExpectedRollback(ErrDeviceAuthenticationUnavailable)
		}
		if err != nil || !locked.DeviceID.Valid || !locked.KeyID.Valid {
			return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
		}
		if deviceauthv2.ValidLinuxFormulaReaderSetV11(readerCapabilities) {
			var linux bool
			if err := tx.QueryRow(ctx, `SELECT platform='linux' FROM managed_endpoints WHERE id=$1`, locked.DeviceID).Scan(&linux); err != nil || !linux {
				return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
			}
		}
		allowed, err = admissionAllowed(ctx, deviceQueries, post[:], now)
		if err != nil {
			return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
		}
		if !allowed {
			return store.ExpectedRollback(ErrDeviceAdmissionExceeded)
		}
		challengeID, err := uuid.NewRandomFromReader(service.random)
		if err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		challenge, err := randomBytes(service.random, int(deviceauthv2.DeviceAuthenticationV2ChallengeBytes))
		if err != nil {
			return ErrDeviceAuthenticationUnavailable
		}
		challengeDigest := sha256.Sum256(challenge)
		bodyDigest := sha256.Sum256(raw)
		expiresAt := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2AuthenticationChallengeLifetimeSeconds) * time.Second)
		endpointQueries := endpointdb.New(tx)
		if _, err := endpointQueries.SupersedePendingDeviceAuthenticationChallenges(ctx, endpointdb.SupersedePendingDeviceAuthenticationChallengesParams{DeviceID: locked.DeviceID, KeyID: locked.KeyID, Now: pgTime(now)}); err != nil {
			return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
		}
		params := endpointdb.CreateDeviceSessionAuthenticationChallengeParams{
			ID: pgUUID(challengeID), DeviceID: locked.DeviceID, KeyID: locked.KeyID,
			ChallengeDigest: challengeDigest[:], BodyDigest: bodyDigest[:],
			ReaderCapabilities: readerCapabilities,
			IssuedAt:           pgTime(now), ExpiresAt: pgTime(expiresAt),
		}
		combined := deviceauthv2.ValidCombinedReaderSetV10(readerCapabilities)
		paired := combined || deviceauthv2.ValidGroupProjectionReaderSetV8(readerCapabilities)
		if !paired {
			if _, err := endpointQueries.CreateDeviceSessionAuthenticationChallenge(ctx, params); err != nil {
				return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
			}
		}
		binding, eligibility, err := setupbinding.Probe(ctx, tx, locked.DeviceID)
		if err != nil {
			return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
		}
		if paired {
			err := createPairedChallenge(ctx, tx, params, binding)
			switch {
			case err == nil:
			case combined && eligibility == setupbinding.Busy:
				// A lifecycle write holds the channel. The pair may still stand.
				return store.ExpectedRollback(ErrReaderPairBusy)
			case combined && errors.Is(err, ErrReaderPairRequired):
				return store.ExpectedRollback(ErrReaderPairRequired)
			default:
				return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
			}
		} else if binding.Enrolment.Valid {
			if _, err := tx.Exec(ctx, `UPDATE device_authentication_challenges SET setup_enrolment_id=$2,setup_authentication_generation=$3 WHERE id=$1`,
				challengeID, binding.Enrolment, binding.Generation); err != nil {
				return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
			}
		}
		result = AuthenticationChallenge{
			InstanceID: instanceID.String(), DeviceID: presentedDeviceID.String(), KeyID: presentedKeyID.String(),
			ChallengeID: challengeID.String(), Challenge: base64.RawURLEncoding.EncodeToString(challenge),
			ChallengeDigest: challengeDigest[:], BodyDigest: bodyDigest[:], IssuedAt: now.UTC(), ExpiresAt: expiresAt.UTC(),
		}
		return nil
	})
	if err != nil {
		return AuthenticationChallenge{}, err
	}
	return result, nil
}

// createPairedChallenge writes the Mac's pair with the challenge, because a
// paired reader's pair is immutable from the first row. The database refuses
// the row unless the binding is a confirmed pair that still stands, so a Mac
// that is unpaired, ambiguous or busy gets no challenge. ErrReaderPairRequired
// names the first two.
func createPairedChallenge(ctx context.Context, tx pgx.Tx, params endpointdb.CreateDeviceSessionAuthenticationChallengeParams, binding setupbinding.Binding) error {
	if !binding.Enrolment.Valid || !binding.Generation.Valid {
		return ErrReaderPairRequired
	}
	var paired bool
	if err := tx.QueryRow(ctx, `SELECT reader_pair_matches($1,$2,$3)`, params.DeviceID, binding.Enrolment, binding.Generation).Scan(&paired); err != nil {
		return store.QueryFailure(err, ErrDeviceAuthenticationUnavailable)
	}
	if !paired {
		return ErrReaderPairRequired
	}
	_, err := tx.Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,reader_capabilities,issued_at,expires_at,setup_enrolment_id,setup_authentication_generation)
		VALUES($1,$2,$3,$4,$5,'device-session','pending',$6,$7,$8,$9,$10)`, params.ID, params.DeviceID, params.KeyID, params.ChallengeDigest, params.BodyDigest,
		params.ReaderCapabilities, params.IssuedAt, params.ExpiresAt, binding.Enrolment, binding.Generation)
	return err
}

func derivePreResolutionAdmissionDigest(instanceID uuid.UUID, deviceID, keyID string) (preResolutionAdmissionDigest, error) {
	parsedDeviceID, err := parseCanonicalUUID(deviceID)
	if err != nil {
		return preResolutionAdmissionDigest{}, err
	}
	parsedKeyID, err := parseCanonicalUUID(keyID)
	if err != nil {
		return preResolutionAdmissionDigest{}, err
	}
	return preResolutionAdmissionDigest(admissionDigest("brewmdm.device-admission.pre.v1", instanceID, parsedDeviceID, parsedKeyID)), nil
}

func derivePostResolutionAdmissionDigest(instanceID, deviceID, keyID uuid.UUID) postResolutionAdmissionDigest {
	return postResolutionAdmissionDigest(admissionDigest("brewmdm.device-admission.post.v1", instanceID, deviceID, keyID))
}

func admissionDigest(domain string, instanceID, deviceID, keyID uuid.UUID) [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte(domain))
	hash.Write([]byte{0})
	hash.Write(instanceID[:])
	hash.Write(deviceID[:])
	hash.Write(keyID[:])
	var output [sha256.Size]byte
	copy(output[:], hash.Sum(nil))
	return output
}

func lockAdmissionKeys(ctx context.Context, queries *devicedb.Queries, pre, post []byte) error {
	if err := queries.LockDeviceAdmissionKey(ctx, pre); err != nil {
		return err
	}
	return queries.LockDeviceAdmissionKey(ctx, post)
}

func admissionAllowed(ctx context.Context, queries *devicedb.Queries, digest []byte, now time.Time) (bool, error) {
	state, err := queries.GetDeviceAdmissionState(ctx, digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil || !state.ExpiresAt.Valid {
		return false, err
	}
	if state.Failures < 0 {
		return false, nil
	}
	return !state.ExpiresAt.Time.After(now) || state.Failures < int32(deviceadmission.DeviceAdmissionFailedProofAttempts), nil
}

func parseCanonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, errors.New("identity is not canonical"))
}

func pgUUID(value uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: value, Valid: true}
}

func pgTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}

func randomBytes(reader io.Reader, size int) ([]byte, error) {
	value := make([]byte, size)
	_, err := io.ReadFull(reader, value)
	return value, err
}
