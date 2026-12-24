package update

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
)

var (
	ErrInvalidInput = errors.New("endpoint update input is invalid")
	ErrForbidden    = errors.New("endpoint update action is forbidden")
	ErrConflict     = errors.New("endpoint update state conflicts with the request")
	ErrNotFound     = errors.New("endpoint update release was not found")
	ErrUnauthorized = errors.New("endpoint update device session is unauthorized")
	ErrUnavailable  = errors.New("endpoint update service is unavailable")
)

type ManifestVerifier func(endpointupdate.ManifestV1) (bool, error)
type RollbackVerifier func(endpointupdate.RollbackDirectiveV1) (bool, error)

type Service struct {
	pool           *pgxpool.Pool
	appender       audit.Appender
	verify         ManifestVerifier
	verifyRollback RollbackVerifier
	limits         Limits
	pageItems      uint64
}

type Release struct {
	ID      string
	Version string
	Variant Variant
	Rollout Rollout
}

// TerminalOutcome is the closed endpoint-reported result vocabulary for a
// previously assigned update manifest.
type TerminalOutcome string

const (
	TerminalOutcomeApplied TerminalOutcome = "applied"
	TerminalOutcomeFailed  TerminalOutcome = "failed"
)

// TerminalOutcomeReport identifies the precise assigned manifest that reached
// a terminal state. The authenticated device is always derived from the
// session digest; it is intentionally absent from this request shape.
type TerminalOutcomeReport struct {
	ManifestID string
	Outcome    TerminalOutcome
	Failure    *endpointupdate.FailureV1
}

// RefusalReport records an attributable pre-staging failure without changing
// the assignment's state. Repeated reports overwrite the reason and are
// counted by the server on the assignment row.
type RefusalReport struct {
	ManifestID string
	Stage      endpointupdate.FailureStageV1
	Cause      endpointupdate.FailureCauseV1
}

// StageReport identifies the exact assigned manifest whose package passed the
// endpoint's verification and durable staging boundary.
type StageReport struct {
	ManifestID string
}

type Resolution struct {
	Manifest                    SignedManifest
	RollbackDirective           SignedRollbackDirective
	RollbackDestinationManifest SignedManifest
	PollAfterSeconds            uint64
	Assigned                    bool
}

func NewService(pool *pgxpool.Pool, appender audit.Appender, verifier ManifestVerifier, rollbackVerifier RollbackVerifier) *Service {
	return &Service{
		pool: pool, appender: appender, verify: verifier, verifyRollback: rollbackVerifier,
		limits: Limits{
			MaximumConcurrentStagingPerRing:      endpointupdate.EndpointUpdateRolloutV1MaximumConcurrentStagingPerRing,
			AssignmentPollIntervalFloorSeconds:   endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds,
			AutomaticHaltFailureRatioBasisPoints: endpointupdate.EndpointUpdateRolloutV1AutomaticHaltFailureRatioBasisPoints,
			FailureRatioBasisPointsDenominator:   endpointupdate.EndpointUpdateRolloutV1FailureRatioBasisPointsDenominator,
		},
		pageItems: releaseListPresentationPageItems,
	}
}

func StagingManifestVerifier(value endpointupdate.ManifestV1) (bool, error) {
	return endpointupdate.VerifyManifestTestVectorV1(value)
}

func ProductionManifestVerifier(value endpointupdate.ManifestV1) (bool, error) {
	return endpointupdate.VerifyManifestV1(value)
}

func StagingRollbackVerifier(value endpointupdate.RollbackDirectiveV1) (bool, error) {
	return endpointupdate.VerifyRollbackDirectiveTestVectorV1(value)
}

func ProductionRollbackVerifier(value endpointupdate.RollbackDirectiveV1) (bool, error) {
	return endpointupdate.VerifyRollbackDirectiveV1(value)
}

// ConcurrentManifestVerifier dispatches to the verifier selected by the
// manifest's exact root eligibility. CreateRelease independently binds that
// eligibility to its caller-declared release variant.
func ConcurrentManifestVerifier(value endpointupdate.ManifestV1) (bool, error) {
	variant, ok := projectReleaseRootVariant(value.ProjectTrustRootID)
	if !ok {
		return false, nil
	}
	if variant == VariantTest {
		return StagingManifestVerifier(value)
	}
	return ProductionManifestVerifier(value)
}

// ConcurrentRollbackVerifier dispatches to the verifier selected by the
// directive's exact root eligibility. Persistence separately requires both
// referenced manifests to have that same variant.
func ConcurrentRollbackVerifier(value endpointupdate.RollbackDirectiveV1) (bool, error) {
	variant, ok := rollbackRootVariant(value.RollbackTrustRootID)
	if !ok {
		return false, nil
	}
	if variant == VariantTest {
		return StagingRollbackVerifier(value)
	}
	return ProductionRollbackVerifier(value)
}

func ownerIDs(session auth.Session) (uuid.UUID, uuid.UUID, bool) {
	userID, userErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	return userID, sessionID, userErr == nil && sessionErr == nil &&
		userID.String() == session.UserID && sessionID.String() == session.ID && session.Scope == authz.GeneralSession
}

// authorizeFresh resolves the write authority: a fresh browser session, or an
// admitted agent grant issued by an Owner, rechecked in this transaction with
// its token and issuer share-locked until commit.
func authorizeFresh(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, capability authz.Capability) (uuid.UUID, error) {
	if session.AgentGrant != nil {
		userID, err := canonicalid.Read(session.UserID)
		if err != nil || auth.RequireAgentGrant(ctx, tx, session, capability, true) != nil {
			return uuid.Nil, ErrForbidden
		}
		return userID, nil
	}
	userID, sessionID, ok := ownerIDs(session)
	if !ok {
		return uuid.Nil, ErrForbidden
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, userID, sessionID, now, capability); err != nil {
		return uuid.Nil, ErrForbidden
	}
	return userID, nil
}

func parseUUID(value string) (uuid.UUID, bool) {
	parsed, err := canonicalid.Read(value)
	return parsed, err == nil
}

func pgRollout(ctx context.Context, tx pgx.Tx, releaseID uuid.UUID, lock bool) (Release, error) {
	query := `SELECT release.release_version, release.endpoint_update_variant, ring.ring, ring.state
		FROM endpoint_update_releases AS release
		JOIN endpoint_update_rollout_rings AS ring ON ring.release_id = release.id
		WHERE release.id = $1
		ORDER BY CASE ring.ring WHEN 'canary' THEN 1 WHEN 'early' THEN 2 WHEN 'broad' THEN 3 END`
	if lock {
		query += " FOR UPDATE OF release, ring"
	}
	rows, err := tx.Query(ctx, query, releaseID)
	if err != nil {
		return Release{}, ErrUnavailable
	}
	defer rows.Close()
	result := Release{ID: releaseID.String()}
	count := 0
	for rows.Next() {
		var version, variantText, ring, state string
		if rows.Scan(&version, &variantText, &ring, &state) != nil {
			return Release{}, ErrUnavailable
		}
		variant, variantOK := updatevariant.Parse(variantText)
		if !variantOK || result.Version != "" && (result.Version != version || result.Variant != variant) {
			return Release{}, ErrUnavailable
		}
		result.Version = version
		result.Variant = variant
		switch Ring(ring) {
		case RingCanary:
			result.Rollout.Rings.Canary = State(state)
		case RingEarly:
			result.Rollout.Rings.Early = State(state)
		case RingBroad:
			result.Rollout.Rings.Broad = State(state)
		default:
			return Release{}, ErrUnavailable
		}
		count++
	}
	if rows.Err() != nil {
		return Release{}, ErrUnavailable
	}
	if count == 0 {
		return Release{}, ErrConflict
	}
	if count != int(endpointupdate.EndpointUpdateRolloutV1RingCount) || !validRollout(result.Rollout) || result.Version == "" || !result.Variant.Valid() {
		return Release{}, ErrUnavailable
	}
	return result, nil
}

func manifestDigestBytes(value endpointupdate.ManifestV1) ([]byte, error) {
	digest, err := endpointupdate.ManifestDigestV1(value)
	if err != nil {
		return nil, ErrInvalidInput
	}
	decoded, err := base64.RawURLEncoding.DecodeString(digest)
	if err != nil || len(decoded) != sha256.Size {
		return nil, ErrInvalidInput
	}
	return decoded, nil
}

func databaseNow(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now.UTC(), nil
}

func mapStoreError(err error) error {
	if errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrUnavailable) {
		return err
	}
	return ErrUnavailable
}

func validDigest(digest endpoint.SessionTokenDigest) bool { return len(digest) == sha256.Size }
