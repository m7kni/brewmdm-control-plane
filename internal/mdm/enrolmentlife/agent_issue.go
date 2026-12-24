package enrolmentlife

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// RateLimitedError reports that an agent credential has issued as many
// enrolment profiles as its window allows. RetryAfter is in whole seconds.
type RateLimitedError struct{ RetryAfter int }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("MDM enrolment profile issuance limited for %d seconds", e.RetryAfter)
}

// issueAuthority accepts the routine browser lifecycle authority or an
// admitted agent credential that carries the enrolment profile grant.
func issueAuthority(ctx context.Context, tx pgx.Tx, r IssueRequest) (time.Time, error) {
	actor, delegated := auth.AdmittedAgent(ctx)
	if !delegated {
		return requireBrowserLifecycleRequest(ctx, tx, r)
	}
	if r.OwnerUserID == uuid.Nil || r.SessionID != uuid.Nil || r.IdempotencyDigest == [32]byte{} || r.RequestFingerprint == [32]byte{} || actor.UserID != r.OwnerUserID.String() {
		return time.Time{}, ErrForbidden
	}
	if err := auth.RequireAgentEnrolmentProfileGrant(ctx, tx, actor); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, ErrForbidden
		}
		return time.Time{}, ErrUnavailable
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now.UTC(), nil
}

// agentIdempotencyDigest gives each credential its own idempotency namespace,
// so a key never matches a browser's or another credential's issuance.
func agentIdempotencyDigest(digest [32]byte, token uuid.UUID) [32]byte {
	return sha256.Sum256([]byte("brewmdm.mdm-profile-issue.agent-idempotency/v1\x00" + token.String() + "\x00" + string(digest[:])))
}

// requireAgentIssueBudget counts this credential's committed issuances in the
// window. The caller holds the onboarding lock that serialises every issuance,
// so concurrent requests cannot each see the last free place.
func requireAgentIssueBudget(ctx context.Context, tx pgx.Tx, token uuid.UUID, now time.Time) error {
	window := agentIssueLimits.window()
	var issued int
	var oldest *time.Time
	err := tx.QueryRow(ctx, `SELECT count(*),min(receipt.issued_at) FROM mdm_profile_issuance_receipts AS receipt
JOIN api_token_audit_events AS credential_use ON credential_use.id=receipt.agent_use_id
WHERE credential_use.actor_token_id=$1 AND receipt.issued_at>$2`, token, now.Add(-window)).Scan(&issued, &oldest)
	if err != nil {
		return ErrUnavailable
	}
	if issued < agentIssueLimits.ProfilesPerWindow || oldest == nil {
		return nil
	}
	return &RateLimitedError{RetryAfter: max(int(oldest.Add(window).Sub(now).Seconds())+1, 1)}
}

// IssuedProfile is one issued enrolment profile as the console lists it. It
// carries no profile bytes, challenge or digest.
type IssuedProfile struct {
	IssuanceID uuid.UUID `json:"issuanceId"`
	IssuedAt   time.Time `json:"issuedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	// State is "unused", "used", "expired", or "withdrawn" when the issuing
	// credential lost its grant before a device used the profile.
	State               string    `json:"state"`
	IssuedByOwnerUserID uuid.UUID `json:"issuedByOwnerUserId"`
	IssuedByOwnerName   *string   `json:"issuedByOwnerName"`
	// Credential names the agent credential that issued the profile. Null is a
	// browser session.
	Credential *IssuingCredential `json:"credential"`
	// RetryNotBefore is the observed hold deadline for the caller's latest
	// browser download, when retained evidence ties its refusal to a live timed
	// hold. The refused identity is not revoked, but the profile file's SCEP
	// challenge is single use, so a reinstall needs a fresh download.
	RetryNotBefore *time.Time `json:"retryNotBefore,omitempty"`
}

// IssuingCredential identifies an agent credential without bearer material.
type IssuingCredential struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// ListIssued returns the newest issued enrolment profiles. A browser session
// needs identity.manage; an agent credential sees only the profiles it issued.
func (s *Service) ListIssued(ctx context.Context, actor auth.Session) ([]IssuedProfile, error) {
	if s == nil || s.config.Pool == nil {
		return nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := s.config.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, ErrUnavailable
	}
	if err := auth.RequireActorCapabilityRead(ctx, tx, actor, now, authz.IdentityManage); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return nil, ErrForbidden
		}
		return nil, ErrUnavailable
	}
	var own *uuid.UUID
	if actor.AgentGrant != nil {
		own = &actor.AgentGrant.TokenID
	}
	rows, err := tx.Query(ctx, `SELECT receipt.id,receipt.issued_at,receipt.expires_at,
 CASE WHEN challenge.consumed_at IS NOT NULL THEN 'used'
  WHEN challenge.expires_at<=$1 THEN 'expired'
  ELSE 'unused' END,
 receipt.actor_user_id,owner.display_name,token.id,token.name,receipt.agent_use_id
FROM mdm_profile_issuance_receipts AS receipt
JOIN mdm_scep_challenges AS challenge ON challenge.digest=receipt.challenge_sha256
JOIN users AS owner ON owner.id=receipt.actor_user_id
LEFT JOIN api_token_audit_events AS credential_use ON credential_use.id=receipt.agent_use_id
LEFT JOIN api_tokens AS token ON token.id=credential_use.actor_token_id
WHERE $2::uuid IS NULL OR token.id=$2
ORDER BY receipt.issued_at DESC,receipt.id DESC LIMIT $3`, now, own, agentIssueLimits.ListedProfiles)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	profiles := []IssuedProfile{}
	uses := map[uuid.UUID]uuid.UUID{}
	latestBrowser := -1
	for rows.Next() {
		var profile IssuedProfile
		var tokenID, useID *uuid.UUID
		var tokenName *string
		if err := rows.Scan(&profile.IssuanceID, &profile.IssuedAt, &profile.ExpiresAt, &profile.State, &profile.IssuedByOwnerUserID, &profile.IssuedByOwnerName, &tokenID, &tokenName, &useID); err != nil {
			return nil, ErrUnavailable
		}
		profile.IssuedAt, profile.ExpiresAt = profile.IssuedAt.UTC(), profile.ExpiresAt.UTC()
		if latestBrowser < 0 && own == nil && useID == nil && profile.IssuedByOwnerUserID.String() == actor.UserID {
			latestBrowser = len(profiles)
		}
		if tokenID != nil && tokenName != nil && useID != nil {
			profile.Credential = &IssuingCredential{ID: *tokenID, Name: *tokenName}
			uses[profile.IssuanceID] = *useID
		}
		profiles = append(profiles, profile)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	rows.Close()
	if latestBrowser >= 0 && profiles[latestBrowser].State == "used" {
		last := &profiles[latestBrowser]
		last.RetryNotBefore, err = profileRetryNotBefore(ctx, tx, last.IssuanceID, now)
		if err != nil {
			return nil, ErrUnavailable
		}
	}
	// An unused profile follows its credential's grant, as its use does.
	live := map[uuid.UUID]bool{}
	for i, profile := range profiles {
		if profile.Credential == nil || profile.State != "unused" {
			continue
		}
		held, known := live[profile.Credential.ID]
		if !known {
			err := auth.RequireEnrolmentProfileIssuer(ctx, tx, profile.IssuedByOwnerUserID, profile.Credential.ID, uses[profile.IssuanceID], false)
			if err != nil && !errors.Is(err, auth.ErrSessionUnavailable) {
				return nil, ErrUnavailable
			}
			held = err == nil
			live[profile.Credential.ID] = held
		}
		if !held {
			profiles[i].State = "withdrawn"
		}
	}
	return profiles, nil
}
