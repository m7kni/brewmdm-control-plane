package enrolmentlife

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrLinkInvalid = errors.New("invalid enrolment link request")
	ErrLinkClosed  = errors.New("enrolment link unavailable")
	ErrLinkSignIn  = errors.New("enrolment link requires sign-in")
)

//go:embed link-limits.v1.json
var linkLimitsJSON []byte

// LinkLimits bounds the invitation API independently from profile lifetime.
type LinkLimits struct {
	MaximumLifetimeSeconds int   `json:"maximumLifetimeSeconds"`
	MaximumUses            int32 `json:"maximumUses"`
	PageItems              int   `json:"pageItems"`
	RequestBytes           int64 `json:"requestBytes"`
	IdempotencyKeyMinBytes int   `json:"idempotencyKeyMinimumBytes"`
	IdempotencyKeyMaxBytes int   `json:"idempotencyKeyMaximumBytes"`
}

// EnrolmentLinkLimits returns the invitation API bounds.
func EnrolmentLinkLimits() LinkLimits {
	var limits LinkLimits
	if err := json.Unmarshal(linkLimitsJSON, &limits); err != nil {
		panic(err)
	}
	return limits
}

// LinkSpec is the immutable platform and admission policy of an invitation.
type LinkSpec struct {
	Platform      enrol.Platform `json:"platform"`
	ExpiresAt     time.Time      `json:"expiresAt"`
	MaxUses       *int32         `json:"maxUses"`
	RequireSignIn bool           `json:"requireSignIn"`
}

// Link is the console metadata. It never includes a bearer or a challenge.
type Link struct {
	ID uuid.UUID `json:"id"`
	LinkSpec
	CreatedAt time.Time  `json:"createdAt"`
	CreatedBy uuid.UUID  `json:"createdBy"`
	Uses      int64      `json:"uses"`
	RevokedAt *time.Time `json:"revokedAt"`
}

// LinkPage is a bounded read of the management list at a database clock reading.
type LinkPage struct {
	Items      []Link     `json:"items"`
	Next       *uuid.UUID `json:"next"`
	ObservedAt time.Time  `json:"observedAt"`
}

// LinkRecipient rechecks the portal session in the redemption transaction.
// The returned person is attributed in audit, not made the device custodian.
// An admission refusal from RefuseLinkRecipient is audited after rollback.
type LinkRecipient func(context.Context, pgx.Tx) (uuid.UUID, error)

type linkRecipientRefusal struct {
	error
	user   uuid.UUID
	reason audit.UserEnrolmentRefusal
}

func (refusal linkRecipientRefusal) Unwrap() error { return refusal.error }

// RefuseLinkRecipient carries an identified person's admission decision out of
// the redemption transaction without changing the public outcome.
func RefuseLinkRecipient(user uuid.UUID, reason audit.UserEnrolmentRefusal, outcome error) error {
	return linkRecipientRefusal{error: outcome, user: user, reason: reason}
}

const linkColumns = `id, platform, expires_at, max_uses, require_sign_in, created_at, created_by, uses, revoked_at`

func scanLink(row pgx.Row) (link Link, err error) {
	err = row.Scan(&link.ID, &link.Platform, &link.ExpiresAt, &link.MaxUses, &link.RequireSignIn, &link.CreatedAt, &link.CreatedBy, &link.Uses, &link.RevokedAt)
	return link, err
}

func linkAuthority(ctx context.Context, tx pgx.Tx, actor auth.Session) (uuid.UUID, time.Time, error) {
	user, session, err := auth.OperationIdentity(actor)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	if actor.AgentGrant != nil {
		err := auth.RequireAgentOperation(ctx, tx, user, authz.MDMEnrolmentLinksManage, false)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return uuid.Nil, time.Time{}, ErrForbidden
		}
		if err != nil {
			return uuid.Nil, time.Time{}, err
		}
		now, err := store.DatabaseNow(ctx, tx)
		return user, now, err
	}
	now, err := auth.RequireRoutineEnrollmentSessionCapability(ctx, tx, user, session, authz.MDMEnrolmentLinksManage)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		err = ErrForbidden
	}
	return user, now, err
}

// CreateLink returns the bearer only on the first committed request. A retry
// with the same key and policy returns the original metadata only.
func (s *Service) CreateLink(ctx context.Context, actor auth.Session, key string, spec LinkSpec) (Link, string, error) {
	limits := EnrolmentLinkLimits()
	if (spec.Platform != enrol.PlatformMacOS && spec.Platform != enrol.PlatformIOS) || spec.ExpiresAt.IsZero() ||
		(spec.MaxUses != nil && (*spec.MaxUses < 1 || *spec.MaxUses > limits.MaximumUses)) ||
		len(key) < limits.IdempotencyKeyMinBytes || len(key) > limits.IdempotencyKeyMaxBytes {
		return Link{}, "", ErrLinkInvalid
	}
	spec.ExpiresAt = spec.ExpiresAt.UTC().Truncate(time.Microsecond)
	var link Link
	var token string
	err := store.WithTx(ctx, s.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		user, _, err := linkAuthority(ctx, tx, actor)
		if err != nil {
			return err
		}
		keyDigest := auth.OperationDigest(actor, user.String()+":"+key)
		if err := lockKey(ctx, tx, "brewmdm.mdm-enrolment-link/v1:", keyDigest); err != nil {
			return err
		}
		_, now, err := linkAuthority(ctx, tx, actor)
		if err != nil {
			return err
		}
		link, err = scanLink(tx.QueryRow(ctx, `SELECT `+linkColumns+` FROM mdm_enrolment_links WHERE created_by=$1 AND idempotency_digest=$2`, user, keyDigest[:]))
		if err == nil {
			if link.Platform != spec.Platform || !link.ExpiresAt.Equal(spec.ExpiresAt) || link.RequireSignIn != spec.RequireSignIn || !sameUseLimit(link.MaxUses, spec.MaxUses) {
				return store.ExpectedRollback(ErrConflict)
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !spec.ExpiresAt.After(now) || spec.ExpiresAt.After(now.Add(time.Duration(limits.MaximumLifetimeSeconds)*time.Second)) {
			return store.ExpectedRollback(ErrLinkInvalid)
		}
		var raw [sha256.Size]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return err
		}
		defer clear(raw[:])
		digest := sha256.Sum256(raw[:])
		link, err = scanLink(tx.QueryRow(ctx, `INSERT INTO mdm_enrolment_links(id, platform, expires_at, max_uses, require_sign_in, created_at, created_by, idempotency_digest, token_digest)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+linkColumns,
			uuid.New(), spec.Platform, spec.ExpiresAt, spec.MaxUses, spec.RequireSignIn, now, user, keyDigest[:], digest[:]))
		if err != nil {
			return err
		}
		if err := s.auditLink(ctx, tx, audit.MDMEnrolmentLinkCreated, user, link.ID, now); err != nil {
			return err
		}
		token = base64.RawURLEncoding.EncodeToString(raw[:])
		return nil
	})
	if err != nil {
		return Link{}, "", err
	}
	return link, token, nil
}

func sameUseLimit(a, b *int32) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// ListLinks returns a page ordered by the stable public ID, including closed links.
func (s *Service) ListLinks(ctx context.Context, actor auth.Session, after uuid.UUID) (LinkPage, error) {
	page := LinkPage{Items: []Link{}}
	err := store.WithTx(ctx, s.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, now, err := linkAuthority(ctx, tx, actor)
		if err != nil {
			return err
		}
		page.ObservedAt = now
		limit := EnrolmentLinkLimits().PageItems
		rows, err := tx.Query(ctx, `SELECT `+linkColumns+` FROM mdm_enrolment_links WHERE id>$1 ORDER BY id LIMIT $2`, after, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			link, err := scanLink(rows)
			if err != nil {
				return err
			}
			if len(page.Items) == limit {
				page.Next = &page.Items[limit-1].ID
				break
			}
			page.Items = append(page.Items, link)
		}
		return rows.Err()
	})
	return page, err
}

// RevokeLink stops further profile downloads. An already issued challenge
// still expires on the ordinary per-profile schedule.
func (s *Service) RevokeLink(ctx context.Context, actor auth.Session, id uuid.UUID) error {
	return store.WithTx(ctx, s.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		user, _, err := linkAuthority(ctx, tx, actor)
		if err != nil {
			return err
		}
		var revoked *time.Time
		err = tx.QueryRow(ctx, `SELECT revoked_at FROM mdm_enrolment_links WHERE id=$1 FOR UPDATE`, id).Scan(&revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ExpectedRollback(ErrLinkClosed)
		}
		if err != nil || revoked != nil {
			return err
		}
		_, now, err := linkAuthority(ctx, tx, actor)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_enrolment_links SET revoked_at=$2 WHERE id=$1`, id, now); err != nil {
			return err
		}
		return s.auditLink(ctx, tx, audit.MDMEnrolmentLinkRevoked, user, id, now)
	})
}

func (link Link) available(now time.Time) bool {
	return link.RevokedAt == nil && now.Before(link.ExpiresAt) && (link.MaxUses == nil || link.Uses < int64(*link.MaxUses))
}

// RedeemLink issues the signed OTA profile, consumes one download and appends
// the use event in one transaction. Closing the link and serving a download
// serialise on its row, so a losing request cannot mint a challenge.
func (s *Service) RedeemLink(ctx context.Context, token string, recipient LinkRecipient) ([]byte, error) {
	if len(token) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return nil, ErrLinkClosed
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return nil, ErrLinkClosed
	}
	defer clear(raw)
	digest := sha256.Sum256(raw)
	var profile UserProfile
	err = store.WithTx(ctx, s.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		link, err := scanLink(tx.QueryRow(ctx, `SELECT `+linkColumns+` FROM mdm_enrolment_links WHERE token_digest=$1`, digest[:]))
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ExpectedRollback(ErrLinkClosed)
		}
		if err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if !link.available(now) {
			return store.ExpectedRollback(ErrLinkClosed)
		}
		if link.RequireSignIn && recipient == nil {
			return store.ExpectedRollback(ErrLinkSignIn)
		}
		// Match the portal's custody-before-identity lock order. Do not hold a
		// link lock while waiting for the portal identity or push custody.
		if err := s.LockUserProfileIssuance(ctx, tx); err != nil {
			return err
		}
		var user uuid.UUID
		if link.RequireSignIn {
			if user, err = recipient(ctx, tx); err != nil {
				return store.ExpectedRollback(err)
			}
		}
		link, err = scanLink(tx.QueryRow(ctx, `SELECT `+linkColumns+` FROM mdm_enrolment_links WHERE id=$1 FOR UPDATE`, link.ID))
		if err != nil {
			return err
		}
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if !link.available(now) {
			return store.ExpectedRollback(ErrLinkClosed)
		}
		variant, err := enrol.OTAVariant(link.Platform)
		if err != nil {
			return ErrUnavailable
		}
		profile, err = s.issueOTAProfileTx(ctx, tx, now, variant)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_enrolment_links SET uses=uses+1 WHERE id=$1`, link.ID); err != nil {
			return err
		}
		if err := s.auditLink(ctx, tx, audit.MDMEnrolmentLinkUsed, user, link.ID, now); err != nil {
			return err
		}
		if link.RequireSignIn {
			if current, err := recipient(ctx, tx); err != nil {
				return store.ExpectedRollback(err)
			} else if current != user || current == uuid.Nil {
				return store.ExpectedRollback(ErrLinkSignIn)
			}
		}
		final, err := store.DatabaseNow(ctx, tx)
		if err == nil && (!link.available(final) || !final.Before(profile.ExpiresAt)) {
			return store.ExpectedRollback(ErrLinkClosed)
		}
		return err
	})
	if err != nil {
		clear(profile.Signed)
		var refused linkRecipientRefusal
		if errors.As(err, &refused) {
			if auditErr := s.auditLinkRefusal(ctx, refused); auditErr != nil {
				return nil, ErrUnavailable
			}
		}
		return nil, err
	}
	return profile.Signed, nil
}

func (s *Service) auditLinkRefusal(ctx context.Context, refused linkRecipientRefusal) error {
	return store.WithTx(ctx, s.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		entry, err := audit.NewUserEnrolmentRefused(refused.user, audit.UserEnrolmentStageProfile, refused.reason, now.UTC())
		if err != nil {
			return err
		}
		return s.config.Audit.Append(ctx, tx, entry)
	})
}

func (s *Service) auditLink(ctx context.Context, tx pgx.Tx, name audit.FoundationEventName, user, link uuid.UUID, now time.Time) error {
	entry, err := audit.NewMDMEnrolmentLinkEvent(name, user, link, now)
	if err != nil {
		return err
	}
	return s.config.Audit.Append(ctx, tx, entry)
}
