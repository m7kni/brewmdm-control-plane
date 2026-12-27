package advisory

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var ErrRiskInput = errors.New("invalid vulnerability risk acceptance")
var ErrRiskScope = errors.New("vulnerability risk scope not found")

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// RiskAcceptance names a CVE and optionally narrows it by exact Homebrew
// package, device group, or both. An omitted scope means the whole fleet.
type RiskAcceptance struct {
	AdvisoryID      string
	PackageKind     string
	PackageIdentity string
	GroupID         string
	Reason          string
	ExpiresAt       time.Time
}

// AcceptRisk saves the Owner's decision and its audit event atomically.
func (service *Service) AcceptRisk(ctx context.Context, session auth.Session, input RiskAcceptance) (string, error) {
	if service == nil || service.pool == nil {
		return "", ErrUnavailable
	}
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return "", ErrForbidden
	}
	var group *uuid.UUID
	if input.GroupID != "" {
		id, err := canonicalid.Read(input.GroupID)
		if err != nil {
			return "", ErrRiskInput
		}
		group = &id
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if !cveID.MatchString(input.AdvisoryID) || input.Reason == "" || strings.IndexByte(input.Reason, 0) >= 0 ||
		(input.PackageKind == "") != (input.PackageIdentity == "") ||
		(input.PackageKind != "" && input.PackageKind != "formula" && input.PackageKind != "cask") ||
		strings.IndexByte(input.PackageIdentity, 0) >= 0 {
		return "", ErrRiskInput
	}
	id := uuid.New()
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var credential uuid.UUID
		if session.AgentGrant != nil {
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.IdentityManage, true); err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return ErrUnavailable
			}
			credential = session.AgentGrant.TokenID
		} else if err := auth.RequireAdministrativeSession(ctx, tx, session.UserID, session.ID); err != nil {
			if errors.Is(err, auth.ErrOwnerSessionForbidden) || errors.Is(err, auth.ErrOwnerSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		expires := input.ExpiresAt.UTC().Truncate(time.Microsecond)
		if !expires.After(now) {
			return ErrRiskInput
		}
		var found bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM advisory_findings finding WHERE finding.advisory_id = $1
			AND finding.refresh_id = (SELECT id FROM advisory_refreshes ORDER BY completed_at DESC, id DESC LIMIT 1)
			AND advisory_risk_scope_matches(NULLIF($2,''), NULLIF($3,''), $4,
				finding.device_id, finding.kind, finding.tap_key, finding.token, $5)
		)`, input.AdvisoryID, input.PackageKind, input.PackageIdentity, group, now).Scan(&found); err != nil {
			return ErrUnavailable
		}
		if !found {
			return ErrRiskScope
		}
		if _, err := tx.Exec(ctx, `INSERT INTO advisory_risk_acceptances
			(id, advisory_id, package_kind, package_identity, group_id, reason, accepted_at, expires_at)
			VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),$5,$6,$7,$8)`, id, input.AdvisoryID, input.PackageKind, input.PackageIdentity, group, input.Reason, now, expires); err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewAdvisoryRiskAccepted(actor, sid, credential, id)
		if err != nil {
			return ErrUnavailable
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return id.String(), nil
}
