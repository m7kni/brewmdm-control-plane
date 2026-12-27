// Package onboarding projects and dismisses the setup checklist.
package onboarding

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

var ErrForbidden = errors.New("onboarding access is forbidden")

// DismissCapability is the agent grant capability for dismissing the
// checklist. Both paths require an active Owner or Admin.
const DismissCapability = authz.OperationsCreate

type View struct {
	DeviceEnrolled       bool `json:"deviceEnrolled"`
	ClaimApproved        bool `json:"claimApproved"`
	PolicyActivated      bool `json:"policyActivated"`
	NotificationSink     bool `json:"notificationSink"`
	AdministratorInvited bool `json:"administratorInvited"`
	IdentityConnected    bool `json:"identityConnected"`
	Dismissed            bool `json:"dismissed"`
}

type Service struct {
	pool    *pgxpool.Pool
	auditor audit.Appender
}

func NewService(pool *pgxpool.Pool, auditor audit.Appender) *Service {
	return &Service{pool: pool, auditor: auditor}
}

func (service *Service) Read(ctx context.Context, session auth.Session) (View, error) {
	if service == nil || service.pool == nil || session.ReadGrant != nil || (session.AgentGrant == nil && session.Scope != authz.GeneralSession) {
		return View{}, ErrForbidden
	}
	var view View
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if session.AgentGrant != nil {
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.FleetRead, false); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM managed_endpoints WHERE status = 'active'),
		       EXISTS (SELECT 1 FROM device_enrollment_approvals WHERE decision = 'approved'),
		       EXISTS (SELECT 1 FROM policy_state WHERE current_baseline_revision > 0),
		       EXISTS (SELECT 1 FROM notification_sinks),
		       EXISTS (SELECT 1 FROM users AS other_user WHERE other_user.id <> users.id),
		       EXISTS (SELECT 1 FROM oidc_connections WHERE state = 'active'),
		       EXISTS (SELECT 1 FROM onboarding_checklist_state)
		FROM users JOIN access_assignments a ON a.user_id=users.id AND NOT a.limited AND a.role=ANY($2::text[])
		WHERE users.id = $1 AND users.state = 'active' AND users.removed_at IS NULL`, session.UserID, authz.AdministrativePresets()).Scan(
			&view.DeviceEnrolled, &view.ClaimApproved, &view.PolicyActivated,
			&view.NotificationSink, &view.AdministratorInvited, &view.IdentityConnected, &view.Dismissed,
		)
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, auth.ErrSessionUnavailable) {
		return View{}, ErrForbidden
	}
	if err != nil {
		return View{}, err
	}
	return view, nil
}

func (service *Service) Dismiss(ctx context.Context, session auth.Session) error {
	if service == nil || service.pool == nil || service.auditor == nil || session.ReadGrant != nil || session.Scope != authz.GeneralSession && session.AgentGrant == nil {
		return ErrForbidden
	}
	actor, err := canonicalid.Read(session.UserID)
	if err != nil {
		return ErrForbidden
	}
	return storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// An admitted agent grant is rechecked here; DismissCapability names
		// the grant's authority for this administrative write.
		if session.AgentGrant != nil {
			if err := auth.RequireAgentGrant(ctx, tx, session, DismissCapability, true); err != nil {
				return ErrForbidden
			}
		}
		var allowed bool
		if err := tx.QueryRow(ctx, `SELECT true FROM users u JOIN access_assignments a ON a.user_id=u.id AND NOT a.limited AND a.role=ANY($2::text[])
 WHERE u.id=$1 AND u.state='active' AND u.removed_at IS NULL FOR UPDATE OF u,a`, actor, authz.AdministrativePresets()).Scan(&allowed); err != nil || !allowed {
			return ErrForbidden
		}
		var inserted bool
		if err := tx.QueryRow(ctx, `
			INSERT INTO onboarding_checklist_state (singleton, dismissed_by_owner_user_id, dismissed_at)
			VALUES (true, $1, clock_timestamp())
			ON CONFLICT (singleton) DO NOTHING
			RETURNING true`, actor).Scan(&inserted); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil || !inserted {
			return err
		}
		entry, err := audit.NewOnboardingDismissed(session.UserID)
		if err != nil {
			return err
		}
		return service.auditor.Append(ctx, tx, entry)
	})
}
