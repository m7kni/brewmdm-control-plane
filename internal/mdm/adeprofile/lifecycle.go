package adeprofile

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Releases offers the pinned public release first, followed by older releases
// and point releases at which the accepted Setup Assistant panes change.
func (s *Service) Releases(ctx context.Context, session auth.Session, platform string) (ReleaseCatalogue, error) {
	out := ReleaseCatalogue{Platform: platform}
	err := s.read(ctx, session, func(pgx.Tx, time.Time, string) error {
		// The public release pin is documented in docs/apple-beta-support.md.
		switch platform {
		case "macos":
			out.Releases = []Release{{27, 2}, {27, 0}, {26, 1}, {26, 0}, {15, 4}, {15, 0}, {14, 0}, {13, 0}, {12, 0}, {11, 0}, {10, 15}}
		case "ios", "ipados":
			out.Releases = []Release{{27, 2}, {27, 0}, {26, 0}, {18, 4}, {18, 0}, {17, 0}, {16, 0}, {15, 0}, {14, 0}, {13, 0}}
		default:
			return ErrInvalid
		}
		return nil
	})
	return out, err
}

// Retire hides an unused locally defined profile. It retains the definition,
// the first actor, time and any exact agent use, and all enrolment evidence.
// Nothing is sent to Apple.
func (s *Service) Retire(ctx context.Context, session auth.Session, profile string) error {
	if s == nil || ctx == nil || session.ReadGrant != nil {
		return ErrForbidden
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return ErrForbidden
	}
	if session.AgentGrant != nil {
		admitted, ok := auth.AdmittedAgent(ctx)
		if !ok || admitted.UserID != session.UserID || *admitted.AgentGrant != *session.AgentGrant {
			return ErrForbidden
		}
	}
	return closed(store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if session.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, WriteCapability, true)
		} else {
			err = auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, now, WriteCapability)
		}
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		server, err := registeredServer(ctx, tx)
		if err != nil {
			return err
		}
		if server == "" {
			return ErrNoToken
		}
		// Default selection, sync's default snapshot and both assignment paths
		// hold a share lock on this row before recording work.
		var retired bool
		err = tx.QueryRow(ctx, `SELECT retired_at IS NOT NULL FROM mdm_ade_profiles
 WHERE server_id=$1 AND profile_uuid=$2 AND defined_credential_version IS NOT NULL FOR UPDATE`, server, profile).Scan(&retired)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || retired {
			return err
		}
		var configured, inUse bool
		err = tx.QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM mdm_ade_profile_defaults WHERE server_id=$1 AND profile_uuid=$2),
 EXISTS (SELECT 1 FROM mdm_ade_devices WHERE server_id=$1 AND NOT deleted AND document->>'profile_uuid'=$2 AND document->>'profile_status' IN ('assigned','pushed')) OR
 EXISTS (SELECT 1 FROM mdm_ade_default_assignments WHERE server_id=$1 AND profile_uuid=$2 AND change_id IS NULL) OR
 EXISTS (SELECT 1 FROM mdm_ade_profile_changes WHERE server_id=$1 AND profile_uuid=$2 AND outcome='pending') OR
 EXISTS (SELECT 1 FROM mdm_ade_assignment_intents i WHERE i.server_id=$1 AND i.profile_uuid=$2
 AND NOT EXISTS (SELECT 1 FROM mdm_ade_assignment_completions c WHERE c.intent_id=i.intent_id)) OR
 EXISTS (SELECT 1 FROM mdm_ade_profile_assignments a JOIN mdm_ade_devices d USING (server_id,serial_number)
 WHERE a.server_id=$1 AND a.profile_uuid=$2 AND a.state='SUCCESS' AND NOT d.deleted
 AND a.observed_at > to_timestamp(d.effective_second) + make_interval(secs => d.effective_nanosecond / 1e9::double precision))`, server, profile).Scan(&configured, &inUse)
		if err != nil {
			return err
		}
		if configured {
			return ErrProfileIsDefault
		}
		if inUse {
			return ErrProfileInUse
		}
		tag, err := tx.Exec(ctx, `UPDATE mdm_ade_profiles SET retired_at=$3, retired_by=$4, retired_by_agent_use_id=$5
 WHERE server_id=$1 AND profile_uuid=$2 AND retired_at IS NULL`, server, profile, now, actor, session.AgentUseID())
		if err == nil && tag.RowsAffected() != 1 {
			return ErrUnavailable
		}
		return err
	}))
}
