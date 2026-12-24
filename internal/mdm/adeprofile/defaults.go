package adeprofile

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DefaultSelection identifies the one selected profile, or none.
type DefaultSelection struct {
	ProfileID *string `json:"profileId"`
}

// SetDefault sets or clears an account's default. Setting a profile also
// queues eligible devices from the current sync projection, without calling
// the provider in the administrator's request.
func (s *Service) SetDefault(ctx context.Context, session auth.Session, platform string, profile *string) (DefaultSelection, error) {
	if s == nil || ctx == nil || session.ReadGrant != nil {
		return DefaultSelection{}, ErrForbidden
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return DefaultSelection{}, ErrForbidden
	}
	if session.AgentGrant != nil {
		admitted, ok := auth.AdmittedAgent(ctx)
		if !ok || admitted.UserID != session.UserID || *admitted.AgentGrant != *session.AgentGrant {
			return DefaultSelection{}, ErrForbidden
		}
	}
	if platform != "macos" && platform != "ios" && platform != "ipados" {
		return DefaultSelection{}, ErrInvalid
	}
	var out DefaultSelection
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Before the person's row, as an apply from Git does. The other order
		// deadlocks when one person does both at once.
		if err := lockDefault(ctx, tx, platform); err != nil {
			return err
		}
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
		if err := codeownership.RequireBrowserMutableTx(ctx, tx, DefaultResourceClass, DefaultResourceID(platform)); err != nil {
			return err
		}
		auditCtx := ctx
		if session.AgentGrant != nil {
			auditCtx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
		}
		if err := s.writeDefault(auditCtx, tx, server, platform, profile, actor, now); err != nil {
			return err
		}
		if profile != nil {
			id := aderead.RecordID(*profile)
			out.ProfileID = &id
		}
		return nil
	})
	if err == nil && profile != nil {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	return out, closed(err)
}

// writeDefault changes the stored default, queues what follows from it and
// audits a change.
func (s *Service) writeDefault(ctx context.Context, tx pgx.Tx, server, platform string, profile *string, actor uuid.UUID, now time.Time) error {
	var changed bool
	if profile == nil {
		tag, err := tx.Exec(ctx, `DELETE FROM mdm_ade_profile_defaults WHERE server_id=$1 AND platform=$2`, server, platform)
		if err != nil {
			return err
		}
		changed = tag.RowsAffected() != 0
	} else {
		// Keep the profile active through the setting write. Retirement takes
		// the same row exclusively before checking the current default.
		var active bool
		err := tx.QueryRow(ctx, `SELECT retired_at IS NULL FROM mdm_ade_profiles
 WHERE server_id=$1 AND profile_uuid=$2 AND platform=$3 AND defined_credential_version IS NOT NULL FOR SHARE`, server, *profile, platform).Scan(&active)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !active {
			return ErrNotFound
		}
		tag, err := tx.Exec(ctx, `INSERT INTO mdm_ade_profile_defaults(server_id,platform,profile_uuid) VALUES($1,$2,$3)
 ON CONFLICT(server_id,platform) DO UPDATE SET profile_uuid=EXCLUDED.profile_uuid
 WHERE mdm_ade_profile_defaults.profile_uuid<>EXCLUDED.profile_uuid`, server, platform, *profile)
		if err != nil {
			return err
		}
		changed = tag.RowsAffected() != 0
		if err := adesync.QueueDefaultAssignments(ctx, tx, server, platform, *profile); err != nil {
			return err
		}
	}
	if !changed {
		return nil
	}
	entry, err := audit.NewMDMADEProfileDefaultChanged(actor, uuid.New(), platform, profile != nil, now)
	if err != nil {
		return err
	}
	return s.appender.Append(ctx, tx, entry)
}

// promoteDefaults folds one bounded batch into the same account-wide queue
// as explicit changes, without taking a slot an administrator already owns.
func (r *Runner) promoteDefaults(ctx context.Context, tx pgx.Tx) error {
	server, err := registeredServer(ctx, tx)
	if err != nil || server == "" {
		return err
	}
	var profile string
	err = tx.QueryRow(ctx, `SELECT profile_uuid FROM mdm_ade_default_assignments
 WHERE server_id=$1 AND change_id IS NULL AND NOT EXISTS(
   SELECT 1 FROM mdm_ade_profile_changes WHERE server_id=$1 AND outcome='pending'
 ) ORDER BY profile_uuid,serial_number LIMIT 1`, server).Scan(&profile)
	if errors.Is(err, pgx.ErrNoRows) {
		return r.promoteReturnedDefault(ctx, tx, server)
	}
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT serial_number FROM mdm_ade_default_assignments
 WHERE server_id=$1 AND profile_uuid=$2 AND change_id IS NULL ORDER BY serial_number LIMIT $3`, server, profile, r.limits.AssignmentDevices)
	if err != nil {
		return err
	}
	serials, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(serials) == 0 {
		return err
	}
	id := uuid.New()
	digest, err := requestDigest(id)
	if err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO mdm_ade_profile_changes(id,server_id,kind,profile_uuid,device_count,request_digest,requested_at,outcome)
 VALUES($1,$2,'assign',$3,$4,$5,$6,'pending') ON CONFLICT DO NOTHING`, id, server, profile, len(serials), digest[:], now)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	tag, err = tx.Exec(ctx, `UPDATE mdm_ade_default_assignments SET change_id=$4
 WHERE server_id=$1 AND profile_uuid=$2 AND serial_number=ANY($3::text[]) AND change_id IS NULL`, server, profile, serials, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(serials)) {
		// A competing worker promoted this batch and completed it while this
		// transaction was waiting for the account's pending-change slot.
		return ErrBusy
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_profile_change_devices(change_id,serial_number) SELECT $1,unnest($2::text[])`, id, serials); err != nil {
		return err
	}
	entry, err := audit.NewMDMADEProfileChangeRequested(uuid.Nil, id, "default-assign", len(serials), now)
	if err != nil {
		return err
	}
	return r.appender.Append(ctx, tx, entry)
}

// A returned device takes the same pending slot and goes through the same
// runner. The change ID consumes the Apple add, without repurposing the old
// arrival queue row or its completed change.
func (r *Runner) promoteReturnedDefault(ctx context.Context, tx pgx.Tx, server string) error {
	id, serial, profile, err := adesync.NextReturnedDefault(ctx, tx, server)
	if err != nil || id == uuid.Nil {
		return err
	}
	digest, err := requestDigest(id)
	if err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO mdm_ade_profile_changes(id,server_id,kind,profile_uuid,device_count,request_digest,requested_at,outcome)
 VALUES($1,$2,'assign',$3,1,$4,$5,'pending') ON CONFLICT DO NOTHING`, id, server, profile, digest[:], now)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_profile_change_devices(change_id,serial_number) VALUES($1,$2)`, id, serial); err != nil {
		return err
	}
	entry, err := audit.NewMDMADEProfileChangeRequested(uuid.Nil, id, "default-assign", 1, now)
	if err != nil {
		return err
	}
	return r.appender.Append(ctx, tx, entry)
}
