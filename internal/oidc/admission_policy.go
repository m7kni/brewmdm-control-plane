package oidc

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Role provenance recorded on a just-in-time user (#1667).
const roleSourceJIT = "jit"

// admitUnknownSubject is the startup-bound composition's admission of a subject
// with no active identity. The policy row is share-locked, so a concurrent
// policy change serialises with this login. Just-in-time admission is off by
// default; an identity that exists in any state (a disabled binding) is never
// recreated or reinstated. SCIM-managed and reserved subjects cannot reach
// here: SCIM correlates through an identity row, and the reserved subject is
// refused before the lookup.
func admitUnknownSubject(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, identity Identity) error {
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT jit_enabled FROM oidc_admission_policy WHERE singleton FOR SHARE`).Scan(&enabled); err != nil {
		return unavailable(obs.CauseIdentityLookupFailed)
	}
	if !enabled {
		return unavailable(obs.CauseJITProvisioningDisabled)
	}
	var seen bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oidc_identities WHERE connection_id = $1 AND subject = $2)`, connectionID, identity.Subject).Scan(&seen); err != nil {
		return unavailable(obs.CauseIdentityLookupFailed)
	}
	if seen {
		return unavailable(obs.CauseUserInactive)
	}
	return nil
}

// insertJITUser creates the user of a just-in-time admission. The legacy
// composition keeps its roleless user; the startup-bound one admits an Auditor
// whose role came from just-in-time admission. A zero id takes the default.
func insertJITUser(ctx context.Context, tx pgx.Tx, id uuid.UUID, startupBound bool) pgx.Row {
	var userID any
	if id != uuid.Nil {
		userID = id
	}
	if startupBound {
		return tx.QueryRow(ctx, `WITH person AS (INSERT INTO users (id) VALUES (COALESCE($1::uuid, gen_random_uuid())) RETURNING id)
INSERT INTO access_assignments (user_id,role,role_source,limited) SELECT id,$2,$3,false FROM person RETURNING user_id`, userID, string(authz.Auditor), roleSourceJIT)
	}
	return tx.QueryRow(ctx, `INSERT INTO users (id) VALUES (COALESCE($1::uuid, gen_random_uuid())) RETURNING id`, userID)
}

// jitPermitted reads, outside the login transaction and only to decide whether
// to prepare a display snapshot for an unknown subject, whether it could be
// admitted. The login transaction re-reads the policy under its lock.
func (service *Service) jitPermitted(ctx context.Context, claimed claimedAuthorization) bool {
	if service.startupBinding == nil {
		return claimed.connection.JITEnabled
	}
	var enabled bool
	err := service.pool.QueryRow(ctx, `SELECT jit_enabled FROM oidc_admission_policy WHERE singleton`).Scan(&enabled)
	return err == nil && enabled && !errors.Is(err, pgx.ErrNoRows)
}
