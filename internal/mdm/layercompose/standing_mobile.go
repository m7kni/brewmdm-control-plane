package layercompose

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func validExclusionGroups(ids []uuid.UUID) bool {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil || uint64(len(ids)) > limits.Rules {
		return false
	}
	seen := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		if id == uuid.Nil || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func canonicalExclusionGroups(ids []uuid.UUID) []uuid.UUID {
	ordered := slices.Clone(ids)
	slices.SortFunc(ordered, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return ordered
}

func checkStandingExclusionGroups(ctx context.Context, tx pgx.Tx, session auth.Session, ids []uuid.UUID, lock bool) error {
	if len(ids) == 0 {
		return nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err := auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.OperationsCreate, authz.DeviceGroupsRead, lock); err != nil {
		return standingReadFailure(err)
	}
	query := `SELECT id FROM device_groups WHERE id=ANY($1::uuid[]) ORDER BY id`
	if lock {
		query += ` FOR KEY SHARE`
	}
	rows, err := tx.Query(ctx, query, ids)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	if len(found) != len(ids) {
		return ErrConflict
	}
	return nil
}

func standingReadFailure(err error) error {
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// StandingMobilePreview counts enrolments currently in scope and those removed
// by group exclusions. It does not assert precedence, installation or future eligibility.
type StandingMobilePreview struct {
	Eligible int `json:"eligible"`
	Excluded int `json:"excluded"`
}

// PreviewStandingMobile reads the saved profile and current audience in one
// snapshot without authoring a claim or reserving its targets.
func (a *Authoring) PreviewStandingMobile(ctx context.Context, session auth.Session, profile uuid.UUID, exclusions []uuid.UUID) (StandingMobilePreview, error) {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil || a == nil || a.pool == nil || profile == uuid.Nil || !validExclusionGroups(exclusions) {
		return StandingMobilePreview{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(limits.OperationTimeoutSeconds)*time.Second) // #nosec G115 -- the limits reader bounds the duration.
	defer cancel()
	var result StandingMobilePreview
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsCreate); err != nil {
			return standingReadFailure(err)
		}
		if err := auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.OperationsCreate, authz.FleetRead, false); err != nil {
			return standingReadFailure(err)
		}
		if err := requireLayerScopeTx(ctx, tx, session, "all-devices", uuid.Nil, uuid.Nil, exclusions, authz.FleetRead); err != nil {
			return err
		}
		if err := checkStandingExclusionGroups(ctx, tx, session, exclusions, false); err != nil {
			return err
		}
		raw, err := a.readStandingLibraryProfile(ctx, tx, profile)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT e.id,mdm_profile_matches_excluded_group(e.id,$1::uuid[]) AS excluded
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device' AND d.platform='ios'
 ORDER BY e.id LIMIT $2`, exclusions, limits.Targets+1)
		if err != nil {
			return err
		}
		type member struct {
			ID       uuid.UUID
			Excluded bool
		}
		members, err := pgx.CollectRows(rows, pgx.RowToStructByPos[member])
		if err != nil {
			return err
		}
		if uint64(len(members)) > limits.Targets {
			return ErrConflict
		}
		valid := make(map[schema.Target]bool)
		for _, member := range members {
			input, found, err := profiles.ReadLayerRouteInputsTx(ctx, tx, member.ID, a.routing)
			if err != nil {
				return err
			}
			if !found {
				continue
			}
			decision, err := profiles.SelectRoute(input)
			if err != nil {
				return err
			}
			platform, err := profiles.StandingProfilePlatformTx(ctx, tx, member.ID, input, decision)
			if err != nil {
				return err
			}
			if platform != "ios" {
				continue
			}
			if _, cached := valid[input.Target]; !cached {
				_, err := a.validator.Validate(raw, input.Target)
				valid[input.Target] = err == nil
			}
			if !valid[input.Target] {
				continue
			}
			if member.Excluded {
				result.Excluded++
			} else {
				result.Eligible++
			}
		}
		return nil
	})
	return result, err
}
