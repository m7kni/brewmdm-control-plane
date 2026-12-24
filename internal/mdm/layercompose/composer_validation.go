package layercompose

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// reusedProfileUUID checks previously materialised bytes, including a queued
// install not yet observed on the device. Group preflight uses current members;
// evaluation repeats the check for the actual target, including carried or new
// members. Neither check depends on the incoming profile identifier.
func reusedProfileUUID(ctx context.Context, tx pgx.Tx, enrolment, group uuid.UUID, profile profiles.Profile) (bool, error) {
	var reused bool
	err := tx.QueryRow(ctx, `WITH targets AS (
 SELECT $1::uuid AS enrolment_id WHERE $1 IS NOT NULL
 UNION ALL
 SELECT m.enrolment_id FROM device_groups g
 JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 WHERE g.id=$2::uuid
 UNION ALL
 SELECT e.id FROM device_groups g
 JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 JOIN mdm_agent_device_correlations c ON c.agent_device_id=m.endpoint_id AND c.status='verified'
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id AND e.enrolment_type='device'
 WHERE g.id=$2::uuid
)
SELECT EXISTS(
 SELECT 1 FROM targets t
 JOIN mdm_profile_assignments assignment ON assignment.enrolment_id=t.enrolment_id
 JOIN mdm_profile_route_actions action ON action.assignment_id=assignment.id
 JOIN mdm_profiles prior ON prior.id=action.profile_id
 WHERE prior.profile_uuid=$3::uuid AND prior.raw_sha256<>$4
)`, nullableUUID(enrolment), nullableUUID(group), profile.ProfileUUID, profile.RawSHA256[:]).Scan(&reused)
	return reused, err
}

// rejectedClaim records only the assignment revision that failed validation,
// not every claim that was withheld with it.
type rejectedClaim struct {
	AssignmentID uuid.UUID `json:"assignmentId"`
	Revision     int64     `json:"revision"`
	Reason       string    `json:"reason"`
}

func (r *rejectedClaim) Error() string { return r.Reason }
func (r *rejectedClaim) Unwrap() error { return profiles.ErrInvalidProfile }

// Validate all selected bytes against the locked target BEFORE inserting a
// selected evaluation or retiring any profile generation. An unsupported key
// is a committed rejected outcome, never a partially published generation.
func validateCandidateUnits(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, input profiles.RouteInputs, winners []layering.Selected, source map[string]layerClaim, offers profiles.InteractiveLayerClaims) error {
	validator, err := profiles.NewValidator(16 << 20)
	if err != nil {
		return err
	}
	var pppc []profiles.LayerPPPCEntry
	var pppcSource layerClaim
	offerOverlap := func(claim layerClaim) *rejectedClaim {
		return &rejectedClaim{AssignmentID: claim.id, Revision: claim.revision, Reason: profiles.InteractiveProfileOverlapCause}
	}
	for _, entry := range winners {
		claim, exists := source[entry.Source.AssignmentID]
		if entry.Desired != "present" {
			if offers.ConflictsWithAbsence(entry.Key) {
				return offerOverlap(claim)
			}
			continue
		}
		if !exists || claim.profileID == nil {
			return profiles.ErrInvalidProfile
		}
		if strings.HasPrefix(entry.Key, "pppc/") {
			var item profiles.LayerPPPCEntry
			if json.Unmarshal(entry.Value, &item) != nil || item.Key != entry.Key {
				return profiles.ErrInvalidProfile
			}
			pppc = append(pppc, item)
			pppcSource = claim
			continue
		}
		profile, err := validator.Validate(claim.raw, input.Target)
		if compileInvalid(err) {
			return &rejectedClaim{AssignmentID: claim.id, Revision: claim.revision, Reason: profiles.ProfileInvalidForTargetCause}
		}
		if err != nil {
			return err
		}
		if profile.ProfileIdentifier != claim.identifier || !bytes.Equal(profile.RawSHA256[:], claim.rawDigest) {
			return profiles.ErrInvalidProfile
		}
		if offers.ConflictsWithProfile(profile.Raw) {
			return offerOverlap(claim)
		}
		// ProfileList exposes UUID, not bytes. Never reuse a historical UUID
		// for different bytes, even across A→B→C generations: a stale A
		// inventory could otherwise falsely establish C's device effect.
		reused, err := reusedProfileUUID(ctx, tx, enrolment, uuid.Nil, profile)
		if err != nil {
			return err
		}
		if reused {
			return &rejectedClaim{AssignmentID: claim.id, Revision: claim.revision, Reason: profiles.ProfileUUIDReusedCause}
		}
	}
	if len(pppc) > 0 {
		raw, _, _, err := profiles.CompilePPPC(enrolment, pppc)
		if err != nil {
			return err
		}
		if _, err := validator.Validate(raw, input.Target); err != nil {
			return err
		}
		if offers.ConflictsWithProfile(raw) {
			return offerOverlap(pppcSource)
		}
	}
	return nil
}

func compileInvalid(err error) bool {
	return errors.Is(err, profiles.ErrInvalidProfile) || errors.Is(err, profiles.ErrSignedProfile)
}
