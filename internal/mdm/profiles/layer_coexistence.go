package profiles

import (
	"context"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// InteractiveProfileOverlapCause identifies a layer candidate whose claims
// cannot coexist with material an interactive offer may have installed.
const InteractiveProfileOverlapCause = "interactive-profile-overlap"

const activeProfileAssignment = `(a.desired_present OR a.transition_state<>'absent' OR a.blocking_predecessor_queue_id IS NOT NULL OR EXISTS(
 SELECT 1 FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue q ON q.id=ownership.queue_id
 WHERE ownership.assignment_id=a.id AND q.state IN ('queued','in_flight')))`

// InteractiveLayerClaims records material an active offer could still have
// installed. An offer without a device observation is not proof of absence.
// Only the separate Login Window and PPPC domains are currently bounded here.
// Opaque preferences and other product claims cannot be inferred to be disjoint
// just from distinct profile identifiers or Apple payload types.
type InteractiveLayerClaims struct {
	LegacyDirect bool
	material     []coexistenceClaim
}

// ReadInteractiveLayerClaimsTx reads both direct-profile barriers under the
// target mutation scope also held by the offer writer.
func ReadInteractiveLayerClaimsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID) (InteractiveLayerClaims, error) {
	var result InteractiveLayerClaims
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return result, err
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments a
 WHERE a.enrolment_id=$1 AND a.owner='direct' AND a.presentation='automatic' AND `+activeProfileAssignment+`)`, enrolment).Scan(&result.LegacyDirect); err != nil || result.LegacyDirect {
		return result, err
	}
	var err error
	result.material, err = readCoexistenceClaims(ctx, tx, enrolment, "direct", "interactive")
	return result, err
}

// ConflictsWithProfile checks actual deliverable bytes, including generated
// units whose payload identities differ from their source uploads.
func (c InteractiveLayerClaims) ConflictsWithProfile(raw []byte) bool {
	return conflictsWithMaterial(c.material, raw)
}

// ConflictsWithAbsence checks explicit layer tombstones. Retracting a layer is
// not a tombstone and may still withdraw its own material.
func (c InteractiveLayerClaims) ConflictsWithAbsence(key string) bool {
	for _, claim := range c.material {
		if claim.payloadType == "" || (claim.payloadType == pppcCoexistenceType && strings.HasPrefix(key, "pppc/")) {
			return true
		}
		if encoded, ok := strings.CutPrefix(key, "opaque/profile/"); ok {
			identifier, err := url.PathUnescape(encoded)
			if err != nil || strings.EqualFold(identifier, claim.identifiers[0]) {
				return true
			}
		}
	}
	return false
}

func requireInteractiveLayerCoexistenceTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, profile Profile) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	material, err := readCoexistenceClaims(ctx, tx, enrolment, "layer", "automatic")
	if err != nil {
		return err
	}
	if conflictsWithMaterial(material, profile.Raw) {
		return ErrConflict
	}
	return nil
}

func readCoexistenceClaims(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, owner, presentation string) ([]coexistenceClaim, error) {
	// Include earlier routed bytes: a device may have installed a previous
	// revision without reporting its effect. The whole active assignment stays
	// in scope until terminal absence, including its outstanding commands.
	rows, err := tx.Query(ctx, `WITH active AS (
 SELECT a.id,a.desired_profile_id,a.effective_profile_id FROM mdm_profile_assignments a
 WHERE a.enrolment_id=$1 AND a.owner=$2 AND a.presentation=$3 AND `+activeProfileAssignment+`
), material AS (
 SELECT id,desired_profile_id AS profile_id FROM active WHERE desired_profile_id IS NOT NULL
 UNION SELECT id,effective_profile_id FROM active WHERE effective_profile_id IS NOT NULL
 UNION SELECT a.id,action.profile_id FROM active a JOIN mdm_profile_route_actions action ON action.assignment_id=a.id
)
SELECT DISTINCT profile.raw_profile FROM active a LEFT JOIN material ON material.id=a.id
 LEFT JOIN mdm_profiles profile ON profile.id=material.profile_id`, enrolment, owner, presentation)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var claims []coexistenceClaim
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		claims = append(claims, coexistenceFootprint(raw))
	}
	return claims, rows.Err()
}

const pppcCoexistenceType = "com.apple.TCC.configuration-profile-policy"

type coexistenceClaim struct {
	payloadType string
	identifiers [2]string // profile first, payload second
	uuids       [2]string
}

func coexistenceFootprint(raw []byte) coexistenceClaim {
	profile, err := parseProfilePlist(raw)
	if err != nil || len(profile.payloads) != 1 {
		return coexistenceClaim{}
	}
	payload := profile.payloads[0]
	if payload.payloadType != pppcCoexistenceType && payload.payloadType != "com.apple.loginwindow" {
		return coexistenceClaim{}
	}
	identifier, _ := stringField(payload.value, "PayloadIdentifier")
	payloadUUID, _ := stringField(payload.value, "PayloadUUID")
	payloadUUID, _ = normaliseUUID(payloadUUID)
	return coexistenceClaim{
		payloadType: payload.payloadType,
		identifiers: [2]string{profile.identifier, identifier}, uuids: [2]string{profile.uuid, payloadUUID},
	}
}

func conflictsWithMaterial(material []coexistenceClaim, raw []byte) bool {
	if len(material) == 0 {
		return false
	}
	candidate := coexistenceFootprint(raw)
	for _, other := range material {
		if candidate.payloadType == "" || other.payloadType == "" || candidate.payloadType == other.payloadType {
			return true
		}
		for _, i := range candidate.identifiers {
			for _, j := range other.identifiers {
				if strings.EqualFold(i, j) {
					return true
				}
			}
		}
		for _, i := range candidate.uuids {
			for _, j := range other.uuids {
				if i == j {
					return true
				}
			}
		}
	}
	return false
}
