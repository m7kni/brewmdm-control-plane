package versionlock

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupbinding"
)

// requireProjectedPair applies to a receipt, or a retry of one, for an
// assignment that came from a group lock. The Mac must still be the pair that
// the assignment was issued to, and the session must have authenticated as it.
// An explicitly seeded assignment has no pair and is unchanged, and a missing
// one is left for the caller to report.
func requireProjectedPair(ctx context.Context, tx pgx.Tx, session deviceauthority.Session, endpointID uuid.UUID, revision int64) error {
	var signed []byte
	err := tx.QueryRow(ctx, `SELECT signed_assignment FROM version_lock_assignments WHERE endpoint_id=$1 AND effective_revision=$2`, endpointID, revision).Scan(&signed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	var document struct {
		SchemaID string `json:"schemaId"`
	}
	if json.Unmarshal(signed, &document) != nil {
		return ErrUnavailable
	}
	var tier string
	switch document.SchemaID {
	case protocol.EffectivePolicySchemaIDV10:
		tier = "projection"
	case protocol.EffectivePolicySchemaIDV12:
		tier = "combined"
	default:
		return nil
	}
	sessionID, err := canonicalid.Read(session.ID)
	if err != nil {
		return ErrUnavailable
	}
	pair, eligibility, err := setupbinding.SessionPair(ctx, tx, pgtype.UUID{Bytes: endpointID, Valid: true}, pgtype.UUID{Bytes: sessionID, Valid: true})
	if err != nil || eligibility == setupbinding.Busy {
		return ErrUnavailable
	}
	if eligibility != setupbinding.Eligible {
		return ErrUnauthorized
	}
	var issued bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_reader_issuances
		WHERE device_id=$1 AND effective_revision=$2 AND tier=$5 AND projection='assigned'
		AND enrolment_id=$3 AND authentication_generation=$4)`, endpointID, revision, pair.Enrolment, pair.Generation, tier).Scan(&issued); err != nil {
		return ErrUnavailable
	}
	if !issued {
		return ErrUnauthorized
	}
	return nil
}
