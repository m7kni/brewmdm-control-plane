package betaprogramme

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// ErrReofferIncomplete means the catalogue snapshot committed but at least
// one bound device could not be moved onto replacement material. The next
// authoritative refresh tries again.
var ErrReofferIncomplete = errors.New("beta programme reoffer incomplete")

// rotationReofferer is the catalogue store step that follows an authoritative
// snapshot. PostgresCatalogue implements it.
type rotationReofferer interface {
	ReofferRotated(context.Context, CatalogueBinding) (int, error)
}

var _ rotationReofferer = (*PostgresCatalogue)(nil)

// ReofferRotated moves each device whose current private beta declaration
// names withdrawn material onto the current material for the same programme
// scope of this connection, and answers how many it moved. Each device goes
// through OfferRevision in its own transaction, so a device that no longer
// qualifies (choice retired, ADE assignment gone, enrolment or authentication
// generation changed) is skipped and keeps what it has. A programme Apple
// withdrew has no replacement, so nothing is offered for it.
func (s *PostgresCatalogue) ReofferRotated(ctx context.Context, b CatalogueBinding) (int, error) {
	if !ade.ValidServerIdentifier(b.ServerID) || b.CredentialRevision == uuid.Nil {
		return 0, ErrNotCurrent
	}
	rows, err := s.pool.Query(ctx, `SELECT binding.choice_id, replacement.id, binding.enrolment_id,
 binding.authentication_generation, declaration.identifier
FROM mdm_beta_revision_bindings AS binding
JOIN mdm_declarations AS declaration
  ON declaration.id=binding.declaration_id AND declaration.current_revision_id=binding.revision_id
JOIN mdm_declaration_assignments AS assignment
  ON assignment.declaration_id=declaration.id AND assignment.enrolment_id=binding.enrolment_id
JOIN mdm_enrolments AS enrolment ON enrolment.id=binding.enrolment_id
JOIN mdm_devices AS device
  ON device.device_channel_id=enrolment.device_channel_id
 AND device.authentication_generation=binding.authentication_generation
JOIN mdm_beta_publication_material AS withdrawn ON withdrawn.id=binding.material_id
JOIN mdm_beta_publication_choices AS choice ON choice.id=binding.choice_id
JOIN mdm_beta_publication_material AS replacement
  ON replacement.server_id=choice.server_id AND replacement.credential_revision=choice.credential_revision
 AND replacement.operating_system=choice.operating_system AND replacement.seeding_period=choice.seeding_period
 AND replacement.withdrawn_at IS NULL
WHERE choice.server_id=$1 AND choice.credential_revision=$2 AND choice.active
  AND withdrawn.withdrawn_at IS NOT NULL
  AND declaration.declaration_class=$3 AND declaration.declaration_type=$4
ORDER BY binding.enrolment_id, declaration.identifier`, b.ServerID, b.CredentialRevision, betaDeclarationClass, betaDeclarationType)
	if err != nil {
		return 0, ErrUnavailable
	}
	offers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RevisionOffer, error) {
		offer := RevisionOffer{Candidate: Candidate{ServerID: b.ServerID, CredentialVersion: b.CredentialRevision}}
		err := row.Scan(&offer.ChoiceID, &offer.MaterialID, &offer.EnrolmentID, &offer.AuthenticationGeneration, &offer.DeclarationIdentifier)
		return offer, err
	})
	if err != nil {
		return 0, ErrUnavailable
	}
	moved, incomplete := 0, false
	for _, offer := range offers {
		if ctx.Err() != nil {
			return moved, ErrReofferIncomplete
		}
		switch _, err := OfferRevision(ctx, s.pool, offer); {
		case err == nil:
			moved++
		case errors.Is(err, ErrNotCurrent):
		default:
			incomplete = true
		}
	}
	if incomplete {
		return moved, ErrReofferIncomplete
	}
	return moved, nil
}
