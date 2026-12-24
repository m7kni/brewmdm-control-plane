package declarative

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type declarationDispatch struct {
	assignmentID pgtype.UUID
	revisionID   pgtype.UUID
}

type assignedDeclaration struct {
	mdmdb.GetMDMDeclarativeManifestRow
	dispatch declarationDispatch
}

func encodeAssignedDeclaration(row assignedDeclaration, body []byte, class string) (Response, error) {
	response, err := encodeDeclarationResponse(storedPayload{row.DeclarationClass, row.DeclarationType, row.Identifier, row.ServerToken, body}, class)
	if err == nil {
		response.dispatch = row.dispatch
	}
	return response, err
}

// recordDispatch records the last payload response written for an exact stored
// assignment and revision. It is not evidence that the device received or
// applied the response. The generation comes from signed admission, never from
// a fresh lookup after serving. Losing evidence must not change the response.
func (engine *PostgresEngine) recordDispatch(ctx context.Context, dispatch declarationDispatch, enrolment uuid.UUID, channel string, generation uuid.UUID) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if _, err := engine.pool.Exec(ctx, `INSERT INTO mdm_declaration_dispatches (assignment_id, revision_id, authentication_generation)
SELECT assignment.id, revision.id, device.authentication_generation
FROM mdm_declaration_assignments assignment
JOIN mdm_declaration_revisions revision ON revision.declaration_id = assignment.declaration_id
JOIN mdm_enrolments enrolment ON enrolment.id = assignment.enrolment_id
JOIN mdm_devices device ON device.device_channel_id = enrolment.device_channel_id
WHERE assignment.id = $1 AND revision.id = $2 AND enrolment.id = $3
  AND device.device_channel_id = $4 AND device.authentication_generation = $5
ON CONFLICT (assignment_id, revision_id, authentication_generation) DO UPDATE
SET sent_at = GREATEST(mdm_declaration_dispatches.sent_at, EXCLUDED.sent_at)`, dispatch.assignmentID, dispatch.revisionID, enrolment, channel, generation); err != nil {
		obs.Logger(ctx).WarnContext(ctx, "declaration dispatch evidence unavailable")
	}
}
