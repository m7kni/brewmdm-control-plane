package statusfacts

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ProjectionResult keeps a corrupt device document local to that device. SQL
// failures are returned by ReadEnrolments, not mistaken for missing evidence.
type ProjectionResult struct {
	DeviceFacts DeviceFacts
	Err         error
}

// ReadEnrolments reads projections and their report witnesses in two queries,
// independent of fleet size. The caller must hold a repeatable-read (or stronger)
// snapshot, so both queries prove the same authentication generation. Absent or
// old-generation projections are Unreported, just as in ReadEnrolment.
//
// Witness UUIDs are decoded in Go before querying reports: casting malformed
// stored JSON in SQL would abort the batch and hide the other devices' facts.
func ReadEnrolments(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]ProjectionResult, error) {
	result := make(map[uuid.UUID]ProjectionResult, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	type projection struct {
		id                         uuid.UUID
		version                    *int
		raw                        []byte
		current, projected, cursor pgtype.UUID
		witnesses                  []uuid.UUID
	}
	var projections []projection
	reports := map[uuid.UUID]bool{}
	for _, id := range ids {
		result[id] = ProjectionResult{DeviceFacts: Unreported()}
	}
	rows, err := tx.Query(ctx, `SELECT enrolment.id, projection.projection_version, projection.device_facts,
 device.authentication_generation, projection.authentication_generation, projection.last_applied_report_id
 FROM mdm_enrolments enrolment
 JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
 LEFT JOIN mdm_enrolment_device_facts projection ON projection.enrolment_id=enrolment.id
 WHERE enrolment.id=ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p projection
		if err := rows.Scan(&p.id, &p.version, &p.raw, &p.current, &p.projected, &p.cursor); err != nil {
			rows.Close()
			return nil, err
		}
		if p.version == nil || !p.current.Valid || !p.projected.Valid || p.current.Bytes != p.projected.Bytes {
			continue
		}
		_, witnesses, err := decodeProjection(*p.version, p.raw)
		if err != nil {
			result[p.id] = ProjectionResult{Err: err}
			continue
		}
		p.witnesses = witnesses
		for _, id := range witnesses {
			reports[id] = true
		}
		if p.cursor.Valid {
			reports[uuid.UUID(p.cursor.Bytes)] = true
		}
		projections = append(projections, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	reportIDs := make([]uuid.UUID, 0, len(reports))
	for id := range reports {
		reportIDs = append(reportIDs, id)
	}
	type witness struct {
		enrolment  uuid.UUID
		generation pgtype.UUID
	}
	owners := map[uuid.UUID]witness{}
	rows, err = tx.Query(ctx, `SELECT id,enrolment_id,authentication_generation FROM mdm_declaration_status_reports WHERE id=ANY($1::uuid[])`, reportIDs)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id uuid.UUID
		var owner witness
		if err := rows.Scan(&id, &owner.enrolment, &owner.generation); err != nil {
			rows.Close()
			return nil, err
		}
		owners[id] = owner
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, p := range projections {
		belongs := func(id uuid.UUID) bool {
			owner, ok := owners[id]
			current, report := uuid.UUID(p.current.Bytes), uuid.UUID(owner.generation.Bytes)
			return ok && owner.enrolment == p.id && owner.generation.Valid && GenerationCurrent(&current, &report)
		}
		proven := p.cursor.Valid && belongs(uuid.UUID(p.cursor.Bytes))
		for _, id := range p.witnesses {
			proven = proven && belongs(id)
		}
		document, _, err := currentProjection(p.version, p.raw, p.current, p.projected, proven)
		result[p.id] = ProjectionResult{DeviceFacts: document, Err: err}
	}
	return result, nil
}
