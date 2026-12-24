package statusfacts

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type EnrolmentFacts struct {
	EnrolmentID string      `json:"enrolmentId"`
	DeviceFacts DeviceFacts `json:"deviceFacts"`
	// Available is false when DeviceFacts is the synthetic all-unreported
	// document of an enrolment with no projection for its current
	// authentication generation. It is not part of the wire shape.
	Available bool `json:"-"`
}

// provenanceColumns validates every retained item/list witness and the applied
// cursor in the same statement snapshot as the generation and document reads.
// SQL ownership checks precede closed Go document decoding; malformed current
// documents fail closed, while legacy/old generations are simply unavailable.
// When all non-null witnesses are the cursor, one report lookup proves them
// all. A document that retained earlier values still needs every witness.
const provenanceColumns = `projection.projection_version,projection.device_facts,
 device.authentication_generation,projection.authentication_generation,
 CASE WHEN device.authentication_generation IS NOT NULL
 AND projection.authentication_generation=device.authentication_generation THEN
 CASE WHEN (jsonb_path_query_array(projection.device_facts,'$.items[*].reportId') ||
            jsonb_path_query_array(projection.device_facts,'$.items[*].value[*].reportId'))
            <@ jsonb_build_array(projection.last_applied_report_id, NULL)
 THEN EXISTS (SELECT 1 FROM mdm_declaration_status_reports r
   WHERE r.id=projection.last_applied_report_id AND r.enrolment_id=enrolment.id
   AND r.authentication_generation=device.authentication_generation)
 ELSE NOT EXISTS (
 SELECT 1 FROM (
 SELECT projection.last_applied_report_id::text AS id
 UNION
 SELECT value #>> '{}' FROM jsonb_path_query(projection.device_facts,'$.items[*].reportId') value WHERE value <> 'null'::jsonb
 UNION
 SELECT value #>> '{}' FROM jsonb_path_query(projection.device_facts,'$.items[*].value[*].reportId') value WHERE value <> 'null'::jsonb
 ) witness
 LEFT JOIN mdm_declaration_status_reports report
 ON report.id=witness.id::uuid AND report.enrolment_id=enrolment.id
 AND report.authentication_generation=device.authentication_generation
 WHERE report.id IS NULL
 ) END ELSE true END`

// ReadEnrolmentWithAvailability returns observed only for a proven current
// projection, including a valid applied-report witness for an empty document.
func ReadEnrolmentWithAvailability(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID) (DeviceFacts, bool, error) {
	var version *int
	var raw []byte
	var current, projected pgtype.UUID
	var proven bool
	err := tx.QueryRow(ctx, `SELECT `+provenanceColumns+`
 FROM mdm_enrolments enrolment
 JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
 LEFT JOIN mdm_enrolment_device_facts projection ON projection.enrolment_id=enrolment.id
 WHERE enrolment.id=$1`, enrolmentID).Scan(&version, &raw, &current, &projected, &proven)
	if errors.Is(err, pgx.ErrNoRows) {
		return Unreported(), false, nil
	}
	if err != nil {
		return DeviceFacts{}, false, err
	}
	return currentProjection(version, raw, current, projected, proven)
}

// VisitEnrolmentsWithAvailability is ReadEnrolmentWithAvailability for many
// enrolments in one statement, so it needs no repeatable-read snapshot.
// It decodes bounded batches and calls visit serially for existing enrolments.
// The visitor must not use tx.
func VisitEnrolmentsWithAvailability(ctx context.Context, tx pgx.Tx, enrolmentIDs []uuid.UUID, visit func(enrolmentID uuid.UUID, document DeviceFacts, available bool) error) error {
	rows, err := tx.Query(ctx, `SELECT enrolment.id,`+provenanceColumns+`
 FROM mdm_enrolments enrolment
 JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
 LEFT JOIN mdm_enrolment_device_facts projection ON projection.enrolment_id=enrolment.id
 WHERE enrolment.id=ANY($1::uuid[])`, enrolmentIDs)
	if err != nil {
		return err
	}
	return visitProjections(rows, false, func(_, id uuid.UUID, doc DeviceFacts, available bool) error {
		return visit(id, doc, available)
	})
}

func ReadEnrolment(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID) (DeviceFacts, error) {
	document, _, err := ReadEnrolmentWithAvailability(ctx, tx, enrolmentID)
	return document, err
}

func currentProjection(version *int, raw []byte, current, projected pgtype.UUID, proven bool) (DeviceFacts, bool, error) {
	if version == nil || !current.Valid || !projected.Valid || current.Bytes != projected.Bytes {
		return Unreported(), false, nil
	}
	document, err := decodeDocument(*version, raw)
	if err != nil {
		return DeviceFacts{}, false, err
	}
	if !proven {
		return DeviceFacts{}, false, errors.New("typed status provenance does not belong to current enrolment generation")
	}
	document, err = withoutStoredServerTokens(upgradeValidated(document)) // Decode has validated it.
	return document, err == nil, err
}

// withoutStoredServerTokens removes the asset server token that a projection
// stored before ingest stopped retaining it. A token is an unsalted hash of the
// declaration payload text, so no read of the typed document may return one.
// The key is dropped by name through the same projection that validates a read.
func withoutStoredServerTokens(document DeviceFacts) (DeviceFacts, error) {
	// The caller's document is not modified: Items is copied before any value is replaced.
	masked := DeviceFacts{SchemaVersion: document.SchemaVersion, Items: append([]Item(nil), document.Items...)}
	for index, item := range document.Items {
		if item.Kind != "background-tasks" || item.State == "unreported" {
			continue
		}
		var elements []map[string]json.RawMessage
		if json.Unmarshal(item.Value, &elements) != nil || elements == nil {
			return DeviceFacts{}, errors.New("invalid typed background-task list")
		}
		for _, element := range elements {
			launchd, present := element["launchd"]
			if !present {
				continue
			}
			projected, ok := projectBackgroundLaunchd(launchd, false)
			if !ok {
				return DeviceFacts{}, errors.New("invalid typed background-task registration")
			}
			element["launchd"] = projected
		}
		value, err := json.Marshal(elements)
		if err != nil {
			return DeviceFacts{}, err
		}
		masked.Items[index].Value = value
	}
	return masked, nil
}

// Shared validation applies the same closed document, version, byte and retained
// provenance rules to both direct and batched reads. Ownership is checked by the
// caller in the same transaction; a globally existing report ID is insufficient.
func decodeDocument(version int, raw []byte) (DeviceFacts, error) {
	document, err := Decode(raw)
	if err != nil {
		return DeviceFacts{}, err
	}
	if version != document.SchemaVersion {
		return DeviceFacts{}, errors.New("typed status row/document version disagreement")
	}
	return document, nil
}

// Only the two-query reader needs to extract witness IDs here. The other
// readers have already checked ownership in the statement that read the row.
func decodeProjection(version int, raw []byte) (DeviceFacts, []uuid.UUID, error) {
	document, err := decodeDocument(version, raw)
	if err != nil {
		return DeviceFacts{}, nil, err
	}
	ids := map[uuid.UUID]bool{}
	for _, item := range document.Items {
		if item.ReportID != nil {
			id, err := canonicalid.Read(*item.ReportID)
			if err != nil {
				return DeviceFacts{}, nil, err
			}
			ids[id] = true
		}
		if IsList(item.Kind) && item.State != "unreported" {
			var records []struct {
				ReportID string `json:"reportId"`
			}
			if err := json.Unmarshal(item.Value, &records); err != nil {
				return DeviceFacts{}, nil, err
			}
			for _, record := range records {
				id, err := canonicalid.Read(record.ReportID)
				if err != nil {
					return DeviceFacts{}, nil, err
				}
				ids[id] = true
			}
		}
	}
	reports := make([]uuid.UUID, 0, len(ids))
	for id := range ids {
		reports = append(reports, id)
	}
	return document, reports, nil
}

// Correlation is observational selection, never authorization. Count candidates
// before reading projections so missing/malformed evidence cannot hide ambiguity.
func ReadCorrelatedMany(ctx context.Context, tx pgx.Tx, endpointIDs []uuid.UUID) (map[uuid.UUID]EnrolmentFacts, error) {
	result := map[uuid.UUID]EnrolmentFacts{}
	if len(endpointIDs) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, correlatedManySQL, endpointIDs)
	if err != nil {
		return nil, err
	}
	err = visitCorrelated(rows, func(endpoint uuid.UUID, facts EnrolmentFacts) {
		result[endpoint] = facts
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

const correlatedManySQL = `WITH links AS (
 SELECT agent_device_id, min(device_channel_id) AS device_channel_id
 FROM mdm_agent_device_correlations
 WHERE agent_device_id=ANY($1::uuid[]) AND status IN ('verified','high')
 GROUP BY agent_device_id HAVING count(*)=1 AND bool_and(status='verified')
), eligible AS (
 SELECT links.agent_device_id, e.id, e.device_channel_id,
        count(*) OVER (PARTITION BY links.agent_device_id) AS channels
 FROM links JOIN mdm_enrolments e USING (device_channel_id)
 JOIN mdm_enrolment_declarative_state state ON state.enrolment_id=e.id
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
)
 SELECT enrolment.agent_device_id,enrolment.id,` + provenanceColumns + `
 FROM eligible enrolment
 JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
 LEFT JOIN mdm_enrolment_device_facts projection ON projection.enrolment_id=enrolment.id
 WHERE enrolment.channels=1`

// QueueCorrelatedMany reads the same facts as ReadCorrelatedMany with other
// projections in one batch. The callback runs when the batch is consumed.
func QueueCorrelatedMany(batch *pgx.Batch, endpointIDs []uuid.UUID, visit func(uuid.UUID, EnrolmentFacts)) {
	if len(endpointIDs) == 0 {
		return
	}
	batch.Queue(correlatedManySQL, endpointIDs).Query(func(rows pgx.Rows) error { return visitCorrelated(rows, visit) })
}

func visitCorrelated(rows pgx.Rows, visit func(uuid.UUID, EnrolmentFacts)) error {
	return visitProjections(rows, true, func(endpoint, enrolment uuid.UUID, document DeviceFacts, available bool) error {
		visit(endpoint, EnrolmentFacts{EnrolmentID: enrolment.String(), DeviceFacts: document, Available: available})
		return nil
	})
}

// Decode independent documents concurrently. Only the caller touches rows or
// runs visit. Limit the batch by both count and bytes so an unusually large
// document cannot multiply the working set by the size of the fleet.
func visitProjections(rows pgx.Rows, correlated bool, visit func(uuid.UUID, uuid.UUID, DeviceFacts, bool) error) error {
	defer rows.Close()
	type projection struct {
		endpoint, enrolment uuid.UUID
		document            DeviceFacts
		available           bool
		err                 error
	}
	var batch [16]projection
	var wg sync.WaitGroup
	for {
		n, size := 0, 0
		for n < len(batch) && size < MaximumDocumentBytes && rows.Next() {
			row := &batch[n]
			var version *int
			var raw []byte
			var current, projected pgtype.UUID
			var proven bool
			fields := []any{&row.endpoint, &row.enrolment, &version, &raw, &current, &projected, &proven}
			if !correlated {
				fields = fields[1:]
			}
			if err := rows.Scan(fields...); err != nil {
				wg.Wait()
				return err
			}
			size += len(raw)
			n++
			wg.Go(func() {
				row.document, row.available, row.err = currentProjection(version, raw, current, projected, proven)
			})
		}
		wg.Wait()
		if n == 0 {
			return rows.Err()
		}
		for _, row := range batch[:n] {
			if row.err != nil {
				return row.err
			}
			if err := visit(row.endpoint, row.enrolment, row.document, row.available); err != nil {
				return err
			}
		}
		clear(batch[:n])
	}
}
