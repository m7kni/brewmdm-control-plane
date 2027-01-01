package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type Observation struct {
	State              string     `json:"state"`
	Reason             string     `json:"reason"`
	ReportID           string     `json:"reportId"`
	ObservedAt         *time.Time `json:"observedAt"`
	invalidDeclaration bool
}

// Observation describes accepted current-generation device evidence. Native
// workflow state, timestamps alone and an unchanged enrollment UUID never
// manufacture convergence. Unsupported profile attribution stays unknown.
func (s *Service) observeTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, generation uuid.UUID, body Body, present bool, after time.Time) (Observation, error) {
	result := unknownObservation()
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return result, err
	}
	var current uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND d.authentication_generation IS NOT NULL`, enrolment).Scan(&current); errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	} else if err != nil {
		return result, err
	}
	if current != generation {
		return result, nil
	}
	document, available, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, enrolment)
	if err != nil {
		return result, err
	}
	if !available {
		return result, nil
	}
	return s.observeDocument(ctx, tx, enrolment, generation, body, present, after, now, document)
}

func unknownObservation() Observation {
	return Observation{State: "unknown", Reason: "Current generation observation is unavailable."}
}

func (s *Service) observeDocument(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID, body Body, present bool, after, now time.Time, document statusfacts.DeviceFacts) (Observation, error) {
	result := unknownObservation()
	var err error
	fresh := func(at time.Time) bool {
		return !at.After(now) && now.Sub(at) <= secondsBound(s.limits.FactsMaxAgeSeconds)
	}

	if body.Proposal.Kind == ProfileWorkload {
		result.Reason = "Authentication-bound profile installation or removal evidence is unavailable."
		return result, nil
	}
	if body.Proposal.Kind == AppWorkload {
		if body.Application == nil {
			return result, ErrUnavailable
		}
		for _, item := range document.Items {
			if item.StatusItem != "app.managed.list" || item.State != "reported" {
				continue
			}
			var records []struct {
				Identifier string    `json:"identifier"`
				Version    string    `json:"version"`
				State      string    `json:"state"`
				ReportID   string    `json:"reportId"`
				ObservedAt time.Time `json:"observedAt"`
			}
			if json.Unmarshal(item.Value, &records) != nil {
				return result, ErrUnavailable
			}
			for _, record := range records {
				if record.Identifier != body.Application.BundleIdentifier || record.ReportID == "" || (record.ObservedAt.Before(after) || !fresh(record.ObservedAt)) {
					continue
				}
				var accepted time.Time
				if err = tx.QueryRow(ctx, `SELECT received_at FROM mdm_declaration_status_reports WHERE id=$1 AND enrolment_id=$2 AND authentication_generation=$3`, record.ReportID, enrolment, generation).Scan(&accepted); err != nil {
					return result, err
				}
				if accepted.Before(after) {
					continue
				}
				result.ReportID = record.ReportID
				result.ObservedAt = &record.ObservedAt
				if record.State == "managed" && record.Version == body.Application.ExpectedVersion {
					result.State = "present"
					result.Reason = "The current authenticated managed-app report observes the accepted version."
				}
				if !present {
					result.Reason = "Assignment withdrawn; reported application presence is independent of uninstall."
				}
				return result, nil
			}
		}
		return result, nil
	}
	// A raw management.declarations fact is accepted only after the shared typed
	// reader has checked the complete current projection's retained provenance.
	var raw []byte
	var reportID string
	var observed, received time.Time
	err = tx.QueryRow(ctx, `SELECT f.value,f.report_id::text,f.observed_at,r.received_at FROM mdm_declaration_status_facts f JOIN mdm_declaration_status_reports r ON r.id=f.report_id AND r.enrolment_id=f.enrolment_id WHERE f.enrolment_id=$1 AND f.path='management.declarations' AND r.authentication_generation=$2 AND `+statusfacts.UsableStatusFactPredicate("f"), enrolment, generation).Scan(&raw, &reportID, &observed, &received)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if observed.Before(after) || received.Before(after) || !fresh(observed) || !fresh(received) {
		return result, nil
	}
	type declaration struct {
		Identifier  string `json:"identifier"`
		ServerToken string `json:"server-token"`
		Active      bool   `json:"active"`
		Valid       string `json:"valid"`
	}
	var report struct {
		Configurations []declaration `json:"configurations"`
		Activations    []declaration `json:"activations"`
		Assets         []declaration `json:"assets"`
		Management     []declaration `json:"management"`
	}
	if json.Unmarshal(raw, &report) != nil {
		return result, ErrUnavailable
	}
	var token string
	if err = tx.QueryRow(ctx, `SELECT server_token FROM mdm_declaration_revisions WHERE id=$1 AND declaration_id=$2`, body.DeclarationRevisionID, body.DeclarationID).Scan(&token); err != nil {
		return result, err
	}
	found := false
	for class, entries := range map[string][]declaration{"configuration": report.Configurations, "activation": report.Activations, "asset": report.Assets, "management": report.Management} {
		for _, entry := range entries {
			if entry.Identifier != body.DeclarationIdentifier {
				continue
			}
			found = true
			if entry.ServerToken == token && entry.Valid == "invalid" {
				result.invalidDeclaration = true
			}
			if entry.ServerToken == token && statusfacts.DeclarationReportedActive(class, entry.Active) && entry.Valid == "valid" {
				result.State = "present"
				result.Reason = "The current generation reports the exact accepted declaration token active and valid."
				if !entry.Active {
					result.Reason = "The current generation reports the exact accepted management declaration token valid."
				}
			}
		}
	}
	if !present && !found {
		result.Reason = "Assignment withdrawal is materialised; an omitted declaration alone is not a device-causal removal witness."
	}

	result.ReportID = reportID
	result.ObservedAt = &observed
	return result, nil
}

// RefreshObservations is a bounded fair pass over materialised items. Cached
// readback is qualified again by generation and age in every aggregate read.
func (s *Service) RefreshObservations(ctx context.Context, publication string) error {
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	rows, err := s.pool.Query(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_target_heads h ON h.authority_outbox_id=o.id WHERE o.state='materialised' AND ($1='' OR EXISTS(SELECT 1 FROM mdm_cohort_publication_decisions decision WHERE decision.authority_outbox_id=o.id AND decision.publication_id::text=$1)) ORDER BY o.observation_checked_at NULLS FIRST,o.id LIMIT $2`, publication, signedBound(s.limits.PageItems))
	if err != nil {
		return err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	// Commit small groups so a busy target or deadline does not roll back
	// the whole page. On a failed group, retry in order at the old granularity.
	for chunk := range slices.Chunk(ids, 16) {
		if err := s.refreshChunk(ctx, chunk); err != nil {
			if len(chunk) == 1 || ctx.Err() != nil {
				return err
			}
			for i := range chunk {
				if err := s.refreshChunk(ctx, chunk[i:i+1]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

type observationTarget struct {
	ID, Enrolment, Generation uuid.UUID
	Raw                       []byte
	Present                   bool
	After                     time.Time
	Native                    *uuid.UUID
	Current                   bool
	Projection                *uuid.UUID
}

func (s *Service) refreshChunk(ctx context.Context, ids []string) error {
	return store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT o.id,o.enrolment_id,o.authentication_generation,r.body,o.desired_present,o.updated_at,o.native_id,
 EXISTS(SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=o.enrolment_id AND e.enabled AND NOT e.checked_out AND d.authentication_generation=o.authentication_generation),
 p.last_applied_report_id
 FROM unnest($1::text[]) WITH ORDINALITY wanted(id,position)
 JOIN mdm_cohort_outbox o ON o.id=wanted.id::uuid AND o.state='materialised'
 JOIN mdm_cohort_target_heads h ON h.authority_outbox_id=o.id
 JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id
 LEFT JOIN mdm_enrolment_device_facts p ON p.enrolment_id=o.enrolment_id AND p.authentication_generation=o.authentication_generation
 ORDER BY wanted.position`, ids)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[observationTarget])
		if err != nil || len(items) == 0 {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		var current []uuid.UUID
		for _, item := range items {
			if item.Current {
				current = append(current, item.Enrolment)
			}
		}
		documents := map[uuid.UUID]statusfacts.DeviceFacts{}
		if len(current) > 0 {
			err = statusfacts.VisitEnrolmentsWithAvailability(ctx, tx, current, func(id uuid.UUID, doc statusfacts.DeviceFacts, available bool) error {
				if available {
					documents[id] = doc
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		var outbox []uuid.UUID
		var states, reasons, deliveries []string
		var reports, projections []*uuid.UUID
		var times []*time.Time
		for _, item := range items {
			var body Body
			if json.Unmarshal(item.Raw, &body) != nil {
				return ErrUnavailable
			}
			observation := unknownObservation()
			delivery := "unknown"
			if item.Current {
				if doc, ok := documents[item.Enrolment]; ok {
					observation, err = s.observeDocument(ctx, tx, item.Enrolment, item.Generation, body, item.Present, item.After, now, doc)
					if err != nil {
						return err
					}
				}
				delivery, err = s.currentDelivery(ctx, tx, item.Enrolment, body, item.Native, observation, item.Present)
				if err != nil {
					return err
				}
			}
			var report *uuid.UUID
			if canonicalid.Valid(observation.ReportID) {
				id := uuid.MustParse(observation.ReportID)
				report = &id
			}
			outbox = append(outbox, item.ID)
			states = append(states, observation.State)
			reports = append(reports, report)
			times = append(times, observation.ObservedAt)
			reasons = append(reasons, observation.Reason)
			deliveries = append(deliveries, delivery)
			projections = append(projections, item.Projection)
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_cohort_outbox o
 SET observation_state=v.state,observation_report_id=v.report,observation_at=v.observed,observation_reason=v.reason,
 observation_checked_at=clock_timestamp(),delivery_state=v.delivery,observation_projection_id=v.projection
 FROM unnest($1::uuid[],$2::text[],$3::uuid[],$4::timestamptz[],$5::text[],$6::text[],$7::uuid[])
 AS v(id,state,report,observed,reason,delivery,projection)
 WHERE o.id=v.id AND o.state='materialised'`, outbox, states, reports, times, reasons, deliveries, projections)
		return err
	})
}

func (s *Service) deliveryTx(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID, body Body, native *uuid.UUID, observation Observation, present bool) (string, error) {
	var current bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND d.authentication_generation=$2)`, enrolment, generation).Scan(&current); err != nil {
		return "unknown", err
	}
	if !current {
		return "unknown", nil
	}
	return s.currentDelivery(ctx, tx, enrolment, body, native, observation, present)
}

func (s *Service) currentDelivery(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, body Body, native *uuid.UUID, observation Observation, present bool) (string, error) {
	if body.Proposal.Kind == DeclarationWorkload || body.Proposal.Kind == UpdateWorkload {
		if present && body.Proposal.Kind == DeclarationWorkload && observation.invalidDeclaration {
			staged, err := stagedWorkload(ctx, tx, body.Proposal.ID)
			if err != nil {
				return "unknown", err
			}
			if staged {
				return "failed", nil
			}
		}
		if present && observation.State == "present" {
			return "delivered", nil
		}
		return "pending", nil
	}
	if body.Proposal.Kind == ProfileWorkload {
		return "pending", nil
	}
	if !present {
		return "unknown", nil
	}
	if native == nil {
		return "unknown", nil
	}
	var state string
	var status *string
	err := tx.QueryRow(ctx, `SELECT q.state,result.status FROM mdm_enterprise_application_deliveries delivery JOIN mdm_commands command ON command.command_uuid=delivery.command_uuid JOIN mdm_enrolment_queue q ON q.command_id=command.id AND q.enrolment_id=delivery.enrolment_id LEFT JOIN mdm_command_results result ON result.queue_id=q.id AND result.command_id=q.command_id AND result.enrolment_id=q.enrolment_id WHERE delivery.id=$1 AND delivery.enrolment_id=$2`, *native, enrolment).Scan(&state, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "unknown", nil
	}
	if err != nil {
		return "unknown", err
	}
	switch state {
	case "queued", "in_flight":
		return "queued", nil
	case "acknowledged":
		if status == nil || *status != "Acknowledged" {
			return "unknown", nil
		}
		return "delivered", nil
	case "failed", "parked":
		return "failed", nil
	default:
		return "unknown", nil
	}
}
