package setupprogress

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// RequiredSoftwareReader evaluates the catalogue items assigned to an
// enrolment in the caller's transaction; *pkgcatalogue.Service is the one
// production reader, so this read and the assignment page share one rule.
type RequiredSoftwareReader interface {
	RequiredSoftwareTx(context.Context, pgx.Tx, uuid.UUID, time.Time, int) ([]pkgcatalogue.RequiredSoftware, bool, error)
}

var _ RequiredSoftwareReader = (*pkgcatalogue.Service)(nil)

// Service reads setup progress. It writes nothing and queues nothing.
type Service struct {
	pool     *pgxpool.Pool
	software RequiredSoftwareReader
	limits   Limits
}

func NewService(pool *pgxpool.Pool, software RequiredSoftwareReader) (*Service, error) {
	if pool == nil || software == nil {
		return nil, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, software: software, limits: limits}, nil
}

// ForEnrolment reads the setup tasks of one Mac's device enrolment. Any other
// enrolment is ErrNotFound: setup tasks are defined for a Mac only.
func (s *Service) ForEnrolment(ctx context.Context, session auth.Session, enrolmentID string) (Progress, error) {
	id, err := canonical(enrolmentID)
	if err != nil {
		return Progress{}, err
	}
	return s.read(ctx, session, func(context.Context, pgx.Tx) (uuid.UUID, error) { return id, nil })
}

// ForDevice reads the setup tasks of the enrolment an agent device is
// correlated with. A device without a unique correlated Mac enrolment is ErrNotFound.
func (s *Service) ForDevice(ctx context.Context, session auth.Session, deviceID string) (Progress, error) {
	device, err := canonical(deviceID)
	if err != nil {
		return Progress{}, err
	}
	return s.read(ctx, session, func(ctx context.Context, tx pgx.Tx) (uuid.UUID, error) {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `SELECT e.id FROM mdm_agent_device_correlations c
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id AND e.user_channel_id IS NULL AND e.enrolment_type='device'
 WHERE c.agent_device_id=$1 AND c.status='verified'
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
  WHERE other.agent_device_id=c.agent_device_id AND other.device_channel_id<>c.device_channel_id AND other.status IN ('verified','high'))`, device).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, ErrNotFound
		}
		return id, err
	})
}

func canonical(value string) (uuid.UUID, error) {
	id, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, ErrInvalid
	}
	return id, nil
}

// read authorises fleet.read and reads every task in one repeatable-read
// snapshot, so the tasks never disagree about the generation.
func (s *Service) read(ctx context.Context, session auth.Session, resolve func(context.Context, pgx.Tx) (uuid.UUID, error)) (Progress, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return Progress{}, ErrForbidden
	}
	var out Progress
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return err
		}
		id, err := resolve(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.progress(ctx, tx, id, now.UTC())
		return err
	})
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound), errors.Is(err, ErrInvalid):
		return Progress{}, err
	}
	return Progress{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
}

func (s *Service) progress(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) (Progress, error) {
	enrolment, channel, generation, err := readEnrolment(ctx, tx, id)
	if err != nil {
		return Progress{}, err
	}
	out := Progress{EnrolmentID: id.String(), GenerationStartedAt: enrolment.startedAt, ReadAt: now, LastContactAt: enrolment.lastContact}
	if enrolment.startedAt != nil {
		value := uuid.UUID(generation.Bytes).String()
		out.Generation = &value
	}
	agent, err := s.readAgent(ctx, tx, id, channel, generation, now)
	if err != nil {
		return Progress{}, err
	}
	if generation.Valid {
		out.HomebrewSequence, err = appinstall.ReadAgentPackageSequenceTx(ctx, tx, id, uuid.UUID(generation.Bytes))
		if err != nil {
			return Progress{}, err
		}
		for _, step := range out.HomebrewSequence {
			if step.Step == appinstall.StepAgent && step.State == appinstall.SequenceHeld && step.Reason != nil {
				agent.held, agent.required = *step.Reason, true
			}
		}
	}
	out.AgentRequired = agent.required
	contact := contacts{management: enrolment.lastContact}
	task := func(name string, v verdict, step string, source string, software *Software) {
		at := v.at
		if at != nil {
			utc := at.UTC()
			at = &utc
		}
		entry := Task{Task: name, State: v.state, Reason: v.reason, NextStep: step, EvidencedAt: at, Software: software}
		if source != "" {
			entry.Source = &source
		}
		out.Tasks = append(out.Tasks, entry)
	}
	heard := func(v verdict) verdict { return silence(v, contact, now, s.limits.NoContact) }

	enrolled := judgeEnrolment(enrolment)
	ready := enrolled.state == StateDone
	enrolled = heard(enrolled)
	task(TaskEnrolment, enrolled, nextSteps[enrolled.reason], "", nil)

	// Nothing after enrolment is judged until this generation is enrolled:
	// evidence from before a wipe must not complete a task, and a queue that
	// Authenticate cleared is not a failure.
	blocked := verdict{state: StateWaiting, reason: ReasonWaitingForEnrolment}
	if enrolled.state == StateUnknown {
		blocked = enrolled
	}
	agentTask := blocked
	agentSource := ""
	if ready || !agent.required {
		agentTask = judgeAgent(agent)
		if agentTask.reason == ReasonAgentContacted {
			at := agentTask.at.UTC()
			out.AgentLastContactAt = &at
			agentSource = SourceAgent
		}
	}
	agentTask = heard(agentTask)
	task(TaskAgent, agentTask, nextSteps[agentTask.reason], agentSource, nil)

	if !ready {
		task(TaskPolicy, blocked, nextSteps[blocked.reason], "", nil)
		task(TaskSoftware, blocked, nextSteps[blocked.reason], "", nil)
		return out, nil
	}
	var evidence policyEvidence
	if !agent.required {
		evidence, err = readManagementPolicy(ctx, tx, id, now)
		if err != nil {
			return Progress{}, err
		}
	}
	acknowledged, source := judgePolicy(agent, evidence)
	acknowledged = heard(acknowledged)
	task(TaskPolicy, acknowledged, nextSteps[acknowledged.reason], source, nil)

	candidates, truncated, err := s.readSoftware(ctx, tx, id, now)
	if err != nil {
		return Progress{}, err
	}
	for index := range candidates {
		candidates[index].verdict = heard(candidates[index].verdict)
	}
	picked, observed := leastAdvanced(candidates)
	if picked < 0 {
		none := verdict{state: StateNotRequired, reason: ReasonSoftwareNotAssigned}
		task(TaskSoftware, none, nextSteps[none.reason], "", nil)
		return out, nil
	}
	item := candidates[picked]
	task(TaskSoftware, item.verdict, softwareNextStep(item.verdict, item.source), item.source, &Software{
		Name: item.name, BundleIdentifier: item.bundle, ExpectedVersion: item.expected, ObservedVersion: item.observed,
		Required: len(candidates), Observed: observed, Truncated: truncated,
	})
	return out, nil
}

// readEnrolment reads the Mac's device enrolment and its current Authenticate
// witness. The device-row trigger records the generation and its start in the
// same transaction. A certificate association timestamp is not that witness.
func readEnrolment(ctx context.Context, tx pgx.Tx, id uuid.UUID) (enrolmentEvidence, string, pgtype.UUID, error) {
	var out enrolmentEvidence
	var channel string
	var generation pgtype.UUID
	err := tx.QueryRow(ctx, `SELECT e.device_channel_id,
 CASE WHEN EXISTS(SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id AND NOT EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id)) THEN 'retired'
  WHEN e.checked_out THEN 'checked-out' WHEN e.enabled THEN 'active' ELSE 'disabled' END,
 witness.authentication_generation, witness.authenticated_at,
 GREATEST(e.last_seen_at, conn.last_connect_at),
 issued.issued_at,
 EXISTS(SELECT 1 FROM mdm_setup_assistant_states assistant WHERE assistant.enrolment_id=e.id AND assistant.awaiting_configuration
   AND assistant.hold_authentication_generation IS NOT DISTINCT FROM device.authentication_generation)
 FROM mdm_enrolments e
 JOIN mdm_devices device ON device.device_channel_id=e.device_channel_id
 LEFT JOIN mdm_activation_lock_authentications witness ON witness.device_channel_id=e.device_channel_id
  AND witness.authentication_generation=NULLIF(device.authentication_generation,'00000000-0000-0000-0000-000000000000'::uuid)
 JOIN mdm_enrolment_validation_target target ON target.enrolment_id=e.id
 LEFT JOIN mdm_enrolment_connects conn ON conn.enrolment_id=e.id
 LEFT JOIN mdm_issued_access_rights issued ON issued.enrolment_id=e.id
 WHERE e.id=$1 AND e.user_channel_id IS NULL AND e.enrolment_type='device' AND target.platform='macos'`, id).Scan(
		&channel, &out.state, &generation, &out.startedAt, &out.lastContact, &out.activatedAt, &out.setupAssistant)
	if errors.Is(err, pgx.ErrNoRows) {
		return enrolmentEvidence{}, "", pgtype.UUID{}, ErrNotFound
	}
	if err != nil {
		return enrolmentEvidence{}, "", pgtype.UUID{}, err
	}
	if out.startedAt != nil {
		at := out.startedAt.UTC()
		out.startedAt = &at
	}
	out.lastContact = out.lastContact.UTC()
	return out, channel, generation, nil
}

// readAgent reads whether the Mac needs an agent, its package delivery and
// separate authenticated contact and policy evidence for this enrolment.
func (s *Service) readAgent(ctx context.Context, tx pgx.Tx, id uuid.UUID, channel string, generation pgtype.UUID, now time.Time) (agentEvidence, error) {
	var out agentEvidence
	err := tx.QueryRow(ctx, `SELECT c.status='conflict' OR EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
  WHERE other.agent_device_id=c.agent_device_id AND other.device_channel_id<>c.device_channel_id AND other.status IN ('verified','high')),
 m.id IS NOT NULL, COALESCE(m.status='active', false), contact.contacted_at, policy.first_applied_at
 FROM mdm_agent_device_correlations c LEFT JOIN managed_endpoints m ON m.id=c.agent_device_id AND c.status='verified'
 LEFT JOIN mdm_setup_agent_contacts contact ON c.status='verified' AND contact.endpoint_id=m.id
  AND contact.enrolment_id=$2 AND contact.authentication_generation=$3
 LEFT JOIN LATERAL (
  SELECT min(received_at) AS first_applied_at FROM (
   SELECT ack.received_at FROM policy_application_acknowledgements ack
   JOIN policy_delivery_records d ON d.endpoint_id=ack.endpoint_id AND d.effective_revision=ack.effective_revision
    AND d.setup_enrolment_id=ack.setup_enrolment_id AND d.setup_authentication_generation=ack.setup_authentication_generation
   WHERE c.status='verified' AND ack.endpoint_id=m.id AND ack.outcome='applied' AND ack.policy_delivery_id IS NULL
    AND ack.setup_enrolment_id=$2 AND ack.setup_authentication_generation=$3
   UNION ALL
   SELECT ack.received_at FROM policy_setup_deliveries d
   JOIN policy_application_acknowledgements ack ON ack.policy_delivery_id=d.delivery_id AND ack.endpoint_id=d.endpoint_id
    AND ack.effective_revision=d.effective_revision
   WHERE c.status='verified' AND d.endpoint_id=m.id AND ack.outcome='applied'
    AND d.enrolment_id=$2 AND d.authentication_generation=$3
  ) qualifying
 ) policy ON true
 WHERE c.device_channel_id=$1`, channel, id, generation).Scan(&out.matchConflict, &out.endpoint, &out.endpointActive, &out.contactedAt, &out.policyAppliedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return agentEvidence{}, err
	}
	var delivery agentDelivery
	var request uuid.UUID
	var command *uuid.UUID
	// The preparation package and Homebrew travel the agent route too (#3418);
	// neither is the agent's own package. The predicate is
	// appinstall.AgentStepPredicate written out, so the statement stays one
	// literal for query attribution; agent_selection_test pins the two together.
	err = tx.QueryRow(ctx, `SELECT id, enterprise_delivery_id, COALESCE(authentication_generation=$2, false), requested_at
 FROM mdm_agent_package_deliveries WHERE enrolment_id=$1 AND superseded_at IS NULL AND NOT (bundle_identifier='sh.brew.homebrew' OR (length(bundle_identifier)>21 AND right(bundle_identifier,21)='.homebrew-preparation'))
 ORDER BY requested_at DESC, id DESC LIMIT 1`, id, generation).Scan(
		&request, &command, &delivery.current, &delivery.requestedAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		out.required = out.endpoint || out.matchConflict
		return out, nil
	case err != nil:
		return agentEvidence{}, err
	}
	out.required, out.delivery = true, &delivery
	delivery.requestedAt = delivery.requestedAt.UTC()
	if !delivery.current {
		return out, nil
	}
	if command != nil {
		delivered, queue, err := readDelivery(ctx, tx, *command, now)
		if err != nil {
			return agentEvidence{}, err
		}
		delivery.status, delivery.queue = &delivered, queue
		return out, nil
	}
	delivery.declared, err = appinstall.ReadSelectedAgentPackage(ctx, tx, request, id)
	if err != nil {
		return agentEvidence{}, err
	}
	return out, nil
}

// readDelivery reads one enterprise delivery with the shared status mapping,
// and its queue entry when the current generation still holds it.
func readDelivery(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) (appinstall.DeliveryStatus, *deliveryQueue, error) {
	statuses, err := appinstall.ReadDeliveryStatusesTx(ctx, tx, []uuid.UUID{id})
	if err != nil {
		return appinstall.DeliveryStatus{}, nil, err
	}
	status, ok := statuses[id]
	if !ok {
		return appinstall.DeliveryStatus{}, nil, errors.New("setup progress delivery is missing")
	}
	var queue deliveryQueue
	var reason *string
	err = tx.QueryRow(ctx, `SELECT q.park_reason, GREATEST(q.updated_at, q.parked_at, r.received_at), c.expires_at,
 q.state IN ('queued','in_flight') AND c.expires_at <= $2
 FROM mdm_enterprise_application_deliveries d
 JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 LEFT JOIN mdm_command_results r ON r.queue_id=q.id AND r.command_id=q.command_id AND r.enrolment_id=q.enrolment_id
 WHERE d.id=$1`, id, now).Scan(&reason, &queue.endedAt, &queue.expiresAt, &queue.overdue)
	if errors.Is(err, pgx.ErrNoRows) {
		return status, nil, nil
	}
	if err != nil {
		return appinstall.DeliveryStatus{}, nil, err
	}
	if reason != nil {
		queue.parkReason = *reason
	}
	if deadline := status.Verification.Deadline; deadline != nil {
		queue.verificationOverdue = !now.Before(*deadline)
	}
	return status, &queue, nil
}

// readManagementPolicy uses InstallProfile results in the current queue and
// declaration status reports attributed to the current generation. Cancelled
// work stays in history. Expiry precedes any later retry even when the server
// parks the older command after the retry was queued.
func readManagementPolicy(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) (policyEvidence, error) {
	var out policyEvidence
	var sent int64
	err := tx.QueryRow(ctx, `SELECT count(*),
 min(r.received_at) FILTER (WHERE r.status='Acknowledged'),
 max(r.received_at) FILTER (WHERE r.status IN ('Error','CommandFormatError')),
 max(c.expires_at) FILTER (WHERE q.park_reason='expired' OR (q.state IN ('queued','in_flight') AND c.expires_at <= $2)),
 max(q.created_at) FILTER (WHERE q.state IN ('queued','in_flight') AND c.expires_at > $2)
 FROM mdm_enrolment_queue q
 JOIN mdm_commands c ON c.id=q.command_id
 LEFT JOIN mdm_command_results r ON r.queue_id=q.id AND r.command_id=q.command_id AND r.enrolment_id=q.enrolment_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstallProfile' AND q.state<>'cancelled'`, id, now).Scan(&sent, &out.acknowledged, &out.refused, &out.expired, &out.queued)
	if err != nil {
		return policyEvidence{}, err
	}
	var assigned bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments p WHERE p.enrolment_id=$1 AND p.desired_present)
 OR EXISTS(SELECT 1 FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE a.enrolment_id=$1 AND `+builderread.OperatorDeclarationSQL()+`)`, id).Scan(&assigned); err != nil {
		return policyEvidence{}, err
	}
	out.wanted = assigned || sent > 0
	var valid, invalid *time.Time
	err = tx.QueryRow(ctx, `SELECT min(f.observed_at) FILTER (WHERE item->>'valid'='valid'), max(f.observed_at) FILTER (WHERE item->>'valid'='invalid')
 FROM mdm_declaration_status_facts f
 CROSS JOIN (VALUES ('activations'), ('configurations'), ('assets'), ('management')) AS kind(report_key)
 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(f.value->kind.report_key)='array' THEN f.value->kind.report_key ELSE '[]'::jsonb END) item
 JOIN mdm_declarations d ON d.identifier=item->>'identifier' AND (`+builderread.OperatorDeclarationSQL()+` OR d.origin='profile_route')
 WHERE f.enrolment_id=$1 AND f.path='management.declarations' AND `+statusfacts.UsableStatusFactPredicate("f")+`
 AND (EXISTS(SELECT 1 FROM mdm_declaration_assignments a WHERE a.declaration_id=d.id AND a.enrolment_id=$1)
  OR EXISTS(SELECT 1 FROM mdm_profile_assignments p WHERE p.profile_declaration_id=d.id AND p.enrolment_id=$1))`, id).Scan(&valid, &invalid)
	if err != nil {
		return policyEvidence{}, err
	}
	out.acknowledged, out.refused = earlier(out.acknowledged, valid), later(out.refused, invalid)
	return out, nil
}

// readSoftware reads the required software: the catalogue items live
// assignments require, or, where none is assigned, the newest one-off signed
// package an operator delivered for each bundle in this generation. A package
// a person asked for in self-service is never required.
func (s *Service) readSoftware(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) ([]softwareCandidate, bool, error) {
	required, more, err := s.software.RequiredSoftwareTx(ctx, tx, id, now, s.limits.RequiredItems)
	if err != nil {
		return nil, false, err
	}
	candidates := make([]softwareCandidate, 0, len(required))
	for _, item := range required {
		candidate := softwareCandidate{name: item.DisplayName, bundle: item.BundleIdentifier, observed: item.Status.Observation.Version, source: SourceCatalogue}
		if item.Status.Desired != nil {
			version := item.Status.Desired.TargetVersion
			candidate.expected = &version
		}
		var queue *deliveryQueue
		if item.Status.LatestAttempt != nil {
			delivery, err := canonicalid.Read(item.Status.LatestAttempt.Delivery.ID)
			if err != nil {
				return nil, false, err
			}
			if _, queue, err = readDelivery(ctx, tx, delivery, now); err != nil {
				return nil, false, err
			}
		}
		candidate.verdict = judgeCatalogue(item, queue)
		candidates = append(candidates, candidate)
	}
	if len(candidates) > 0 {
		return candidates, more, nil
	}
	rows, err := tx.Query(ctx, `SELECT latest.id FROM (
 SELECT DISTINCT ON (d.bundle_identifier) d.id, d.requested_at, q.state FROM mdm_enterprise_application_deliveries d
 JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 WHERE d.enrolment_id=$1 AND d.definition_delivery_id IS NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_agent_package_deliveries agent WHERE agent.enterprise_delivery_id=d.id)
 AND NOT EXISTS(SELECT 1 FROM mdm_package_catalogue_delivery_attempts attempt WHERE attempt.delivery_id=d.id)
 AND NOT EXISTS(SELECT 1 FROM mdm_self_service_fulfilments fulfilled WHERE fulfilled.delivery_id=d.id)
 ORDER BY d.bundle_identifier, d.requested_at DESC, d.id DESC) latest
 WHERE latest.state<>'cancelled'
 ORDER BY latest.requested_at, latest.id LIMIT $2`, id, s.limits.RequiredItems+1)
	if err != nil {
		return nil, false, err
	}
	deliveries, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, false, err
	}
	if more = len(deliveries) > s.limits.RequiredItems; more {
		deliveries = deliveries[:s.limits.RequiredItems]
	}
	for _, delivery := range deliveries {
		status, queue, err := readDelivery(ctx, tx, delivery, now)
		if err != nil {
			return nil, false, err
		}
		judged := judgeDelivery(status, queue, softwareDeliveryReasons)
		if judged.state == StateDone {
			// The app is there, but a script of its catalogue item may still have to pass.
			script, err := pkgcatalogue.RequestedPostinstall(ctx, tx, delivery)
			if err != nil {
				return nil, false, err
			}
			if script != "" {
				judged = judgeCatalogue(pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: script}}, nil)
			}
		}
		expected := status.ExpectedVersion
		candidates = append(candidates, softwareCandidate{
			name: status.BundleIdentifier, bundle: status.BundleIdentifier, expected: &expected, observed: status.Verification.ObservedVersion,
			source: SourceDelivery, verdict: judged,
		})
	}
	return candidates, more, nil
}
