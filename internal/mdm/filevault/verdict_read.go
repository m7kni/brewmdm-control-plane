package filevault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

type verdictReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Resolve selected source authority separately from installed content. The
// latest (possibly rejected) evaluation and latest editor revision are not heads.
func readFileVaultPolicy(ctx context.Context, reader verdictReader, enrolment uuid.UUID) (VerdictEvidence, error) {
	var policy VerdictEvidence
	err := reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.accepted_evaluation_id AND evaluation.status='selected' AND evaluation.generation=head.accepted_generation JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation JOIN mdm_layer_assignment_revisions source ON source.assignment_id=entry.source_assignment_id AND source.revision=entry.source_revision JOIN mdm_profile_documents document ON document.layer_assignment_id=entry.source_assignment_id AND document.enrolment_id=head.enrolment_id AND document.editor_kind='filevault' WHERE head.enrolment_id=$1 AND entry.canonical_key='filevault' AND entry.desired='absent' AND entry.selector_kind='device' AND source.state='claim' AND source.profile_id IS NULL AND source.absent_keys=ARRAY['filevault']::text[])`, enrolment).Scan(&policy.Excluded)
	if err != nil || policy.Excluded {
		return policy, err
	}
	var effective *time.Time
	var sourceID *uuid.UUID
	var revision *int64
	var authority, raw, digest []byte
	var document uuid.UUID
	err = reader.QueryRow(ctx, `SELECT effective_at,source_id,source_revision,authority_digest,raw_profile,raw_sha256,document_id FROM (
 SELECT CASE WHEN a.effective_profile_id=a.desired_profile_id AND a.effective_route=a.desired_route AND a.transition_state='effective' THEN a.updated_at END AS effective_at,NULL::uuid AS source_id,NULL::bigint AS source_revision,NULL::bytea AS authority_digest,p.raw_profile,p.raw_sha256,d.id AS document_id
 FROM mdm_profile_documents d JOIN mdm_profile_document_revisions r ON r.id=d.current_revision_id AND r.document_id=d.id JOIN mdm_profile_assignments a ON a.id=d.assignment_id AND a.enrolment_id=d.enrolment_id AND a.owner='direct' JOIN mdm_profiles p ON p.id=a.desired_profile_id AND p.id=r.profile_id
 WHERE d.enrolment_id=$1 AND d.editor_kind='filevault' AND a.desired_present
 UNION ALL
 SELECT CASE WHEN a.effective_profile_id=a.desired_profile_id AND a.effective_route=a.desired_route AND a.transition_state='effective' THEN a.updated_at END,entry.source_assignment_id,entry.source_revision,u.contributors_digest,p.raw_profile,p.raw_sha256,d.id
 FROM mdm_layer_device_state head
 JOIN mdm_layer_evaluations accepted ON accepted.id=head.accepted_evaluation_id AND accepted.enrolment_id=head.enrolment_id AND accepted.status='selected' AND accepted.generation=head.accepted_generation
 JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation AND entry.canonical_key='filevault' AND entry.desired='present' AND entry.selector_kind='device'
 JOIN mdm_layer_assignment_revisions source ON source.assignment_id=entry.source_assignment_id AND source.revision=entry.source_revision AND source.state='claim'
 JOIN mdm_profile_documents d ON d.layer_assignment_id=entry.source_assignment_id AND d.enrolment_id=head.enrolment_id AND d.editor_kind='filevault'
 JOIN mdm_profile_document_revisions r ON r.document_id=d.id AND r.profile_id=source.profile_id AND r.editor_kind='filevault'
 JOIN mdm_layer_units u ON u.enrolment_id=head.enrolment_id AND u.compile_unit=entry.compile_unit AND u.compile_unit='opaque:'||d.profile_identifier
 JOIN mdm_profile_assignments a ON a.id=u.profile_assignment_id AND a.enrolment_id=head.enrolment_id AND a.owner='layer' AND a.desired_present AND a.desired_profile_id=u.profile_id AND a.layer_generation=u.authority_generation AND a.layer_generation<=head.accepted_generation
 JOIN mdm_profiles p ON p.id=u.profile_id AND p.profile_identifier=d.profile_identifier AND p.source='layer_compiled'
 JOIN mdm_profile_intent_receipts receipt ON receipt.id=a.authority_receipt_id AND receipt.assignment_id=a.id AND receipt.generation=a.generation AND receipt.desired_present AND receipt.desired_profile_id=a.desired_profile_id AND receipt.authority='layer_composition' AND receipt.authorised_profile_set_digest=u.contributors_digest
 JOIN mdm_layer_evaluations issued ON issued.id=receipt.layer_evaluation_id AND issued.enrolment_id=head.enrolment_id AND issued.status='selected' AND issued.generation=a.layer_generation
 WHERE head.enrolment_id=$1 AND (SELECT count(*) FROM mdm_layer_generation_entries other WHERE other.enrolment_id=head.enrolment_id AND other.generation=head.accepted_generation AND other.compile_unit=u.compile_unit AND other.desired='present')=1
 ) material LIMIT 1`, enrolment).Scan(&effective, &sourceID, &revision, &authority, &raw, &digest, &document)
	if errors.Is(err, pgx.ErrNoRows) {
		return policy, nil
	}
	if err != nil {
		return policy, err
	}
	rawDigest := sha256.Sum256(raw)
	if !bytes.Equal(rawDigest[:], digest) {
		return policy, nil
	}
	if sourceID != nil {
		if revision == nil || *revision <= 0 {
			return policy, nil
		}
		// FileVault is a singleton, hence exactly one accepted contributor.
		expected := sha256.Sum256([]byte(fmt.Sprintf("brewmdm.layer-unit-authority.v1\x00%s:%d\n", sourceID.String(), *revision)))
		if !bytes.Equal(expected[:], authority) {
			return policy, nil
		}
	}
	policy.Assigned = true
	policy.DocumentID = document
	if effective != nil {
		policy.Effective = true
		policy.EffectiveAt = *effective
	}
	return policy, nil
}

// ReadVerdict joins the current device enrolment, effective FileVault profile,
// allowlisted SecurityInfo flags and committed custody rows. It never reads
// ciphertext. Missing or mismatched evidence fails closed.
func ReadVerdict(ctx context.Context, reader verdictReader, device string, now time.Time) (Verdict, error) {
	var e VerdictEvidence
	var rejection *string
	var capacity *time.Time
	var anomaly, revealed bool
	err := reader.QueryRow(ctx, `SELECT last_rejection_reason,last_capacity_rejection_at,anomaly_open,revealed_since_rotation FROM mdm_filevault_status WHERE device_channel_id=$1`, device).Scan(&rejection, &capacity, &anomaly, &revealed)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Verdict{}, err
	}
	if rejection != nil {
		e.LastRejectionReason = *rejection
	}
	if capacity != nil {
		e.CapacityRejectedAt = *capacity
	}
	var schedule RotationSchedule
	finish := func() Verdict {
		verdict := EvaluateVerdict(e, now)
		verdict.AnomalyOpen = anomaly
		// Keep the recorded confirmation state, but do not claim recoverability
		// while the existing custody paths refuse an unresolved anomaly.
		verdict.Recoverable = verdict.Recoverable && !anomaly
		verdict.RevealedSinceRotation = revealed
		verdict.LastRejectionReason = e.LastRejectionReason
		verdict.DocumentID = e.DocumentID
		if schedule.IntervalMonths > 0 {
			months := schedule.IntervalMonths
			verdict.RotationIntervalMonths = &months
		}
		if !schedule.DueAt.IsZero() {
			due := schedule.DueAt.UTC()
			verdict.NextRotationDueAt = &due
			verdict.RotationOverdue = schedule.Overdue(now)
		}
		return verdict
	}
	var enrolment uuid.UUID
	err = reader.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL AND enabled AND NOT checked_out ORDER BY updated_at DESC,id DESC LIMIT 1`, device).Scan(&enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return finish(), nil
	}
	if err != nil {
		return Verdict{}, err
	}
	policy, err := readFileVaultPolicy(ctx, reader, enrolment)
	if err != nil {
		return Verdict{}, err
	}
	e.Excluded = policy.Excluded
	e.Assigned = policy.Assigned
	e.Effective = policy.Effective
	e.EffectiveAt = policy.EffectiveAt
	var enabled, hasKey *bool
	err = reader.QueryRow(ctx, `SELECT enabled.value::text::boolean,personal.value::text::boolean FROM mdm_inventory_facts enabled JOIN mdm_inventory_facts personal ON personal.enrolment_id=enabled.enrolment_id AND personal.command_id=enabled.command_id WHERE enabled.enrolment_id=$1 AND enabled.path='SecurityInfo/SecurityInfo/FDE_Enabled' AND personal.path='SecurityInfo/SecurityInfo/FDE_HasPersonalRecoveryKey'`, enrolment).Scan(&enabled, &hasKey)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Verdict{}, err
	}
	if enabled != nil && hasKey != nil {
		e.Encrypted = *enabled
		e.HasPersonalKey = *hasKey
	}
	var accepted, confirmed *time.Time
	var confirmedEnrolment *uuid.UUID
	err = reader.QueryRow(ctx, `SELECT accepted_at,last_confirmed_at,last_confirmed_enrolment_id FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, device).Scan(&accepted, &confirmed, &confirmedEnrolment)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Verdict{}, err
	}
	if accepted != nil {
		e.CurrentAcceptedAt = *accepted
	}
	if confirmed != nil {
		e.ConfirmedAt = *confirmed
	}
	e.ConfirmedOnCurrentEnrolment = confirmedEnrolment != nil && *confirmedEnrolment == enrolment
	err = reader.QueryRow(ctx, `SELECT CASE WHEN r.state IN ('queued','in_flight') AND EXISTS (
 SELECT FROM mdm_enrolment_queue q WHERE q.command_id=r.command_id AND q.enrolment_id=r.enrolment_id
 AND q.closed_reason='requester-ended' AND q.attempts>0
) THEN 'unknown_outcome' ELSE r.state END
FROM mdm_filevault_rotations r WHERE device_channel_id=$1 AND enrolment_id=$2
 AND state IN ('queued','in_flight','awaiting_confirmation','unknown_outcome') ORDER BY requested_at DESC LIMIT 1`, device, enrolment).Scan(&e.Rotation)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Verdict{}, err
	}
	e.DocumentID = policy.DocumentID
	if schedule, err = ReadRotationSchedule(ctx, reader, policy.DocumentID, device); err != nil {
		return Verdict{}, err
	}
	return finish(), nil
}

// RotationSchedule is the scheduled rotation of one device's current key
// under its device-effective FileVault document (BMC-0385).
type RotationSchedule struct {
	// IntervalMonths is zero when the document carries no schedule.
	IntervalMonths int
	// DueAt is the current escrowed key's acceptance plus the interval, in
	// UTC calendar months; zero without a schedule or a current key.
	DueAt time.Time
	// SetAt is when an Owner last set the interval. A key already past due
	// when the schedule is set is not overdue from its old due instant: the
	// grace runs from the later of the two.
	SetAt time.Time
}

// OverdueFrom is the instant the overdue grace runs from: the due instant,
// or the schedule's set instant when that is later.
func (schedule RotationSchedule) OverdueFrom() time.Time {
	if schedule.SetAt.After(schedule.DueAt) {
		return schedule.SetAt
	}
	return schedule.DueAt
}

// Overdue reports a rotation still not done the overdue grace after
// OverdueFrom.
func (schedule RotationSchedule) Overdue(now time.Time) bool {
	if schedule.DueAt.IsZero() {
		return false
	}
	return !now.Before(schedule.OverdueFrom().Add(RotationOverdueGrace()))
}

// RotationOverdueGrace is the limits file's overdue grace. The limits are
// embedded and validated by their own test, so a parse failure here is a
// build defect; it fails closed to no grace, which reports overdue early
// rather than never.
func RotationOverdueGrace() time.Duration {
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		return 0
	}
	return limits.OverdueGrace()
}

// ReadRotationSchedule reads the interval of one FileVault document and the
// due instant of the device's current escrowed key. Month arithmetic is the
// database's, in UTC, so the verdict, the scheduler and the alarm agree on
// one due instant. A nil document has no schedule.
func ReadRotationSchedule(ctx context.Context, reader verdictReader, document uuid.UUID, device string) (RotationSchedule, error) {
	var schedule RotationSchedule
	if document == uuid.Nil {
		return schedule, nil
	}
	var due *time.Time
	err := reader.QueryRow(ctx, `SELECT s.interval_months,s.set_at,(SELECT (p.accepted_at AT TIME ZONE 'UTC' + make_interval(months => s.interval_months)) AT TIME ZONE 'UTC' FROM mdm_filevault_prk_escrow p WHERE p.device_channel_id=$2 AND p.state='current') FROM mdm_filevault_rotation_schedules s WHERE s.document_id=$1`, document, device).Scan(&schedule.IntervalMonths, &schedule.SetAt, &due)
	if errors.Is(err, pgx.ErrNoRows) {
		return RotationSchedule{}, nil
	}
	if err != nil {
		return RotationSchedule{}, err
	}
	schedule.SetAt = schedule.SetAt.UTC()
	if due != nil {
		schedule.DueAt = due.UTC()
	}
	return schedule, nil
}
