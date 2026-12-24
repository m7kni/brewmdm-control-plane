package posture

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
)

// A pending failure is visible as Unknown with an explicit deadline and its
// original evidence. Missing data and exceptions cannot turn it into a current
// failure or restart the clock. A fresh pass (including during an exception)
// ends the episode.
func applyGrace(rule Rule, result *RuleResult, underlying RuleResult, first, now time.Time) {
	if rule.graceDays <= 0 {
		return
	}
	switch underlying.State {
	case RuleCompliant, RuleUnsupported, RuleNotApplicable, RuleSwitchedOff:
		return
	case RuleNonCompliant:
		if first.IsZero() || first.After(now) {
			first = underlying.failedAt
		}
	}
	if first.IsZero() || first.After(now) {
		return
	}
	result.firstFailedAt = first
	if result.State != RuleNonCompliant {
		return
	}
	deadline := first.UTC().AddDate(0, 0, rule.graceDays)
	if now.Before(deadline) {
		result.State, result.Reason, result.GraceEndsAt = RuleUnknown, ReasonGracePeriod, &deadline
	}
}

// The sweep, not the read paths, owns the persisted snapshot. Reads use the
// same clock calculation and can preview a newly observed failure before the
// next sweep captures its start.
func readGraceStarts(ctx context.Context, tx pgx.Tx, enrolments, endpoints []uuid.UUID) (map[uuid.UUID]map[string]time.Time, error) {
	rows, err := tx.Query(ctx, `SELECT COALESCE(enrolment_id, endpoint_id), rule_id, first_failed_at
		FROM posture_grace_starts WHERE enrolment_id = ANY($1::uuid[]) OR endpoint_id = ANY($2::uuid[])`, enrolments, endpoints)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	starts := map[uuid.UUID]map[string]time.Time{}
	for rows.Next() {
		var id uuid.UUID
		var rule string
		var first time.Time
		if err := rows.Scan(&id, &rule, &first); err != nil {
			return nil, err
		}
		if starts[id] == nil {
			starts[id] = map[string]time.Time{}
		}
		starts[id][rule] = first
	}
	return starts, rows.Err()
}

func recordGraceStarts(ctx context.Context, tx pgx.Tx, now time.Time, devices []Device, agentOnly bool) error {
	var enrolments, endpoints, evaluated []uuid.UUID
	var ids []uuid.UUID
	var rules []string
	var starts []time.Time
	checks := make(map[uuid.UUID]map[string]devicemessage.GraceCheck)
	for _, device := range devices {
		var id uuid.UUID
		if agentOnly {
			id = uuid.MustParse(*device.DeviceID)
		} else {
			id = uuid.MustParse(device.EnrolmentID)
			if active := graceNoticeChecks(device, now); len(active) != 0 {
				checks[id] = active
			}
		}
		evaluated = append(evaluated, id)
		for _, rule := range device.Verdict.Rules {
			if rule.firstFailedAt.IsZero() {
				continue
			}
			ids = append(ids, id)
			rules = append(rules, rule.RuleID)
			starts = append(starts, rule.firstFailedAt)
		}
	}
	if agentOnly {
		endpoints = evaluated
	} else {
		enrolments = evaluated
	}
	if _, err := tx.Exec(ctx, `DELETE FROM posture_grace_starts AS old
		WHERE (old.enrolment_id = ANY($1::uuid[]) OR old.endpoint_id = ANY($2::uuid[]))
		AND NOT EXISTS (SELECT 1 FROM unnest($3::uuid[], $4::text[]) AS active(id, rule_id)
			WHERE active.id = COALESCE(old.enrolment_id, old.endpoint_id) AND active.rule_id = old.rule_id)`, enrolments, endpoints, ids, rules); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	const insert = `INSERT INTO posture_grace_starts (enrolment_id, endpoint_id, rule_id, first_failed_at)
		SELECT CASE WHEN NOT $4::boolean THEN active.id END, CASE WHEN $4::boolean THEN active.id END, active.rule_id, active.first_failed_at
		FROM unnest($1::uuid[], $2::text[], $3::timestamptz[]) AS active(id, rule_id, first_failed_at)
		ON CONFLICT (enrolment_id, endpoint_id, rule_id) DO NOTHING`
	if agentOnly {
		_, err := tx.Exec(ctx, insert, ids, rules, starts, true)
		return err
	}
	rows, err := tx.Query(ctx, insert+` RETURNING enrolment_id, rule_id, episode_id`, ids, rules, starts, false)
	if err != nil {
		return err
	}
	type acceptedStart struct {
		enrolment, episode uuid.UUID
		rule               string
	}
	accepted, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (acceptedStart, error) {
		var start acceptedStart
		err := row.Scan(&start.enrolment, &start.rule, &start.episode)
		return start, err
	})
	if err != nil {
		return err
	}
	for _, start := range accepted {
		if check, actionable := checks[start.enrolment][start.rule]; actionable {
			if err := devicemessage.QueueGraceNotice(ctx, tx, now, start.enrolment, start.episode, start.rule, check); err != nil {
				return err
			}
		}
	}
	// Insert first: a notice's endpoint foreign key takes a key lock, and reads
	// lock the endpoint before changing delivery on any of its recipients.
	return revokeGraceNotices(ctx, tx, enrolments, checks)
}

// Revoke still-open episodes whose last accepted evaluation stopped being
// actionable. This covers a retained clock under stale evidence or a waiver.
// Completed episodes already fail the reader's exact episode join.
func revokeGraceNotices(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID, checks map[uuid.UUID]map[string]devicemessage.GraceCheck) error {
	var eligible, policies []uuid.UUID
	var rules []string
	var revisions []int32
	for enrolment, byRule := range checks {
		for rule, check := range byRule {
			eligible, policies = append(eligible, enrolment), append(policies, check.Policy)
			rules, revisions = append(rules, rule), append(revisions, int32(check.Revision)) // #nosec G115 -- revisions come from a PostgreSQL integer.
		}
	}
	_, err := tx.Exec(ctx, `UPDATE device_message_recipients recipient SET grace_revoked=true
	 FROM posture_grace_starts episode WHERE recipient.grace_enrolment_id=ANY($1::uuid[])
	 AND recipient.grace_episode_id=episode.episode_id AND NOT recipient.grace_revoked
	 AND NOT EXISTS (SELECT 1 FROM unnest($2::uuid[], $3::text[], $4::uuid[], $5::integer[]) AS live(enrolment, rule, policy, revision)
	   WHERE (live.enrolment, live.rule, live.policy, live.revision) = (episode.enrolment_id, episode.rule_id, recipient.grace_policy_id, recipient.grace_policy_revision))`,
		enrolments, eligible, rules, policies, revisions)
	return err
}

func graceNoticeChecks(device Device, now time.Time) map[string]devicemessage.GraceCheck {
	checks := map[string]devicemessage.GraceCheck{}
	if device.Platform != MacOSPolicy.Platform || device.Verdict.Reason == ReasonDeviceOffline {
		return checks
	}
	for _, result := range device.Verdict.Rules {
		policy := result.graceNoticePolicy
		if policy != nil && result.Reason == ReasonGracePeriod && result.GraceEndsAt != nil && result.GraceEndsAt.After(now) {
			checks[result.RuleID] = devicemessage.GraceCheck{Policy: uuid.MustParse(policy.ID), Revision: policy.Revision, EndsAt: *result.GraceEndsAt, RuleName: result.ruleName}
		}
	}
	return checks
}

// CurrentGraceNoticeChecks re-evaluates one exact enrolment inside the notice
// transaction using the same rule, evidence, policy and exception semantics as
// the writer. The notice reader separately requires a previously accepted start.
func (service *Service) CurrentGraceNoticeChecks(ctx context.Context, tx pgx.Tx, now time.Time, enrolment uuid.UUID) (map[string]devicemessage.GraceCheck, error) {
	rows, err := tx.Query(ctx, deviceColumns+` AND enrolment.id=$2`, []string{MacOSPolicy.Platform}, enrolment)
	if err != nil {
		return nil, err
	}
	devices, err := scanDevices(rows)
	if err != nil || len(devices) != 1 {
		return nil, err
	}
	switches, err := readSwitches(ctx, tx)
	if err != nil {
		return nil, err
	}
	limits, err := readLimits(ctx, tx)
	if err != nil {
		return nil, err
	}
	evaluated, err := service.evaluate(ctx, tx, now, devices, switches, limits)
	if err != nil || len(evaluated) != 1 {
		return nil, err
	}
	return graceNoticeChecks(evaluated[0], now), nil
}

// The existing admin notifications cover enrolments only. Agent-only devices
// still need a sweep to remember failures for the compliance read surfaces.
func (service *Service) sweepAgentGrace(ctx context.Context, page int64, clock func(context.Context, pgx.Tx) (time.Time, error)) error {
	var after *uuid.UUID
	for {
		var rows []agentDeviceRow
		err := service.run(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(ctx context.Context, tx pgx.Tx) error {
			var needed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM compliance_check_policies policy
				JOIN compliance_check_policy_revisions revision ON revision.policy_id = policy.id AND revision.revision = policy.current_revision
				WHERE policy.retired_at IS NULL AND revision.grace_days > 0)
				OR EXISTS (SELECT 1 FROM posture_grace_starts WHERE endpoint_id IS NOT NULL)`).Scan(&needed); err != nil || !needed {
				return err
			}
			now, err := clock(ctx, tx)
			if err != nil {
				return err
			}
			rows, err = readAgentOnlyDevices(ctx, tx, nil, after, page)
			if err != nil || len(rows) == 0 {
				return err
			}
			switches, err := readSwitches(ctx, tx)
			if err != nil {
				return err
			}
			limits, err := readLimits(ctx, tx)
			if err != nil {
				return err
			}
			devices, err := service.evaluateAgentDevices(ctx, tx, now, rows, switches, limits)
			if err != nil {
				return err
			}
			return recordGraceStarts(ctx, tx, now, devices, true)
		})
		if err != nil || int64(len(rows)) < page {
			return err
		}
		last := rows[len(rows)-1].id
		after = &last
	}
}

func hasExpiredGrace(verdict Verdict) bool {
	if verdict.Reason == ReasonDeviceOffline {
		return false
	}
	for _, rule := range verdict.Rules {
		if rule.State == RuleNonCompliant && !rule.firstFailedAt.IsZero() {
			return true
		}
	}
	return false
}
