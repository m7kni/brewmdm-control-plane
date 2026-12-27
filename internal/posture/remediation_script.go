package posture

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// RemediationScript pins one approved macOS managed script revision and its
// exact live approval assignment to a macOS compliance check policy revision.
// Attaching it is opt-in per revision: changing or retiring a policy withdraws
// the previous revision's action.
type RemediationScript struct {
	ScriptID             string `json:"scriptId"`
	ScriptRevision       int64  `json:"scriptRevision"`
	ApprovalAssignmentID string `json:"approvalAssignmentId"`
	RetryCap             int    `json:"retryCap"`
}

// RemediationSummary counts open compliance-check remediation episodes for a
// policy's current revision within the reader's accessible device scope.
type RemediationSummary struct {
	OpenEpisodes      int `json:"openEpisodes"`
	ExhaustedEpisodes int `json:"exhaustedEpisodes"`
}

// RemediationEpisode describes an open compliance-check remediation episode on
// a Mac: the policy revision that triggered it, the pinned script revision,
// attempts used against retryCap, and the episode's derived status.
type RemediationEpisode struct {
	EpisodeID      string    `json:"episodeId"`
	PolicyID       string    `json:"policyId"`
	PolicyName     string    `json:"policyName"`
	PolicyRevision int       `json:"policyRevision"`
	ScriptID       string    `json:"scriptId"`
	ScriptRevision int64     `json:"scriptRevision"`
	Attempts       int       `json:"attempts"`
	RetryCap       int       `json:"retryCap"`
	Status         string    `json:"status"`
	StartedAt      time.Time `json:"startedAt"`
	LastAttemptAt  time.Time `json:"lastAttemptAt"`
	LastOutcome    *string   `json:"lastOutcome,omitempty"`
	LastExitCode   *int      `json:"lastExitCode,omitempty"`
}

const (
	RemediationStatusPending   = "pending"
	RemediationStatusRetrying  = "retrying"
	RemediationStatusExhausted = "exhausted"
	RemediationStatusAnswered  = "answered"
	RemediationStatusExpired   = "expired"
)

// RemediationDeliveryDecision is the delivery-time posture recheck verdict
// returned to managedscript.checkRequester inside its savepoint.
type RemediationDeliveryDecision uint8

const (
	RemediationDeliveryAllow RemediationDeliveryDecision = iota
	RemediationDeliveryDefer
	RemediationDeliveryCloseScope
)

type policyPostureState uint8

const (
	policyPostureFailing policyPostureState = iota
	policyPostureRecovered
	policyPostureAmbiguous
	policyPostureIneligible
)

var managedScriptLimits = func() adminapi.ManagedScriptLimits {
	value, err := adminapi.ManagedScriptLimitsV1()
	if err != nil {
		panic(err)
	}
	return value
}()

type parsedRemediationScript struct {
	scriptID             uuid.UUID
	scriptRevision       int64
	approvalAssignmentID uuid.UUID
	retryCap             int
}

func validateRemediationScript(platform string, input *RemediationScript) (*parsedRemediationScript, error) {
	if input == nil {
		return nil, nil
	}
	if platform != MacOSPolicy.Platform {
		return nil, ErrInvalidInput
	}
	scriptID, err := canonicalUUID(input.ScriptID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	approvalID, err := canonicalUUID(input.ApprovalAssignmentID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	if input.ScriptRevision < 1 || input.RetryCap < 0 || input.RetryCap > managedScriptLimits.RetryCountMaximum {
		return nil, ErrInvalidInput
	}
	return &parsedRemediationScript{
		scriptID:             scriptID,
		scriptRevision:       input.ScriptRevision,
		approvalAssignmentID: approvalID,
		retryCap:             input.RetryCap,
	}, nil
}

// authorizeAndLockRemediationScript checks the caller's live FleetRead and
// ScriptsRun rights over the policy's assigned static groups, locks the script
// and exact live approval assignment (never substituting another assignment or
// personal scripts.manage approval), and returns the agent token use to bind.
func authorizeAndLockRemediationScript(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, groupIDs []uuid.UUID, parsed *parsedRemediationScript, extraLockScriptID uuid.NullUUID) (uuid.NullUUID, error) {
	if parsed == nil {
		if extraLockScriptID.Valid {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM managed_scripts WHERE id=$1 FOR SHARE`, extraLockScriptID.UUID); err != nil {
				return uuid.NullUUID{}, err
			}
		}
		return uuid.NullUUID{}, nil
	}
	resolved, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.IdentityManage, auth.LockShare)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return uuid.NullUUID{}, ErrForbidden
	}
	if err != nil {
		return uuid.NullUUID{}, err
	}
	targets := make([]devicescope.Target, len(groupIDs))
	for i, groupID := range groupIDs {
		targets[i] = devicescope.Target{Kind: devicescope.TargetGroup, ID: groupID}
	}
	decision, err := auth.Decide(ctx, tx, resolved, auth.OperationFor("posture.check-policy.remediation-script", authz.FleetRead, authz.ScriptsRun), targets...)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	if decision.Result != auth.Permit {
		return uuid.NullUUID{}, ErrForbidden
	}
	tokenUse := session.TokenUseID()
	if session.AgentGrant != nil && !tokenUse.Valid {
		return uuid.NullUUID{}, ErrForbidden
	}

	// Lock scripts in canonical UUID order to prevent lock-order inversions when
	// revising a policy from one remediation script to another.
	scriptLocks := []uuid.UUID{parsed.scriptID}
	if extraLockScriptID.Valid && extraLockScriptID.UUID != parsed.scriptID {
		scriptLocks = append(scriptLocks, extraLockScriptID.UUID)
		sort.Slice(scriptLocks, func(i, j int) bool { return scriptLocks[i].String() < scriptLocks[j].String() })
	}
	for _, id := range scriptLocks {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM managed_scripts WHERE id=$1 FOR SHARE`, id); err != nil {
			return uuid.NullUUID{}, err
		}
	}

	var latestRevision int64
	var archived, isAttribute bool
	err = tx.QueryRow(ctx, `SELECT s.latest_revision, s.archived_at IS NOT NULL,
		EXISTS (SELECT 1 FROM custom_attribute_scripts c WHERE c.script_id = s.id)
		FROM managed_scripts s WHERE s.id = $1`, parsed.scriptID).Scan(&latestRevision, &archived, &isAttribute)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && archived) {
		return uuid.NullUUID{}, ErrNotFound
	}
	if err != nil {
		return uuid.NullUUID{}, err
	}
	if isAttribute {
		return uuid.NullUUID{}, ErrInvalidInput
	}
	if latestRevision != parsed.scriptRevision {
		return uuid.NullUUID{}, ErrConflict
	}

	var executionContext string
	err = tx.QueryRow(ctx, `SELECT execution_context FROM managed_script_revisions WHERE script_id = $1 AND revision = $2`,
		parsed.scriptID, parsed.scriptRevision).Scan(&executionContext)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.NullUUID{}, ErrNotFound
	}
	if err != nil {
		return uuid.NullUUID{}, err
	}
	if executionContext != "root" && executionContext != "signed-in-user" {
		return uuid.NullUUID{}, ErrConflict
	}

	// Pin the exact live approval assignment under lock; never substitute
	// another assignment or fall back to personal scripts.manage approval.
	var approvedRevision int64
	var removed bool
	err = tx.QueryRow(ctx, `SELECT approved_revision, removed_at IS NOT NULL
		FROM managed_script_assignments WHERE id = $1 AND script_id = $2 FOR SHARE`,
		parsed.approvalAssignmentID, parsed.scriptID).Scan(&approvedRevision, &removed)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.NullUUID{}, ErrNotFound
	}
	if err != nil {
		return uuid.NullUUID{}, err
	}
	if removed || approvedRevision != parsed.scriptRevision {
		return uuid.NullUUID{}, ErrConflict
	}
	return tokenUse, nil
}

func insertRemediationScriptAction(ctx context.Context, tx pgx.Tx, policyID uuid.UUID, revision int, parsed *parsedRemediationScript, tokenUse uuid.NullUUID) error {
	if parsed == nil {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO posture_script_actions (
		policy_id, revision, script_id, script_revision, approval_assignment_id, agent_use_id, retry_cap
	) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		policyID, revision, parsed.scriptID, parsed.scriptRevision, parsed.approvalAssignmentID, tokenUse, parsed.retryCap)
	return err
}

func priorRemediationScriptID(ctx context.Context, tx pgx.Tx, policyID uuid.UUID, revision int) (uuid.NullUUID, error) {
	var scriptID uuid.UUID
	err := tx.QueryRow(ctx, `SELECT script_id FROM posture_script_actions WHERE policy_id = $1 AND revision = $2`, policyID, revision).Scan(&scriptID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.NullUUID{}, nil
	}
	if err != nil {
		return uuid.NullUUID{}, err
	}
	return uuid.NullUUID{UUID: scriptID, Valid: true}, nil
}

// withdrawPolicyRemediationEpisodes closes open pending remediation requests
// and ends open episodes for a superseded or retired policy revision in the
// same transaction. The caller has already locked the policy row and any prior
// script row in canonical order.
func withdrawPolicyRemediationEpisodes(ctx context.Context, tx pgx.Tx, policyID uuid.UUID, revision int, now time.Time) error {
	// End attempt=0 parent rows before closing child attempts to preserve
	// parent-before-child lock order with sweepScriptRemediation and standingWork.
	if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests
		SET episode_ended_at = GREATEST(requested_at, $3)
		WHERE remediation_policy_id = $1 AND remediation_revision = $2 AND attempt = 0 AND episode_ended_at IS NULL`,
		policyID, revision, now); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `UPDATE managed_script_run_requests
		SET completed_at = $3, closed_reason = CASE WHEN expires_at <= $3 THEN 'expired' ELSE 'approval-ended' END
		WHERE remediation_policy_id = $1 AND remediation_revision = $2 AND completed_at IS NULL
		RETURNING id, device_id, requested_by_user_id, agent_use_id, closed_reason`, policyID, revision, now)
	if err != nil {
		return err
	}
	type closedRow struct {
		id, device uuid.UUID
		requester  uuid.NullUUID
		tokenUse   uuid.NullUUID
		reason     string
	}
	closed, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (closedRow, error) {
		var item closedRow
		err := row.Scan(&item.id, &item.device, &item.requester, &item.tokenUse, &item.reason)
		return item, err
	})
	if err != nil {
		return err
	}
	if len(closed) == 0 {
		return nil
	}
	entries := make([]audit.Entry, 0, len(closed))
	for _, item := range closed {
		reason := audit.AccessDeliveryApprovalEnded
		if item.reason == "expired" {
			reason = audit.AccessDeliveryExpired
		}
		entry, err := audit.NewAccessDeliveryDecision(audit.AccessDeliveryDecisionFact{
			Actor:     item.requester,
			RequestID: item.id,
			Target:    item.device,
			TokenUse:  item.tokenUse,
			Reason:    reason,
			At:        now.UTC(),
		})
		if err != nil {
			return err
		}
		entries = append(entries, entry)
	}
	return audit.NewPostgresAppender().AppendSet(ctx, tx, entries)
}

func readPolicyRemediationActions(ctx context.Context, tx pgx.Tx, policyIDs []uuid.UUID) (map[string]*RemediationScript, error) {
	result := map[string]*RemediationScript{}
	if len(policyIDs) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT a.policy_id, a.script_id, a.script_revision, a.approval_assignment_id, a.retry_cap
		FROM compliance_check_policies p
		JOIN posture_script_actions a ON a.policy_id = p.id AND a.revision = p.current_revision
		WHERE p.id = ANY($1::uuid[])`, policyIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var policyID, scriptID, approvalID uuid.UUID
		var revision int64
		var retryCap int
		if err := rows.Scan(&policyID, &scriptID, &revision, &approvalID, &retryCap); err != nil {
			return nil, err
		}
		result[policyID.String()] = &RemediationScript{
			ScriptID:             scriptID.String(),
			ScriptRevision:       revision,
			ApprovalAssignmentID: approvalID.String(),
			RetryCap:             retryCap,
		}
	}
	return result, rows.Err()
}

func readRevisionRemediationActions(ctx context.Context, tx pgx.Tx, policyID uuid.UUID) (map[int]*RemediationScript, error) {
	result := map[int]*RemediationScript{}
	rows, err := tx.Query(ctx, `SELECT revision, script_id, script_revision, approval_assignment_id, retry_cap
		FROM posture_script_actions WHERE policy_id = $1`, policyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var policyRevision int
		var scriptID, approvalID uuid.UUID
		var scriptRevision int64
		var retryCap int
		if err := rows.Scan(&policyRevision, &scriptID, &scriptRevision, &approvalID, &retryCap); err != nil {
			return nil, err
		}
		result[policyRevision] = &RemediationScript{
			ScriptID:             scriptID.String(),
			ScriptRevision:       scriptRevision,
			ApprovalAssignmentID: approvalID.String(),
			RetryCap:             retryCap,
		}
	}
	return result, rows.Err()
}

const latestAttemptFailedSQL = `COALESCE((
	SELECT (w.outcome <> 'not-started' AND (w.outcome <> 'exited' OR w.exit_code IS NULL OR w.exit_code <> 0))
	FROM script_work_runs w
	WHERE w.device_id = latest.device_id AND w.entry_id = latest.id AND w.purpose = 'library'
	ORDER BY w.received_at DESC, w.run_id DESC LIMIT 1
), (
	SELECT (m.outcome <> 'exited' OR m.exit_code IS NULL OR m.exit_code <> 0)
	FROM managed_script_runs m
	WHERE m.device_id = latest.device_id AND m.request_id = latest.id
	ORDER BY m.received_at DESC, m.run_id DESC LIMIT 1
), false)`

func readPolicyRemediationSummaries(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, primary authz.Capability, policies []CheckPolicy) (map[string]*RemediationSummary, error) {
	var policyIDs []uuid.UUID
	for _, policy := range policies {
		if !policy.Retired && policy.RemediationScript != nil {
			policyIDs = append(policyIDs, uuid.MustParse(policy.ID))
		}
	}
	if len(policyIDs) == 0 {
		return nil, nil
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, primary, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("posture.check-policies.remediation-summary", authz.FleetRead))
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
		SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
	)
	SELECT first_run.remediation_policy_id,
		count(*) AS open_episodes,
		count(*) FILTER (
			WHERE latest.closed_reason = 'answered' AND latest.attempt >= a.retry_cap AND `+latestAttemptFailedSQL+`
		) AS exhausted_episodes
	FROM managed_script_run_requests first_run
	JOIN compliance_check_policies p ON p.id = first_run.remediation_policy_id AND p.current_revision = first_run.remediation_revision
	JOIN posture_script_actions a ON a.policy_id = first_run.remediation_policy_id AND a.revision = first_run.remediation_revision
	JOIN LATERAL (
		SELECT q.id, q.device_id, q.attempt, q.completed_at, q.closed_reason, q.expires_at
		FROM managed_script_run_requests q
		WHERE q.episode_id = first_run.id
		ORDER BY q.attempt DESC LIMIT 1
	) latest ON true
	WHERE first_run.remediation_policy_id = ANY($1::uuid[])
		AND first_run.attempt = 0 AND first_run.episode_ended_at IS NULL
		AND p.retired_at IS NULL
		AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
			SELECT 1 FROM access_scope sc
			JOIN device_groups g ON g.id = sc.group_id
			JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
			WHERE m.endpoint_id = first_run.device_id
		))
	GROUP BY first_run.remediation_policy_id`, policyIDs, actor.Principal.UserID, qualified)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]*RemediationSummary, len(policyIDs))
	for _, id := range policyIDs {
		result[id.String()] = &RemediationSummary{}
	}
	for rows.Next() {
		var policyID uuid.UUID
		var summary RemediationSummary
		if err := rows.Scan(&policyID, &summary.OpenEpisodes, &summary.ExhaustedEpisodes); err != nil {
			return nil, err
		}
		result[policyID.String()] = &summary
	}
	return result, rows.Err()
}

func deriveRemediationStatus(completedAt *time.Time, closedReason *string, expiresAt, now time.Time, attempt, retryCap int, latestFailed bool) string {
	if completedAt == nil {
		if !expiresAt.After(now) {
			return RemediationStatusExpired
		}
		return RemediationStatusPending
	}
	if closedReason != nil && *closedReason == "answered" {
		if latestFailed {
			if attempt >= retryCap {
				return RemediationStatusExhausted
			}
			return RemediationStatusRetrying
		}
		return RemediationStatusAnswered
	}
	return RemediationStatusExpired
}

func remediationStatusRank(status string) int {
	switch status {
	case RemediationStatusExhausted:
		return 5
	case RemediationStatusRetrying:
		return 4
	case RemediationStatusPending:
		return 3
	case RemediationStatusExpired:
		return 2
	case RemediationStatusAnswered:
		return 1
	default:
		return 0
	}
}

func readDeviceRemediationEpisodes(ctx context.Context, tx pgx.Tx, endpointID uuid.UUID, now time.Time) ([]RemediationEpisode, error) {
	rows, err := tx.Query(ctx, `SELECT first_run.id, first_run.remediation_policy_id, r.name, first_run.remediation_revision,
		first_run.script_id, first_run.script_revision, first_run.requested_at, a.retry_cap,
		latest.attempt, latest.requested_at, latest.completed_at, latest.closed_reason, latest.expires_at,
		COALESCE(run_res.failed, false), run_res.outcome, run_res.exit_code
	FROM managed_script_run_requests first_run
	JOIN compliance_check_policies p ON p.id = first_run.remediation_policy_id AND p.current_revision = first_run.remediation_revision
	JOIN compliance_check_policy_revisions r ON r.policy_id = first_run.remediation_policy_id AND r.revision = first_run.remediation_revision
	JOIN posture_script_actions a ON a.policy_id = first_run.remediation_policy_id AND a.revision = first_run.remediation_revision
	JOIN LATERAL (
		SELECT q.id, q.device_id, q.attempt, q.requested_at, q.completed_at, q.closed_reason, q.expires_at
		FROM managed_script_run_requests q
		WHERE q.episode_id = first_run.id
		ORDER BY q.attempt DESC LIMIT 1
	) latest ON true
	LEFT JOIN LATERAL (
		SELECT outcome, exit_code::integer AS exit_code,
			(outcome <> 'not-started' AND (outcome <> 'exited' OR exit_code IS NULL OR exit_code <> 0)) AS failed,
			received_at
		FROM script_work_runs w
		WHERE w.device_id = latest.device_id AND w.entry_id = latest.id AND w.purpose = 'library'
		UNION ALL
		SELECT outcome, exit_code::integer AS exit_code,
			(outcome <> 'exited' OR exit_code IS NULL OR exit_code <> 0) AS failed,
			received_at
		FROM managed_script_runs m
		WHERE m.device_id = latest.device_id AND m.request_id = latest.id
		ORDER BY received_at DESC LIMIT 1
	) run_res ON true
	WHERE first_run.device_id = $1 AND first_run.attempt = 0 AND first_run.episode_ended_at IS NULL
		AND p.retired_at IS NULL
	ORDER BY lower(r.name), first_run.id`, endpointID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var episodes []RemediationEpisode
	for rows.Next() {
		var epID, policyID, scriptID uuid.UUID
		var ep RemediationEpisode
		var latestAttempt int
		var completedAt *time.Time
		var closedReason *string
		var expiresAt time.Time
		var latestFailed bool
		if err := rows.Scan(&epID, &policyID, &ep.PolicyName, &ep.PolicyRevision, &scriptID, &ep.ScriptRevision,
			&ep.StartedAt, &ep.RetryCap, &latestAttempt, &ep.LastAttemptAt, &completedAt, &closedReason, &expiresAt,
			&latestFailed, &ep.LastOutcome, &ep.LastExitCode); err != nil {
			return nil, err
		}
		ep.EpisodeID, ep.PolicyID, ep.ScriptID = epID.String(), policyID.String(), scriptID.String()
		ep.Attempts = latestAttempt + 1
		ep.Status = deriveRemediationStatus(completedAt, closedReason, expiresAt, now, latestAttempt, ep.RetryCap, latestFailed)
		ep.StartedAt = ep.StartedAt.UTC()
		ep.LastAttemptAt = ep.LastAttemptAt.UTC()
		episodes = append(episodes, ep)
	}
	return episodes, rows.Err()
}

func readFleetRemediationStatuses(ctx context.Context, tx pgx.Tx, endpointIDs []uuid.UUID, now time.Time) (map[uuid.UUID]string, error) {
	result := map[uuid.UUID]string{}
	if len(endpointIDs) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT first_run.device_id, a.retry_cap,
		latest.attempt, latest.completed_at, latest.closed_reason, latest.expires_at,
		`+latestAttemptFailedSQL+`
	FROM managed_script_run_requests first_run
	JOIN compliance_check_policies p ON p.id = first_run.remediation_policy_id AND p.current_revision = first_run.remediation_revision
	JOIN posture_script_actions a ON a.policy_id = first_run.remediation_policy_id AND a.revision = first_run.remediation_revision
	JOIN LATERAL (
		SELECT q.id, q.device_id, q.attempt, q.completed_at, q.closed_reason, q.expires_at
		FROM managed_script_run_requests q
		WHERE q.episode_id = first_run.id
		ORDER BY q.attempt DESC LIMIT 1
	) latest ON true
	WHERE first_run.device_id = ANY($1::uuid[]) AND first_run.attempt = 0 AND first_run.episode_ended_at IS NULL
		AND p.retired_at IS NULL`, endpointIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var deviceID uuid.UUID
		var retryCap, latestAttempt int
		var completedAt *time.Time
		var closedReason *string
		var expiresAt time.Time
		var latestFailed bool
		if err := rows.Scan(&deviceID, &retryCap, &latestAttempt, &completedAt, &closedReason, &expiresAt, &latestFailed); err != nil {
			return nil, err
		}
		status := deriveRemediationStatus(completedAt, closedReason, expiresAt, now, latestAttempt, retryCap, latestFailed)
		if remediationStatusRank(status) > remediationStatusRank(result[deviceID]) {
			result[deviceID] = status
		}
	}
	return result, rows.Err()
}

// classifyPolicyPosture classifies one evaluated Mac's posture for one check
// policy. Only a fresh failure beyond applicable rule grace (RuleNonCompliant /
// ReasonValueMismatch, device not offline) triggers remediation. Missing,
// stale, invalid, conflicting, offline, in-grace or evaluation-error evidence
// is ambiguous and never triggers remediation or ends an open episode.
func classifyPolicyPosture(device Device, policyID string) policyPostureState {
	if device.Verdict.Reason == ReasonDeviceOffline {
		return policyPostureAmbiguous
	}
	hasRule := false
	hasAmbiguous := false
	for _, rule := range device.Verdict.Rules {
		if !slices.Contains(rule.Sources, policyID) {
			continue
		}
		hasRule = true
		switch rule.State {
		case RuleNonCompliant:
			if rule.Reason == ReasonValueMismatch {
				return policyPostureFailing
			}
			hasAmbiguous = true
		case RuleStale, RuleUnknown, RuleEvaluationError:
			hasAmbiguous = true
		case RuleCompliant, RuleExcepted, RuleNotApplicable, RuleSwitchedOff, RuleUnsupported:
		default:
			hasAmbiguous = true
		}
	}
	if !hasRule {
		return policyPostureIneligible
	}
	if hasAmbiguous {
		return policyPostureAmbiguous
	}
	return policyPostureRecovered
}

func (service *Service) evaluateRemediationDevice(ctx context.Context, tx pgx.Tx, now time.Time, endpointID, policyID uuid.UUID, policyRevision int) (policyPostureState, error) {
	var activeMac bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM managed_endpoints WHERE id = $1 AND status = 'active' AND platform = 'macos'
	)`, endpointID).Scan(&activeMac); err != nil {
		return policyPostureAmbiguous, err
	}
	if !activeMac {
		return policyPostureIneligible, nil
	}

	// Check MDM correlation for exactness and unambiguity. Never fall back to
	// agent-only evaluation when an unverified 'high' or multi-channel
	// correlation makes the device's identity ambiguous.
	rows, err := tx.Query(ctx, `SELECT c.status, e.id, d.platform,
		(e.id IS NOT NULL AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out) AS eligible
	FROM mdm_agent_device_correlations c
	LEFT JOIN mdm_enrolments e ON e.device_channel_id = c.device_channel_id
		AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
	LEFT JOIN mdm_devices d ON d.device_channel_id = e.device_channel_id
	WHERE c.agent_device_id = $1 AND c.status IN ('verified', 'high')`, endpointID)
	if err != nil {
		return policyPostureAmbiguous, err
	}
	type corrRow struct {
		status    string
		enrolment uuid.NullUUID
		platform  *string
		eligible  bool
	}
	corrs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (corrRow, error) {
		var item corrRow
		err := row.Scan(&item.status, &item.enrolment, &item.platform, &item.eligible)
		return item, err
	})
	if err != nil {
		return policyPostureAmbiguous, err
	}
	if len(corrs) > 1 {
		return policyPostureAmbiguous, nil
	}

	switches, err := readSwitches(ctx, tx)
	if err != nil {
		return policyPostureAmbiguous, err
	}
	limits, err := readLimits(ctx, tx)
	if err != nil {
		return policyPostureAmbiguous, err
	}

	var evaluated Device
	if len(corrs) == 1 {
		if corrs[0].status != "verified" {
			return policyPostureAmbiguous, nil
		}
		if corrs[0].eligible {
			if corrs[0].platform == nil || *corrs[0].platform != MacOSPolicy.Platform {
				return policyPostureIneligible, nil
			}
			devRows, err := tx.Query(ctx, deviceColumns+` AND enrolment.id = $2`, []string{MacOSPolicy.Platform}, corrs[0].enrolment.UUID)
			if err != nil {
				return policyPostureAmbiguous, err
			}
			devices, err := scanDevices(devRows)
			if err != nil {
				return policyPostureAmbiguous, err
			}
			if len(devices) != 1 || !devices[0].agent.Valid || uuid.UUID(devices[0].agent.Bytes) != endpointID {
				return policyPostureAmbiguous, nil
			}
			results, err := service.evaluate(ctx, tx, now, devices, switches, limits)
			if err != nil {
				return policyPostureAmbiguous, err
			}
			if len(results) != 1 {
				return policyPostureIneligible, nil
			}
			evaluated = results[0]
		} else {
			results, err := service.evaluateAgentDevices(ctx, tx, now, []agentDeviceRow{{id: endpointID, platform: MacOSPolicy.Platform}}, switches, limits)
			if err != nil {
				return policyPostureAmbiguous, err
			}
			if len(results) != 1 {
				return policyPostureIneligible, nil
			}
			evaluated = results[0]
		}
	} else {
		results, err := service.evaluateAgentDevices(ctx, tx, now, []agentDeviceRow{{id: endpointID, platform: MacOSPolicy.Platform}}, switches, limits)
		if err != nil {
			return policyPostureAmbiguous, err
		}
		if len(results) != 1 {
			return policyPostureIneligible, nil
		}
		evaluated = results[0]
	}

	policyText := policyID.String()
	applied := false
	for _, p := range evaluated.Verdict.AppliedPolicies {
		if p.ID == policyText && p.Revision == policyRevision {
			applied = true
			break
		}
	}
	if !applied {
		return policyPostureIneligible, nil
	}
	return classifyPolicyPosture(evaluated, policyText), nil
}

// CheckRemediationDelivery revalidates exact active macOS endpoint correlation,
// current policy/group membership, and fresh failure beyond applicable rule
// grace inside managedscript.checkRequester's delivery savepoint.
func CheckRemediationDelivery(ctx context.Context, sp pgx.Tx, endpointID, policyID uuid.UUID, policyRevision int) (RemediationDeliveryDecision, error) {
	shipped, err := adminapi.PostureLimitsV1()
	if err != nil {
		return RemediationDeliveryDefer, err
	}
	now, err := store.DatabaseNow(ctx, sp)
	if err != nil {
		return RemediationDeliveryDefer, err
	}
	service := Service{limits: shipped}
	state, err := service.evaluateRemediationDevice(ctx, sp, now, endpointID, policyID, policyRevision)
	if err != nil {
		return RemediationDeliveryDefer, err
	}
	switch state {
	case policyPostureFailing:
		return RemediationDeliveryAllow, nil
	case policyPostureRecovered, policyPostureIneligible:
		return RemediationDeliveryCloseScope, nil
	default:
		return RemediationDeliveryDefer, nil
	}
}

func remediationClosedReason(deliveryReason string) string {
	switch deliveryReason {
	case string(audit.AccessDeliveryExpired):
		return "expired"
	case string(audit.AccessDeliveryScopeEnded):
		return "scope-ended"
	case string(audit.AccessDeliveryApprovalEnded):
		return "approval-ended"
	case string(audit.AccessDeliveryArchived):
		return "archived"
	default:
		return "requester-ended"
	}
}

func checkRemediationAuthority(ctx context.Context, tx pgx.Tx, requestID, authorID, endpointID uuid.UUID, tokenUse uuid.NullUUID) (auth.Delivery, error) {
	deadline, _ := ctx.Deadline()
	pending := auth.Pending{
		RequestID: requestID,
		UserID:    authorID,
		TokenUse:  tokenUse,
		Operation: auth.OperationFor("managedscript.run-now.deliver", authz.FleetRead, authz.ScriptsRun),
		Target:    devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpointID},
	}
	return auth.CheckDeliveryWith(ctx, tx, pending, deadline, func(ctx context.Context, sp pgx.Tx, actor auth.Actor, decision auth.Delivery) (auth.Delivery, error) {
		policyDecision, err := auth.Decide(ctx, sp, actor, auth.OperationFor("posture.check-policy.remediation.enqueue", authz.IdentityManage))
		if err != nil {
			return auth.Delivery{}, err
		}
		if policyDecision.Result != auth.Permit {
			return auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryRequesterEnded),
				Evidence: auth.Evidence{Target: pending.Target, Assignment: decision.Evidence.Assignment, TokenUse: tokenUse},
			}, nil
		}
		return decision, nil
	})
}

func closeRemediationEpisode(ctx context.Context, tx pgx.Tx, episodeID, deviceID uuid.UUID, requester, tokenUse uuid.NullUUID, closedReason string, deliveryReason audit.AccessDeliveryDecisionReason, now time.Time) error {
	// End attempt=0 parent row before closing any child attempt to preserve
	// strict parent-before-child lock order.
	if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests
		SET episode_ended_at = GREATEST(requested_at, $2)
		WHERE id = $1 AND attempt = 0 AND episode_ended_at IS NULL`, episodeID, now); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `UPDATE managed_script_run_requests
		SET completed_at = $2, closed_reason = CASE WHEN expires_at <= $2 THEN 'expired' ELSE $3 END
		WHERE episode_id = $1 AND completed_at IS NULL
		RETURNING id, closed_reason`, episodeID, now, closedReason)
	if err != nil {
		return err
	}
	type closedRow struct {
		id     uuid.UUID
		reason string
	}
	closedRows, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (closedRow, error) {
		var item closedRow
		err := row.Scan(&item.id, &item.reason)
		return item, err
	})
	if err != nil {
		return err
	}
	if len(closedRows) == 0 {
		return nil
	}
	entries := make([]audit.Entry, 0, len(closedRows)*2)
	for _, item := range closedRows {
		if item.reason == "requester-ended" || item.reason == "scope-ended" {
			terminal, err := audit.NewOperationTargetTerminal(audit.Server(), item.id.String(), deviceID.String(),
				audit.OperationTargetAuthorityRevoked, audit.OperationTerminalAuthorityRevoked, now.UTC())
			if err != nil {
				return err
			}
			entries = append(entries, terminal)
		}
		reason := deliveryReason
		if item.reason == "expired" {
			reason = audit.AccessDeliveryExpired
		}
		decision, err := audit.NewAccessDeliveryDecision(audit.AccessDeliveryDecisionFact{
			Actor:     requester,
			RequestID: item.id,
			Target:    deviceID,
			TokenUse:  tokenUse,
			Reason:    reason,
			At:        now.UTC(),
		})
		if err != nil {
			return err
		}
		entries = append(entries, decision)
	}
	return audit.NewPostgresAppender().AppendSet(ctx, tx, entries)
}

func insertRemediationAttempt(ctx context.Context, tx pgx.Tx, requestID, scriptID uuid.UUID, scriptRevision int64, deviceID, authorID uuid.UUID, now, expires time.Time, policyID uuid.UUID, policyRevision int, episodeID uuid.UUID, attempt int, tokenUse, assignmentID, approvalID uuid.NullUUID) error {
	if _, err := tx.Exec(ctx, `INSERT INTO managed_script_run_requests (
		id, script_id, script_revision, device_id, origin,
		requested_by_user_id, requested_at, expires_at,
		remediation_policy_id, remediation_revision, episode_id, attempt, agent_use_id
	) VALUES ($1, $2, $3, $4, 'run-now', $5, $6, $7, $8, $9, $10, $11, $12)`,
		requestID, scriptID, scriptRevision, deviceID, authorID, now, expires, policyID, policyRevision, episodeID, attempt, tokenUse); err != nil {
		return err
	}
	decisionEntry, err := audit.NewManagedScriptRunDecision(audit.ManagedScriptRunDecision{
		Actor:      authorID,
		RequestID:  requestID,
		Target:     deviceID,
		Assignment: assignmentID,
		Approval:   approvalID,
		TokenUse:   tokenUse,
		At:         now,
	})
	if err != nil {
		return err
	}
	return audit.NewPostgresAppender().Append(ctx, tx, decisionEntry)
}

type openRemediationEpisode struct {
	id, deviceID, policyID, scriptID uuid.UUID
	policyRevision                   int
	scriptRevision                   int64
	requester, agentUse              uuid.NullUUID
}

type activeRemediationAction struct {
	policyID, scriptID, approvalID, authorID uuid.UUID
	policyRevision, retryCap                 int
	scriptRevision                           int64
	agentUse                                 uuid.NullUUID
}

// sweepScriptRemediation reconciles open macOS compliance check remediation
// episodes (closing on recovery/invalidation and queueing bounded retries on
// definitively failed prior script runs) and opens new attempt=0 episodes for
// Macs with fresh failures beyond applicable rule grace, including zero-grace
// rules on both enrolled and agent-only Macs.
func (service *Service) sweepScriptRemediation(ctx context.Context, clock func(context.Context, pgx.Tx) (time.Time, error)) error {
	var hasWork bool
	if err := service.run(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT
			EXISTS (SELECT 1 FROM managed_script_run_requests WHERE attempt = 0 AND episode_ended_at IS NULL)
			OR EXISTS (SELECT 1 FROM posture_script_actions a
				JOIN compliance_check_policies p ON p.id = a.policy_id AND p.current_revision = a.revision
				WHERE p.platform = 'macos' AND p.retired_at IS NULL)`).Scan(&hasWork)
	}); err != nil || !hasWork {
		return err
	}

	page := int64(service.limits.FleetDevices) // #nosec G115 -- bounded below MaxInt32 by posture limits.
	if err := service.reconcileOpenRemediationEpisodes(ctx, page, clock); err != nil {
		return err
	}
	return service.startNewRemediationEpisodes(ctx, page, clock)
}

func (service *Service) reconcileOpenRemediationEpisodes(ctx context.Context, page int64, clock func(context.Context, pgx.Tx) (time.Time, error)) error {
	afterDevice, afterID := uuid.Nil, uuid.Nil
	for {
		var episodes []openRemediationEpisode
		if err := service.run(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id, device_id, remediation_policy_id, remediation_revision,
				script_id, script_revision, requested_by_user_id, agent_use_id
			FROM managed_script_run_requests
			WHERE attempt = 0 AND episode_ended_at IS NULL
				AND (device_id > $1 OR (device_id = $1 AND id > $2))
			ORDER BY device_id, id LIMIT $3`, afterDevice, afterID, page)
			if err != nil {
				return err
			}
			episodes, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (openRemediationEpisode, error) {
				var ep openRemediationEpisode
				err := row.Scan(&ep.id, &ep.deviceID, &ep.policyID, &ep.policyRevision,
					&ep.scriptID, &ep.scriptRevision, &ep.requester, &ep.agentUse)
				return ep, err
			})
			return err
		}); err != nil {
			return err
		}
		for _, ep := range episodes {
			if err := service.reconcileOneRemediationEpisode(ctx, ep, clock); err != nil {
				return err
			}
		}
		if int64(len(episodes)) < page {
			return nil
		}
		last := episodes[len(episodes)-1]
		afterDevice, afterID = last.deviceID, last.id
	}
}

func (service *Service) reconcileOneRemediationEpisode(ctx context.Context, ep openRemediationEpisode, clock func(context.Context, pgx.Tx) (time.Time, error)) error {
	return service.run(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(ctx context.Context, tx pgx.Tx) error {
		now, err := clock(ctx, tx)
		if err != nil {
			return err
		}
		// Lock order: endpoint -> policy -> script -> approval -> request rows.
		var endpointStatus, endpointPlatform string
		err = tx.QueryRow(ctx, `SELECT status, COALESCE(platform, '') FROM managed_endpoints WHERE id = $1 FOR NO KEY UPDATE`, ep.deviceID).Scan(&endpointStatus, &endpointPlatform)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (endpointStatus != "active" || endpointPlatform != MacOSPolicy.Platform)) {
			return closeRemediationEpisode(ctx, tx, ep.id, ep.deviceID, ep.requester, ep.agentUse, "scope-ended", audit.AccessDeliveryScopeEnded, now)
		}
		if err != nil {
			return err
		}

		// Lock the policy and verify revision, action, author and token use still match.
		var approvalID, authorID uuid.UUID
		var actionScriptID uuid.UUID
		var actionScriptRev int64
		var actionTokenUse uuid.NullUUID
		var retryCap int
		err = tx.QueryRow(ctx, `SELECT a.approval_assignment_id, r.changed_by_user_id, a.script_id, a.script_revision, a.agent_use_id, a.retry_cap
			FROM compliance_check_policies p
			JOIN compliance_check_policy_revisions r ON r.policy_id = p.id AND r.revision = p.current_revision
			JOIN posture_script_actions a ON a.policy_id = p.id AND a.revision = p.current_revision
			WHERE p.id = $1 AND p.platform = 'macos' AND p.retired_at IS NULL AND p.current_revision = $2 AND NOT r.retired
			FOR SHARE OF p`, ep.policyID, ep.policyRevision).Scan(&approvalID, &authorID, &actionScriptID, &actionScriptRev, &actionTokenUse, &retryCap)
		if errors.Is(err, pgx.ErrNoRows) {
			return closeRemediationEpisode(ctx, tx, ep.id, ep.deviceID, ep.requester, ep.agentUse, "approval-ended", audit.AccessDeliveryApprovalEnded, now)
		}
		if err != nil {
			return err
		}
		if !ep.requester.Valid || ep.requester.UUID != authorID || ep.agentUse != actionTokenUse || actionScriptID != ep.scriptID || actionScriptRev != ep.scriptRevision {
			return closeRemediationEpisode(ctx, tx, ep.id, ep.deviceID, ep.requester, ep.agentUse, "approval-ended", audit.AccessDeliveryApprovalEnded, now)
		}

		// Lock script and exact pinned live approval assignment.
		var latestScriptRev int64
		var archived, isAttribute bool
		err = tx.QueryRow(ctx, `SELECT s.latest_revision, s.archived_at IS NOT NULL,
			EXISTS (SELECT 1 FROM custom_attribute_scripts c WHERE c.script_id = s.id)
			FROM managed_scripts s WHERE s.id = $1 FOR SHARE`, ep.scriptID).Scan(&latestScriptRev, &archived, &isAttribute)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && archived) {
			return closeRemediationEpisode(ctx, tx, ep.id, ep.deviceID, ep.requester, ep.agentUse, "archived", audit.AccessDeliveryArchived, now)
		}
		if err != nil {
			return err
		}
		if isAttribute || latestScriptRev != ep.scriptRevision {
			return closeRemediationEpisode(ctx, tx, ep.id, ep.deviceID, ep.requester, ep.agentUse, "approval-ended", audit.AccessDeliveryApprovalEnded, now)
		}
		var approvalLive bool
		err = tx.QueryRow(ctx, `SELECT removed_at IS NULL AND approved_revision = $3
			FROM managed_script_assignments WHERE id = $1 AND script_id = $2 FOR SHARE`,
			approvalID, ep.scriptID, ep.scriptRevision).Scan(&approvalLive)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !approvalLive) {
			return closeRemediationEpisode(ctx, tx, ep.id, ep.deviceID, ep.requester, ep.agentUse, "approval-ended", audit.AccessDeliveryApprovalEnded, now)
		}
		if err != nil {
			return err
		}

		// Revalidate author, token/use, IdentityManage policy rights, FleetRead and ScriptsRun scope.
		delivery, err := checkRemediationAuthority(ctx, tx, ep.id, authorID, ep.deviceID, actionTokenUse)
		if err != nil {
			return err
		}
		switch delivery.Result {
		case auth.Defer:
			return nil
		case auth.Close:
			return closeRemediationEpisode(ctx, tx, ep.id, ep.deviceID, ep.requester, ep.agentUse,
				remediationClosedReason(delivery.Reason), audit.AccessDeliveryDecisionReason(delivery.Reason), now)
		}

		// Revalidate device posture and group membership.
		state, err := service.evaluateRemediationDevice(ctx, tx, now, ep.deviceID, ep.policyID, ep.policyRevision)
		if err != nil {
			return err
		}
		switch state {
		case policyPostureRecovered, policyPostureIneligible:
			return closeRemediationEpisode(ctx, tx, ep.id, ep.deviceID, ep.requester, ep.agentUse, "scope-ended", audit.AccessDeliveryScopeEnded, now)
		case policyPostureAmbiguous:
			// Never reset an open episode for missing, stale, offline, ambiguous or in-grace evidence.
			return nil
		}

		// Still freshly failing beyond applicable grace. Lock first row to serialize retry insertion.
		var openFirst uuid.UUID
		err = tx.QueryRow(ctx, `SELECT id FROM managed_script_run_requests
			WHERE id = $1 AND attempt = 0 AND episode_ended_at IS NULL FOR UPDATE`, ep.id).Scan(&openFirst)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}

		var latestID uuid.UUID
		var latestAttempt int
		var completedAt *time.Time
		var closedReason *string
		var expiresAt time.Time
		err = tx.QueryRow(ctx, `SELECT id, attempt, completed_at, closed_reason, expires_at
			FROM managed_script_run_requests WHERE episode_id = $1
			ORDER BY attempt DESC LIMIT 1 FOR SHARE`, ep.id).Scan(&latestID, &latestAttempt, &completedAt, &closedReason, &expiresAt)
		if err != nil {
			return err
		}
		if completedAt == nil {
			if !expiresAt.After(now) {
				if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET completed_at = $2, closed_reason = 'expired'
					WHERE id = $1 AND completed_at IS NULL`, latestID, now); err != nil {
					return err
				}
				entry, err := audit.NewAccessDeliveryDecision(audit.AccessDeliveryDecisionFact{
					Actor:     ep.requester,
					RequestID: latestID,
					Target:    ep.deviceID,
					TokenUse:  ep.agentUse,
					Reason:    audit.AccessDeliveryExpired,
					At:        now.UTC(),
				})
				if err != nil {
					return err
				}
				return audit.NewPostgresAppender().Append(ctx, tx, entry)
			}
			return nil
		}
		if closedReason == nil || *closedReason != "answered" || latestAttempt >= retryCap {
			return nil
		}

		// Require a definitively failed prior script execution result (answered alone is not failure).
		var priorFailed bool
		err = tx.QueryRow(ctx, `SELECT COALESCE((
			SELECT (w.outcome <> 'not-started' AND (w.outcome <> 'exited' OR w.exit_code IS NULL OR w.exit_code <> 0))
			FROM script_work_runs w
			WHERE w.device_id = $1 AND w.entry_id = $2 AND w.purpose = 'library'
			ORDER BY w.received_at DESC, w.run_id DESC LIMIT 1
		), (
			SELECT (m.outcome <> 'exited' OR m.exit_code IS NULL OR m.exit_code <> 0)
			FROM managed_script_runs m
			WHERE m.device_id = $1 AND m.request_id = $2
			ORDER BY m.received_at DESC, m.run_id DESC LIMIT 1
		), false)`, ep.deviceID, latestID).Scan(&priorFailed)
		if err != nil || !priorFailed {
			return err
		}

		nextID := uuid.New()
		expires := now.Add(time.Duration(managedScriptLimits.RunNowWindowSeconds) * time.Second)
		err = insertRemediationAttempt(ctx, tx, nextID, ep.scriptID, ep.scriptRevision, ep.deviceID, authorID, now, expires,
			ep.policyID, ep.policyRevision, ep.id, latestAttempt+1, actionTokenUse,
			delivery.Evidence.Assignment, uuid.NullUUID{UUID: approvalID, Valid: true})
		if uniqueViolation(err) {
			return nil
		}
		return err
	})
}

func (service *Service) startNewRemediationEpisodes(ctx context.Context, page int64, clock func(context.Context, pgx.Tx) (time.Time, error)) error {
	var actions []activeRemediationAction
	if err := service.run(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.policy_id, a.revision, a.script_id, a.script_revision,
			a.approval_assignment_id, a.agent_use_id, a.retry_cap, r.changed_by_user_id
		FROM posture_script_actions a
		JOIN compliance_check_policies p ON p.id = a.policy_id AND p.current_revision = a.revision
		JOIN compliance_check_policy_revisions r ON r.policy_id = a.policy_id AND r.revision = a.revision
		JOIN managed_scripts s ON s.id = a.script_id
		JOIN managed_script_assignments msa ON msa.id = a.approval_assignment_id
		WHERE p.platform = 'macos' AND p.retired_at IS NULL AND NOT r.retired
			AND s.archived_at IS NULL AND s.latest_revision = a.script_revision
			AND msa.removed_at IS NULL AND msa.approved_revision = a.script_revision
		ORDER BY a.policy_id`)
		if err != nil {
			return err
		}
		actions, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (activeRemediationAction, error) {
			var act activeRemediationAction
			err := row.Scan(&act.policyID, &act.policyRevision, &act.scriptID, &act.scriptRevision,
				&act.approvalID, &act.agentUse, &act.retryCap, &act.authorID)
			return act, err
		})
		return err
	}); err != nil {
		return err
	}

	for _, act := range actions {
		after := uuid.Nil
		for {
			var endpoints []uuid.UUID
			if err := service.run(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
				rows, err := tx.Query(ctx, `WITH live_groups AS (
					SELECT grp.id AS group_id, grp.current_revision AS group_revision
					FROM compliance_check_policy_groups assignment
					JOIN device_groups grp ON grp.id = assignment.group_id
					WHERE assignment.policy_id = $1 AND grp.current_revision > 0
						AND NOT EXISTS (SELECT 1 FROM device_group_rules rule WHERE rule.group_id = grp.id)
				), candidates AS (
					SELECT DISTINCT endpoint.id AS endpoint_id
					FROM live_groups g
					JOIN device_group_memberships m ON m.group_id = g.group_id AND m.revision = g.group_revision
					JOIN managed_endpoints endpoint ON endpoint.id = m.endpoint_id
					WHERE endpoint.status = 'active' AND endpoint.platform = 'macos'
					UNION
					SELECT DISTINCT endpoint.id AS endpoint_id
					FROM live_groups g
					JOIN device_group_enrolment_memberships m ON m.group_id = g.group_id AND m.revision = g.group_revision
					JOIN mdm_enrolments enrolment ON enrolment.id = m.enrolment_id
					JOIN mdm_devices device ON device.device_channel_id = enrolment.device_channel_id
					JOIN mdm_agent_device_correlations correlation ON correlation.device_channel_id = enrolment.device_channel_id AND correlation.status = 'verified'
					JOIN managed_endpoints endpoint ON endpoint.id = correlation.agent_device_id
					WHERE enrolment.user_channel_id IS NULL AND enrolment.enabled AND NOT enrolment.checked_out
						AND device.platform = 'macos'
						AND endpoint.status = 'active' AND endpoint.platform = 'macos'
						AND NOT EXISTS (
							SELECT 1 FROM mdm_agent_device_correlations other
							WHERE other.agent_device_id = endpoint.id AND other.id <> correlation.id AND other.status IN ('verified', 'high')
						)
				)
				SELECT c.endpoint_id FROM candidates c
				WHERE c.endpoint_id > $3
					AND NOT EXISTS (
						SELECT 1 FROM managed_script_run_requests ep
						WHERE ep.remediation_policy_id = $1 AND ep.remediation_revision = $2
							AND ep.device_id = c.endpoint_id AND ep.attempt = 0 AND ep.episode_ended_at IS NULL
					)
				ORDER BY c.endpoint_id LIMIT $4`, act.policyID, act.policyRevision, after, page)
				if err != nil {
					return err
				}
				endpoints, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
				return err
			}); err != nil {
				return err
			}
			for _, endpointID := range endpoints {
				if err := service.tryStartRemediationEpisode(ctx, act, endpointID, clock); err != nil {
					return err
				}
			}
			if int64(len(endpoints)) < page {
				break
			}
			after = endpoints[len(endpoints)-1]
		}
	}
	return nil
}

func (service *Service) tryStartRemediationEpisode(ctx context.Context, act activeRemediationAction, endpointID uuid.UUID, clock func(context.Context, pgx.Tx) (time.Time, error)) error {
	return service.run(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(ctx context.Context, tx pgx.Tx) error {
		now, err := clock(ctx, tx)
		if err != nil {
			return err
		}
		// Lock order: endpoint -> policy -> script -> approval -> open-episode check.
		var activeMac bool
		if err := tx.QueryRow(ctx, `SELECT status = 'active' AND COALESCE(platform, '') = 'macos'
			FROM managed_endpoints WHERE id = $1 FOR NO KEY UPDATE`, endpointID).Scan(&activeMac); errors.Is(err, pgx.ErrNoRows) || (err == nil && !activeMac) {
			return nil
		} else if err != nil {
			return err
		}

		var livePolicy bool
		if err := tx.QueryRow(ctx, `SELECT p.platform = 'macos' AND p.retired_at IS NULL AND p.current_revision = $2
			AND NOT r.retired AND r.changed_by_user_id = $3
			AND a.script_id = $4 AND a.script_revision = $5 AND a.approval_assignment_id = $6 AND a.agent_use_id IS NOT DISTINCT FROM $7
			FROM compliance_check_policies p
			JOIN compliance_check_policy_revisions r ON r.policy_id = p.id AND r.revision = p.current_revision
			JOIN posture_script_actions a ON a.policy_id = p.id AND a.revision = p.current_revision
			WHERE p.id = $1 FOR SHARE OF p`,
			act.policyID, act.policyRevision, act.authorID, act.scriptID, act.scriptRevision, act.approvalID, act.agentUse).Scan(&livePolicy); errors.Is(err, pgx.ErrNoRows) || (err == nil && !livePolicy) {
			return nil
		} else if err != nil {
			return err
		}

		var openExists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM managed_script_run_requests
			WHERE remediation_policy_id = $1 AND remediation_revision = $2 AND device_id = $3
				AND attempt = 0 AND episode_ended_at IS NULL
		)`, act.policyID, act.policyRevision, endpointID).Scan(&openExists); err != nil || openExists {
			return err
		}

		var liveScript bool
		if err := tx.QueryRow(ctx, `SELECT s.archived_at IS NULL AND s.latest_revision = $2
			AND NOT EXISTS (SELECT 1 FROM custom_attribute_scripts c WHERE c.script_id = s.id)
			FROM managed_scripts s WHERE s.id = $1 FOR SHARE`, act.scriptID, act.scriptRevision).Scan(&liveScript); errors.Is(err, pgx.ErrNoRows) || (err == nil && !liveScript) {
			return nil
		} else if err != nil {
			return err
		}

		var liveApproval bool
		if err := tx.QueryRow(ctx, `SELECT removed_at IS NULL AND approved_revision = $3
			FROM managed_script_assignments WHERE id = $1 AND script_id = $2 FOR SHARE`,
			act.approvalID, act.scriptID, act.scriptRevision).Scan(&liveApproval); errors.Is(err, pgx.ErrNoRows) || (err == nil && !liveApproval) {
			return nil
		} else if err != nil {
			return err
		}

		requestID := uuid.New()
		delivery, err := checkRemediationAuthority(ctx, tx, requestID, act.authorID, endpointID, act.agentUse)
		if err != nil || delivery.Result != auth.Allow {
			return err
		}

		state, err := service.evaluateRemediationDevice(ctx, tx, now, endpointID, act.policyID, act.policyRevision)
		if err != nil || state != policyPostureFailing {
			return err
		}

		expires := now.Add(time.Duration(managedScriptLimits.RunNowWindowSeconds) * time.Second)
		err = insertRemediationAttempt(ctx, tx, requestID, act.scriptID, act.scriptRevision, endpointID, act.authorID, now, expires,
			act.policyID, act.policyRevision, requestID, 0, act.agentUse,
			delivery.Evidence.Assignment, uuid.NullUUID{UUID: act.approvalID, Valid: true})
		if uniqueViolation(err) {
			return nil
		}
		return err
	})
}
