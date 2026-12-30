package remediation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenancewindow"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

var errMaintenanceWindowEvaluation = errors.New("maintenance-window evaluation unavailable")

// UpgradeOperationMaterializer is the existing operation-store boundary. It
// receives a caller-owned transaction so operation persistence and automatic
// attribution succeed or roll back together.
type UpgradeOperationMaterializer interface {
	MaterializeAutomaticUpgrade(context.Context, pgx.Tx, string, UpgradeRequest, time.Time) (string, error)
}

// Scheduler reads the latest available advisory findings and materializes only
// eligible ordinary formula upgrades. NewScheduler is the constructor the root
// must compose with the command store and an active automation actor UUID.
type Scheduler struct {
	pool         *pgxpool.Pool
	materializer UpgradeOperationMaterializer
	windowGate   MaintenanceWindowGate
}

// MaintenanceWindowGate is the shared subject-neutral blackout policy used
// by both scheduled operations and automatic remediation.
type MaintenanceWindowGate interface {
	EvaluateSubjectsInTx(context.Context, pgx.Tx, time.Time, []string) (maintenancewindow.SubjectDecision, error)
}

func NewScheduler(pool *pgxpool.Pool, materializer UpgradeOperationMaterializer) (*Scheduler, error) {
	if pool == nil || materializer == nil {
		return nil, ErrInvalid
	}
	return &Scheduler{pool: pool, materializer: materializer}, nil
}

func (s *Scheduler) SetMaintenanceWindowGate(gate MaintenanceWindowGate) error {
	if s == nil || gate == nil {
		return ErrInvalid
	}
	s.windowGate = gate
	return nil
}

func lockRemediationScheduler(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.remediation.scheduler', 0))`)
	return err
}

// Run locks the single automatic-remediation coordination point, then reads
// settings, candidates, prior actions and inserts each operation attribution in
// one transaction. It returns reportable decisions for every candidate.
func (s *Scheduler) Run(ctx context.Context) (Result, error) {
	if s == nil || s.pool == nil || s.materializer == nil || ctx == nil {
		return Result{}, ErrUnavailable
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Result{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockRemediationScheduler(ctx, tx); err != nil {
		return Result{}, ErrUnavailable
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil || now.IsZero() {
		return Result{}, ErrUnavailable
	}
	config, actorUserID, err := loadConfiguration(ctx, tx)
	if err != nil {
		return Result{}, err
	}
	findings, err := loadCandidates(ctx, tx)
	if err != nil {
		return Result{}, err
	}
	prior, err := loadPriorActions(ctx, tx, now)
	if err != nil {
		return Result{}, err
	}
	creator := transactionalCreator{tx: tx, actorUserID: actorUserID, materializer: s.materializer, now: now.UTC()}
	if _, err = tx.Exec(ctx, `SAVEPOINT remediation_wave`); err != nil {
		return Result{}, ErrUnavailable
	}
	var admission AdmissionGate
	if s.windowGate != nil {
		admission = s.maintenanceAdmission(tx)
	}
	result, err := ScheduleWithAdmission(ctx, now.UTC(), config, prior, findings, &creator, admission)
	if err != nil {
		if errors.Is(err, errMaintenanceWindowEvaluation) {
			return Result{}, ErrUnavailable
		}
		// A failed batch never commits an earlier operation from the same wave.
		// Roll back to a savepoint so the coordination lock stays held while the
		// failure halt is persisted; another replica cannot enter the gap.
		if _, rollbackErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT remediation_wave`); rollbackErr != nil {
			return Result{}, ErrUnavailable
		}
		if _, haltErr := tx.Exec(ctx, `UPDATE remediation_global_settings SET failure_halted=true, changed_at=$1 WHERE singleton`, now.UTC()); haltErr != nil {
			return Result{}, ErrUnavailable
		}
		if actorUserID != "" {
			if _, auditErr := tx.Exec(ctx, `INSERT INTO remediation_configuration_audit(actor_user_id,ring,action,subject,enabled,wave_limit,occurred_at) VALUES($1,NULL,'automatic-failure-halt','materialization-failure',false,NULL,$2)`, actorUserID, now.UTC()); auditErr != nil {
				return Result{}, ErrUnavailable
			}
		}
		if commitErr := tx.Commit(ctx); commitErr != nil {
			return Result{}, ErrUnavailable
		}
		return result, err
	}
	if err = recordDecisions(ctx, tx, result, findings, now.UTC()); err != nil {
		return Result{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Result{}, ErrUnavailable
	}
	return result, nil
}

func (s *Scheduler) maintenanceAdmission(tx pgx.Tx) AdmissionGate {
	return func(ctx context.Context, now time.Time, finding Finding) (*Deferral, error) {
		decision, err := s.windowGate.EvaluateSubjectsInTx(ctx, tx, now.UTC(), []string{finding.DeviceID})
		if err != nil {
			return nil, errMaintenanceWindowEvaluation
		}
		if !decision.Blocked {
			return nil, nil
		}
		if decision.WindowName == "" || decision.NextOpen.IsZero() || !decision.NextOpen.After(now) {
			return nil, ErrUnavailable
		}
		return &Deferral{WindowName: decision.WindowName, Until: decision.NextOpen, Reason: string(decision.Reason)}, nil
	}
}

func loadConfiguration(ctx context.Context, tx pgx.Tx) (Configuration, string, error) {
	var global, manualHalted, failureHalted, remediateKnownExploited bool
	var actor *uuid.UUID
	var minimumSeverity string
	var minimumConfidence float64
	var minimumDwellSeconds, maximumEvidenceAgeSeconds int64
	if err := tx.QueryRow(ctx, `SELECT enabled, changed_by_user_id, minimum_severity, minimum_confidence, minimum_dwell_seconds, maximum_evidence_age_seconds, remediate_known_exploited, manual_halted, failure_halted FROM remediation_global_settings WHERE singleton FOR UPDATE`).Scan(&global, &actor, &minimumSeverity, &minimumConfidence, &minimumDwellSeconds, &maximumEvidenceAgeSeconds, &remediateKnownExploited, &manualHalted, &failureHalted); err != nil {
		return Configuration{}, "", ErrUnavailable
	}
	if !validDuration(minimumDwellSeconds) || !validDuration(maximumEvidenceAgeSeconds) {
		return Configuration{}, "", ErrUnavailable
	}
	result := Configuration{GlobalEnabled: global, Halted: manualHalted || failureHalted, MinimumSeverity: Severity(minimumSeverity), MinimumConfidence: minimumConfidence, MinimumDwell: time.Duration(minimumDwellSeconds) * time.Second, MaximumEvidenceAge: time.Duration(maximumEvidenceAgeSeconds) * time.Second, RemediateKnownExploited: remediateKnownExploited, Rings: make(map[Ring]RingSetting)}
	actorUserID := ""
	if actor != nil {
		actorUserID = actor.String()
	}
	if global && actorUserID == "" {
		return Configuration{}, "", ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT ring, enabled, wave_limit, rate_window_seconds FROM remediation_ring_settings FOR UPDATE`)
	if err != nil {
		return Configuration{}, "", ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var ring Ring
		var enabled bool
		var limit, rateWindowSeconds int64
		if err := rows.Scan(&ring, &enabled, &limit, &rateWindowSeconds); err != nil || !ring.Valid() || !validWaveLimit(limit) || !validDuration(rateWindowSeconds) {
			return Configuration{}, "", ErrUnavailable
		}
		result.Rings[ring] = RingSetting{Enabled: enabled, WaveLimit: uint64(limit), RateWindow: time.Duration(rateWindowSeconds) * time.Second} // #nosec G115 -- validWaveLimit requires a positive value.
	}
	if rows.Err() != nil {
		return Configuration{}, "", ErrUnavailable
	}
	return result, actorUserID, nil
}

func loadCandidates(ctx context.Context, tx pgx.Tx) ([]Finding, error) {
	rows, err := tx.Query(ctx, `WITH last_clear AS (
		SELECT max(occurred_at) AS cleared_at FROM remediation_configuration_audit WHERE action='failure-halt-cleared' AND subject IS NULL
	), current_provider_refresh AS (
		SELECT DISTINCT ON (provider) provider, provider_state
		FROM advisory_refreshes
		ORDER BY provider, completed_at DESC, id DESC
	), latest_available AS (
		SELECT DISTINCT ON (refresh.provider) refresh.id, refresh.provider, current.provider_state AS current_provider_state
		FROM advisory_refreshes AS refresh
		JOIN current_provider_refresh AS current ON current.provider=refresh.provider
		WHERE refresh.provider_state='available'
		ORDER BY refresh.provider, refresh.completed_at DESC, refresh.id DESC
	) SELECT endpoint.update_ring, finding.device_id, finding.advisory_id,
		finding.observation_id::text || ':' || finding.advisory_id || ':' || finding.token,
		CASE WHEN finding.tap_key='' THEN finding.token ELSE finding.tap_key || '/' || finding.token END,
		lower(finding.severity), COALESCE(finding.known_exploited,false), finding.known_exploited IS NULL AND finding.advisory_id LIKE 'CVE-%', current.first_observed_at, observation.last_seen_accepted_at,
		(EXISTS (SELECT 1 FROM remediation_package_exclusions exclusion WHERE exclusion.package_identity=CASE WHEN finding.tap_key='' THEN finding.token ELSE finding.tap_key || '/' || finding.token END)
		 OR EXISTS (SELECT 1 FROM remediation_group_exclusions exclusion JOIN device_groups group_record ON group_record.id=exclusion.group_id JOIN device_group_memberships membership ON membership.group_id=group_record.id AND membership.revision=group_record.current_revision WHERE membership.endpoint_id=finding.device_id)),
		(endpoint.update_ring='canary' OR EXISTS (SELECT 1 FROM remediation_ring_promotions promotion WHERE promotion.ring=endpoint.update_ring)),
		latest.current_provider_state <> 'available',
		COALESCE(predecessor.outcomes_satisfied,false), predecessor.completed_at,
		COALESCE(previous.attempt,0), COALESCE(previous.state='failed' AND previous.terminal_at < last_clear.cleared_at,false)
		FROM advisory_findings AS finding JOIN latest_available AS latest ON latest.id=finding.refresh_id
		CROSS JOIN last_clear
		JOIN managed_endpoints AS endpoint ON endpoint.id=finding.device_id AND endpoint.status='active'
		JOIN device_homebrew_inventory_current_packages AS current
		  ON current.device_id=finding.device_id AND current.observation_id=finding.observation_id
		 AND current.kind='formula' AND current.tap_key=finding.tap_key AND current.token=finding.token
		JOIN homebrew_inventory_observations AS observation
		  ON observation.device_id=finding.device_id AND observation.observation_id=finding.observation_id
		LEFT JOIN LATERAL (
			SELECT action.attempt, target.state, target.terminal_at
			FROM remediation_automatic_actions AS action
			LEFT JOIN operation_targets AS target ON target.operation_id=action.operation_id AND target.endpoint_id=action.device_id
			WHERE action.device_id=finding.device_id AND action.advisory_id=finding.advisory_id
			  AND action.package_identity=CASE WHEN finding.tap_key='' THEN finding.token ELSE finding.tap_key || '/' || finding.token END
			ORDER BY action.attempt DESC LIMIT 1
		) AS previous ON true
		LEFT JOIN LATERAL (
			SELECT count(*) > 0 AND bool_and(target.state IS NOT DISTINCT FROM 'succeeded') AS outcomes_satisfied,
				max(target.terminal_at) AS completed_at
			FROM remediation_automatic_actions AS action
			LEFT JOIN operation_targets AS target ON target.operation_id=action.operation_id AND target.endpoint_id=action.device_id
			WHERE action.ring=CASE endpoint.update_ring WHEN 'early' THEN 'canary' WHEN 'broad' THEN 'early' ELSE NULL END
			  AND NOT EXISTS (
				SELECT FROM remediation_automatic_actions AS newer
				WHERE newer.device_id=action.device_id AND newer.advisory_id=action.advisory_id
				  AND newer.package_identity=action.package_identity AND newer.attempt > action.attempt
			  )
		) AS predecessor ON endpoint.update_ring <> 'canary'
		ORDER BY endpoint.update_ring,finding.device_id,finding.advisory_id,finding.token FOR UPDATE OF endpoint`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var result []Finding
	for rows.Next() {
		var f Finding
		var severity string
		var predecessorCompletedAt *time.Time
		if err := rows.Scan(&f.Ring, &f.DeviceID, &f.AdvisoryID, &f.FindingID, &f.PackageIdentity, &severity, &f.KnownExploited, &f.ExploitationUnknown, &f.FirstSeenAt, &f.EvidenceAt, &f.Excluded, &f.PromotionReady, &f.ProviderUnavailable, &f.PredecessorOutcomesSatisfied, &predecessorCompletedAt, &f.PreviousAttempt, &f.RetryAllowed); err != nil {
			return nil, ErrUnavailable
		}
		if predecessorCompletedAt != nil {
			f.PredecessorCompletedAt = predecessorCompletedAt.UTC()
		}
		f.Severity = Severity(severity)
		f.State = "open"
		// No finding records a graded confidence: advisory_findings holds only
		// mapping_confidence, which its CHECK fixes at 'curated'. Every finding
		// therefore counts as fully confident and MinimumConfidence cannot tell
		// one from another; the console editor says so.
		f.Confidence = 1
		result = append(result, f)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

func recordDecisions(ctx context.Context, tx pgx.Tx, result Result, findings []Finding, now time.Time) error {
	byID := make(map[string]Finding, len(findings))
	for _, finding := range findings {
		byID[finding.FindingID] = finding
	}
	for _, decision := range result.Decisions {
		finding, ok := byID[decision.FindingID]
		if !ok {
			return ErrUnavailable
		}
		var operationID any
		if decision.OperationID != "" {
			operationID = decision.OperationID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO remediation_decisions(finding_id,ring,device_id,advisory_id,package_identity,outcome,reason,operation_id,decided_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, decision.FindingID, finding.Ring, finding.DeviceID, finding.AdvisoryID, finding.PackageIdentity, decision.Outcome, decision.Reason, operationID, now); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

func loadPriorActions(ctx context.Context, tx pgx.Tx, now time.Time) ([]PriorAction, error) {
	// Finished actions still consume the ring budget until their window closes.
	rows, err := tx.Query(ctx, `SELECT action.ring,action.device_id,action.package_identity,action.created_at,target.terminal_at IS NOT NULL
		FROM remediation_automatic_actions AS action
		LEFT JOIN operation_targets AS target ON target.operation_id=action.operation_id AND target.endpoint_id=action.device_id
		LEFT JOIN remediation_ring_settings AS setting ON setting.ring=action.ring
		WHERE target.terminal_at IS NULL OR action.created_at >= $1::timestamptz - setting.rate_window_seconds * interval '1 second'`, now)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var result []PriorAction
	for rows.Next() {
		var p PriorAction
		if err := rows.Scan(&p.Ring, &p.DeviceID, &p.PackageIdentity, &p.CreatedAt, &p.Finished); err != nil || !p.Ring.Valid() {
			return nil, ErrUnavailable
		}
		result = append(result, p)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

type transactionalCreator struct {
	tx           pgx.Tx
	actorUserID  string
	materializer UpgradeOperationMaterializer
	now          time.Time
}

func (c *transactionalCreator) CreateUpgrade(ctx context.Context, request UpgradeRequest) (string, error) {
	id, err := c.materializer.MaterializeAutomaticUpgrade(ctx, c.tx, c.actorUserID, request, c.now)
	if err != nil {
		return "", err
	}
	_, err = c.tx.Exec(ctx, `INSERT INTO remediation_automatic_actions(operation_id,ring,device_id,advisory_id,finding_id,package_identity,operation_kind,created_at,attempt) VALUES($1,$2,$3,$4,$5,$6,'upgrade',$7,$8)`, id, request.Ring, request.DeviceID, request.AdvisoryID, request.FindingID, request.PackageIdentity, c.now, request.Attempt)
	if err != nil {
		return "", ErrUnavailable
	}
	return id, nil
}

// CommandUpgradeMaterializer adapts the existing command store without
// introducing a second operation writer. It always fixes Operation to upgrade.
type CommandUpgradeMaterializer struct{ store *command.Store }

func NewCommandUpgradeMaterializer(store *command.Store) *CommandUpgradeMaterializer {
	return &CommandUpgradeMaterializer{store: store}
}
func (m *CommandUpgradeMaterializer) MaterializeAutomaticUpgrade(ctx context.Context, tx pgx.Tx, actorUserID string, request UpgradeRequest, now time.Time) (string, error) {
	if m == nil || m.store == nil || tx == nil || ctx == nil || !request.Ring.Valid() {
		return "", ErrUnavailable
	}
	actor, err := canonicalid.Read(actorUserID)
	if err != nil {
		return "", ErrInvalid
	}
	if err = auth.RequireActiveUserCapability(ctx, tx, actor, authz.RemediationManage); err != nil {
		return "", ErrForbidden
	}
	if err = auth.RequireActiveUserCapability(ctx, tx, actor, authz.OperationsCreate); err != nil {
		return "", ErrForbidden
	}
	key := "brewmdm.remediation.operation/v1\x00" + request.FindingID
	if request.Attempt > 1 {
		key += fmt.Sprintf("\x00%d", request.Attempt)
	}
	idempotency := sha256.Sum256([]byte(key))
	fingerprint := sha256.Sum256([]byte("brewmdm.remediation.upgrade/v1\x00" + request.DeviceID + "\x00" + request.PackageIdentity))
	created, err := m.store.MaterializeAuthorizedInTx(ctx, tx, now, command.MaterializeInput{CreatorUserID: actorUserID, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:], Operation: protocol.HomebrewPolicyOperationV1Upgrade, Target: protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: request.PackageIdentity}, TargetEndpointIDs: []string{request.DeviceID}})
	if errors.Is(err, command.ErrVersionCeiling) {
		return "", ErrHeldBack
	}
	if errors.Is(err, targetplatform.ErrLinux) {
		return "", ErrPlatformUnsupported
	}
	if err != nil {
		return "", fmt.Errorf("materialize automatic upgrade: %w", err)
	}
	return created.Request.OperationID, nil
}
