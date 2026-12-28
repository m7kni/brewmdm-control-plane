package ubuntuupdates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	defaultListLimit    = 50
	maxListLimit        = 100
	deviceRecentLimit   = 20
	minIdempotencyBytes = 1
	maxIdempotencyBytes = 256
)

type storedDeviceState struct {
	runnerVersion   string
	switchState     string
	trustState      string
	keyEpoch        *int64
	keyFingerprint  *string
	lastRefusal     *string
	rebootRequired  *bool
	assessmentState string
	observationID   *uuid.UUID
	observedAt      *time.Time
	indexDate       *time.Time
	indexExpiresAt  *time.Time
	assessmentRaw   []byte
	statusAt        time.Time
	lastPolledAt    *time.Time
}

func loadStoredDeviceState(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (*storedDeviceState, error) {
	var row storedDeviceState
	err := tx.QueryRow(ctx, `SELECT runner_version, switch_state, trust_state,
			key_epoch, key_fingerprint, last_refusal, reboot_required,
			assessment_state, observation_id, observed_at, index_date,
			index_expires_at, assessment, status_at, last_polled_at
		FROM ubuntu_security_update_devices
		WHERE device_id=$1`, deviceID).Scan(
		&row.runnerVersion, &row.switchState, &row.trustState,
		&row.keyEpoch, &row.keyFingerprint, &row.lastRefusal, &row.rebootRequired,
		&row.assessmentState, &row.observationID, &row.observedAt, &row.indexDate,
		&row.indexExpiresAt, &row.assessmentRaw, &row.statusAt, &row.lastPolledAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	return &row, nil
}

func validateDeviceReadyForPlan(state *storedDeviceState, observationID uuid.UUID, now time.Time) ([]protocol.UbuntuSecurityUpdateCandidateV1, error) {
	if state == nil {
		return nil, conflict(ConflictHostNotEnabled)
	}
	switch state.switchState {
	case protocol.UbuntuSecurityUpdateV1SwitchStateEnabled:
	case protocol.UbuntuSecurityUpdateV1SwitchStateDisabledStopFile:
		return nil, conflict(ConflictHostStopped)
	default:
		return nil, conflict(ConflictHostNotEnabled)
	}
	if state.trustState != protocol.UbuntuSecurityUpdateV1TrustStateReady || state.keyEpoch == nil || state.keyFingerprint == nil {
		return nil, conflict(ConflictTrustNotReady)
	}
	switch state.assessmentState {
	case protocol.UbuntuSecurityUpdateV1AssessmentStateComplete:
	case protocol.UbuntuSecurityUpdateV1AssessmentStateStale:
		return nil, conflict(ConflictAssessmentStale)
	default:
		return nil, conflict(ConflictAssessmentUnavailable)
	}
	if state.observationID == nil || state.observedAt == nil || state.indexDate == nil || state.indexExpiresAt == nil {
		return nil, conflict(ConflictAssessmentUnavailable)
	}
	if !state.indexExpiresAt.After(now) {
		return nil, conflict(ConflictAssessmentStale)
	}
	if *state.observationID != observationID {
		return nil, conflict(ConflictObservationMismatch)
	}
	var assessment protocol.UbuntuSecurityUpdateAssessmentV1
	if err := json.Unmarshal(state.assessmentRaw, &assessment); err != nil || assessment.Updates == nil {
		return nil, ErrUnavailable
	}
	return *assessment.Updates, nil
}

func authorizeDeviceScope(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, capability authz.Capability, mode auth.LockMode, deviceID uuid.UUID) (auth.Actor, error) {
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, capability, mode)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return auth.Actor{}, ErrForbidden
		}
		return auth.Actor{}, ErrUnavailable
	}
	op := auth.OperationFor(string(capability), capability)
	qualified, err := auth.QualifyForList(ctx, tx, actor, op)
	if err != nil {
		return auth.Actor{}, ErrForbidden
	}
	restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return auth.Actor{}, ErrUnavailable
	}
	decision, err := auth.Decide(ctx, tx, actor, op, devicescope.Target{Kind: devicescope.TargetEndpoint, ID: deviceID})
	if err != nil {
		return auth.Actor{}, ErrUnavailable
	}
	if decision.Result != auth.Permit {
		if restricted {
			return auth.Actor{}, ErrNotFound
		}
		return auth.Actor{}, ErrForbidden
	}
	return actor, nil
}

func countSelections(packages []protocol.UbuntuSecurityUpdatePlanPackageV1) (requestedCount, linkedCount int) {
	for _, pkg := range packages {
		if pkg.Selection == protocol.UbuntuSecurityUpdateV1SelectionRequested {
			requestedCount++
		} else {
			linkedCount++
		}
	}
	return requestedCount, linkedCount
}

func scanRequestSummary(row pgx.Row) (RequestSummary, []protocol.UbuntuSecurityUpdatePlanPackageV1, error) {
	var (
		summary     RequestSummary
		packagesRaw []byte
		agentToken  uuid.NullUUID
		dpkgExit    *int16
	)
	err := row.Scan(
		&summary.RunID,
		&summary.DeviceID,
		&summary.DeviceName,
		&summary.ObservationID,
		&summary.State,
		&summary.ClosedReason,
		&summary.RefusalReason,
		&packagesRaw,
		&summary.RequestedByUserID,
		&summary.RequestedByDisplayName,
		&agentToken,
		&summary.CreatedAt,
		&summary.ExpiresAt,
		&summary.DeliveredAt,
		&summary.FinishedAt,
		&summary.RebootRequiredBefore,
		&summary.RebootRequiredAfter,
		&dpkgExit,
	)
	if err != nil {
		return RequestSummary{}, nil, err
	}
	var packages []protocol.UbuntuSecurityUpdatePlanPackageV1
	if err := json.Unmarshal(packagesRaw, &packages); err != nil {
		return RequestSummary{}, nil, ErrUnavailable
	}
	summary.RequestedCount, summary.LinkedCount = countSelections(packages)
	summary.PackageCount = len(packages)
	summary.ViaAgentCredential = agentToken.Valid
	summary.CanCancel = summary.State == StateWaitingForHost
	summary.CreatedAt = summary.CreatedAt.UTC()
	summary.ExpiresAt = summary.ExpiresAt.UTC()
	if summary.DeliveredAt != nil {
		t := summary.DeliveredAt.UTC()
		summary.DeliveredAt = &t
	}
	if summary.FinishedAt != nil {
		t := summary.FinishedAt.UTC()
		summary.FinishedAt = &t
	}
	if dpkgExit != nil {
		code := int(*dpkgExit)
		summary.DpkgExitCode = &code
	}
	return summary, packages, nil
}

const requestSummarySelect = `SELECT
		r.run_id::text,
		r.device_id::text,
		e.name,
		r.observation_id::text,
		r.state,
		r.closed_reason,
		r.refusal_reason,
		r.packages,
		r.requested_by_user_id::text,
		CASE WHEN u.display_name_source IN ('scim', 'owner-maintained') THEN u.display_name ELSE NULL END,
		r.agent_token_id,
		r.created_at,
		r.expires_at,
		r.delivered_at,
		r.finished_at,
		r.reboot_required_before,
		r.reboot_required_after,
		r.dpkg_exit_code
	FROM ubuntu_security_update_requests r
	JOIN managed_endpoints e ON e.id = r.device_id
	JOIN users u ON u.id = r.requested_by_user_id`

// GetDeviceOverview returns host Ubuntu security update readiness, latest
// verified assessment with linked-upgrade metadata, active request and recent
// request history for one device.
func (s *Service) GetDeviceOverview(ctx context.Context, session auth.Session, deviceID string) (DeviceOverview, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return DeviceOverview{}, ErrUnavailable
	}
	devUUID, err := canonicalid.Read(deviceID)
	if err != nil {
		return DeviceOverview{}, ErrNotFound
	}
	var overview DeviceOverview
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := authorizeDeviceScope(ctx, tx, session, now, authz.FleetRead, auth.LockNone, devUUID); err != nil {
			return err
		}
		var deviceName, platform string
		err = tx.QueryRow(ctx, `SELECT name, platform FROM managed_endpoints WHERE id=$1`, devUUID).Scan(&deviceName, &platform)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		if err := expireDueForDevice(ctx, tx, devUUID, now); err != nil {
			return err
		}
		overview = DeviceOverview{
			DeviceID:       devUUID.String(),
			DeviceName:     deviceName,
			Platform:       platform,
			RecentRequests: []RequestSummary{},
		}
		state, err := loadStoredDeviceState(ctx, tx, devUUID)
		if err != nil {
			return err
		}
		if state != nil {
			overview.Reported = true
			overview.RunnerVersion = &state.runnerVersion
			overview.SwitchState = &state.switchState
			overview.TrustState = &state.trustState
			overview.KeyEpoch = state.keyEpoch
			overview.KeyFingerprint = state.keyFingerprint
			overview.LastRefusal = state.lastRefusal
			overview.RebootRequired = state.rebootRequired
			statusAt := state.statusAt.UTC()
			overview.StatusAt = &statusAt
			if state.lastPolledAt != nil {
				polled := state.lastPolledAt.UTC()
				overview.LastPolledAt = &polled
			}
			if state.trustState == protocol.UbuntuSecurityUpdateV1TrustStateReady && state.keyEpoch != nil && state.keyFingerprint != nil && s.signer != nil {
				var instanceID uuid.UUID
				if err := tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err == nil && instanceID != uuid.Nil {
					epoch, hold, keyErr := s.signer.UbuntuUpdateKey(ctx, tx, instanceID, *state.keyEpoch, *state.keyFingerprint)
					if keyErr == nil {
						overview.KeyEligible = epoch > 0
						if hold != "" {
							overview.KeyHoldReason = &hold
						}
					}
				}
			}
			assessmentView := &AssessmentView{
				State:   state.assessmentState,
				Updates: []protocol.UbuntuSecurityUpdateCandidateV1{},
			}
			if state.assessmentState == protocol.UbuntuSecurityUpdateV1AssessmentStateComplete {
				if state.observationID != nil {
					obsStr := state.observationID.String()
					assessmentView.ObservationID = &obsStr
				}
				if state.observedAt != nil {
					t := state.observedAt.UTC()
					assessmentView.ObservedAt = &t
				}
				if state.indexDate != nil {
					t := state.indexDate.UTC()
					assessmentView.IndexDate = &t
				}
				if state.indexExpiresAt != nil {
					t := state.indexExpiresAt.UTC()
					assessmentView.IndexExpiresAt = &t
					assessmentView.Expired = !t.After(now)
				}
				var stored protocol.UbuntuSecurityUpdateAssessmentV1
				if err := json.Unmarshal(state.assessmentRaw, &stored); err != nil {
					return ErrUnavailable
				}
				if stored.Updates != nil {
					assessmentView.Updates = *stored.Updates
				}
			}
			overview.Assessment = assessmentView
		}
		rows, err := tx.Query(ctx, requestSummarySelect+` WHERE r.device_id=$1 ORDER BY r.created_at DESC, r.run_id DESC LIMIT $2`, devUUID, deviceRecentLimit)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			summary, _, err := scanRequestSummary(rows)
			if err != nil {
				return ErrUnavailable
			}
			if overview.ActiveRequest == nil && (summary.State == StateWaitingForHost || summary.State == StateDelivered) {
				copySummary := summary
				overview.ActiveRequest = &copySummary
			}
			overview.RecentRequests = append(overview.RecentRequests, summary)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return DeviceOverview{}, err
	}
	return overview, nil
}

// PreviewPlan resolves the exact transitive closure of requested packages and
// linked dependency upgrades from the host's stored fresh assessment without
// creating a request.
func (s *Service) PreviewPlan(ctx context.Context, session auth.Session, deviceID string, input PlanInput) (PlanPreview, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return PlanPreview{}, ErrUnavailable
	}
	devUUID, err := canonicalid.Read(deviceID)
	if err != nil {
		return PlanPreview{}, ErrNotFound
	}
	obsUUID, err := canonicalid.Read(input.ObservationID)
	if err != nil || len(input.RequestedPackages) == 0 {
		return PlanPreview{}, ErrInvalid
	}
	var preview PlanPreview
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := authorizeDeviceScope(ctx, tx, session, now, authz.OperationsCreate, auth.LockNone, devUUID); err != nil {
			return err
		}
		var platform string
		err = tx.QueryRow(ctx, `SELECT platform FROM managed_endpoints WHERE id=$1`, devUUID).Scan(&platform)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		if platform != "linux" {
			return conflict(ConflictUnsupportedPlatform)
		}
		state, err := loadStoredDeviceState(ctx, tx, devUUID)
		if err != nil {
			return err
		}
		updates, err := validateDeviceReadyForPlan(state, obsUUID, now)
		if err != nil {
			return err
		}
		all, requestedOut, linkedOut, err := ComputePlanClosure(updates, input.RequestedPackages)
		if err != nil {
			return err
		}
		expiresAt := now.UTC().Add(defaultRequestLifetime)
		if state.indexExpiresAt.Before(expiresAt) {
			expiresAt = state.indexExpiresAt.UTC()
		}
		if !expiresAt.After(now) {
			return conflict(ConflictAssessmentStale)
		}
		preview = PlanPreview{
			DeviceID:       devUUID.String(),
			ObservationID:  obsUUID.String(),
			ObservedAt:     state.observedAt.UTC(),
			IndexDate:      state.indexDate.UTC(),
			IndexExpiresAt: state.indexExpiresAt.UTC(),
			ExpiresAt:      expiresAt,
			RebootRequired: state.rebootRequired,
			Requested:      requestedOut,
			Linked:         linkedOut,
			Packages:       all,
		}
		return nil
	})
	if err != nil {
		return PlanPreview{}, err
	}
	return preview, nil
}

// CreateRequest validates idempotency, host readiness and exact reviewed-plan
// equality, queues a new request in waiting-for-host state and audits
// ubuntu.security-update.requested.
func (s *Service) CreateRequest(ctx context.Context, session auth.Session, deviceID string, idempotencyKey string, input CreateRequestInput) (CreateRequestResult, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return CreateRequestResult{}, ErrUnavailable
	}
	devUUID, err := canonicalid.Read(deviceID)
	if err != nil {
		return CreateRequestResult{}, ErrNotFound
	}
	if len(idempotencyKey) < minIdempotencyBytes || len(idempotencyKey) > maxIdempotencyBytes {
		return CreateRequestResult{}, ErrInvalid
	}
	obsUUID, err := canonicalid.Read(input.ObservationID)
	if err != nil || len(input.RequestedPackages) == 0 || len(input.ReviewedPackages) == 0 {
		return CreateRequestResult{}, ErrInvalid
	}
	fingerprint, err := RequestFingerprint(obsUUID.String(), input.RequestedPackages, input.ReviewedPackages)
	if err != nil {
		return CreateRequestResult{}, ErrInvalid
	}
	idemDigest := sha256.Sum256([]byte(idempotencyKey))

	var result CreateRequestResult
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := authorizeDeviceScope(ctx, tx, session, now, authz.OperationsCreate, auth.LockShare, devUUID)
		if err != nil {
			return err
		}
		var platform string
		err = tx.QueryRow(ctx, `SELECT platform FROM managed_endpoints WHERE id=$1 FOR UPDATE`, devUUID).Scan(&platform)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		if platform != "linux" {
			return conflict(ConflictUnsupportedPlatform)
		}
		if err := expireDueForDevice(ctx, tx, devUUID, now); err != nil {
			return err
		}
		// Idempotency check before checking active request / current assessment so
		// retries after transient network errors replay cleanly.
		var existingRunID uuid.UUID
		var storedFingerprint []byte
		err = tx.QueryRow(ctx, `SELECT run_id, request_fingerprint
			FROM ubuntu_security_update_requests
			WHERE device_id=$1 AND idempotency_key_digest=$2`, devUUID, idemDigest[:]).Scan(&existingRunID, &storedFingerprint)
		switch {
		case err == nil:
			if !bytes.Equal(storedFingerprint, fingerprint[:]) {
				return conflict(ConflictIdempotencyMismatch)
			}
			detail, err := loadRequestDetailTx(ctx, tx, existingRunID)
			if err != nil {
				return err
			}
			result = CreateRequestResult{Request: detail, Replayed: true}
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return ErrUnavailable
		}
		var activeExists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(
				SELECT 1 FROM ubuntu_security_update_requests
				WHERE device_id=$1 AND state IN ('waiting-for-host', 'delivered')
			)`, devUUID).Scan(&activeExists); err != nil {
			return ErrUnavailable
		}
		if activeExists {
			return conflict(ConflictActiveRequestExists)
		}
		state, err := loadStoredDeviceState(ctx, tx, devUUID)
		if err != nil {
			return err
		}
		updates, err := validateDeviceReadyForPlan(state, obsUUID, now)
		if err != nil {
			return err
		}
		computed, _, _, err := ComputePlanClosure(updates, input.RequestedPackages)
		if err != nil {
			return err
		}
		if err := VerifyReviewedPackages(computed, input.ReviewedPackages); err != nil {
			return err
		}
		expiresAt := now.UTC().Add(defaultRequestLifetime)
		if state.indexExpiresAt.Before(expiresAt) {
			expiresAt = state.indexExpiresAt.UTC()
		}
		if !expiresAt.After(now) {
			return conflict(ConflictAssessmentStale)
		}
		packagesJSON, err := json.Marshal(computed)
		if err != nil {
			return ErrUnavailable
		}
		runID := uuid.New()
		var agentTokenID, agentUseID uuid.NullUUID
		if session.AgentGrant != nil {
			agentTokenID = uuid.NullUUID{UUID: session.AgentGrant.TokenID, Valid: true}
			agentUseID = uuid.NullUUID{UUID: session.AgentGrant.UseID, Valid: true}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ubuntu_security_update_requests (
				run_id, device_id, observation_id, index_expires_at,
				requested_by_user_id, agent_token_id, agent_use_id,
				idempotency_key_digest, request_fingerprint, packages,
				state, created_at, expires_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'waiting-for-host',$11,$12)`,
			runID, devUUID, obsUUID, state.indexExpiresAt.UTC(),
			actor.Principal.UserID, agentTokenID, agentUseID,
			idemDigest[:], fingerprint[:], packagesJSON,
			now.UTC(), expiresAt); err != nil {
			return ErrUnavailable
		}
		if err := audit.AppendUbuntuSecurityUpdate(ctx, tx, audit.UbuntuSecurityUpdate{
			Event:         audit.UbuntuSecurityUpdateRequested,
			Actor:         actor.Principal.UserID,
			RunID:         runID,
			DeviceID:      devUUID,
			ObservationID: obsUUID,
			PackageCount:  len(computed),
			AgentUseID:    agentUseID.UUID,
			At:            now,
		}); err != nil {
			return ErrUnavailable
		}
		detail, err := loadRequestDetailTx(ctx, tx, runID)
		if err != nil {
			return err
		}
		result = CreateRequestResult{Request: detail, Replayed: false}
		return nil
	})
	if err != nil {
		return CreateRequestResult{}, err
	}
	return result, nil
}

// ListRequests lists Ubuntu security update requests filtered to the caller's
// accessible devices, ordered by (created_at DESC, run_id DESC).
func (s *Service) ListRequests(ctx context.Context, session auth.Session, filter ListFilter) (RequestList, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return RequestList{}, ErrUnavailable
	}
	limit := filter.Limit
	if limit == 0 {
		limit = defaultListLimit
	}
	if limit < 1 || limit > maxListLimit {
		return RequestList{}, ErrInvalid
	}
	var deviceUUID *uuid.UUID
	if filter.DeviceID != "" {
		parsed, err := canonicalid.Read(filter.DeviceID)
		if err != nil {
			return RequestList{}, ErrInvalid
		}
		deviceUUID = &parsed
	}
	if filter.State != "" && !ValidRequestState(filter.State) {
		return RequestList{}, ErrInvalid
	}
	var beforeRunUUID *uuid.UUID
	if (filter.Before != nil) != (filter.BeforeRunID != "") {
		return RequestList{}, ErrInvalid
	}
	if filter.BeforeRunID != "" {
		parsed, err := canonicalid.Read(filter.BeforeRunID)
		if err != nil {
			return RequestList{}, ErrInvalid
		}
		beforeRunUUID = &parsed
	}
	var list RequestList
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("operations.read", authz.OperationsRead))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		// Expire due open requests so Activity never displays past-due requests as open.
		if err := expireDueBatchTx(ctx, tx, now); err != nil {
			return err
		}
		var where []string
		var args []any
		addArg := func(v any) string {
			args = append(args, v)
			return fmt.Sprintf("$%d", len(args))
		}
		if restricted {
			uArg := addArg(actor.Principal.UserID)
			qArg := addArg(qualified)
			where = append(where, fmt.Sprintf("public.access_endpoint(%s::uuid, %s::uuid[], false, NULL::uuid[], r.device_id)", uArg, qArg))
		}
		if deviceUUID != nil {
			where = append(where, "r.device_id = "+addArg(*deviceUUID))
		}
		if filter.State != "" {
			where = append(where, "r.state = "+addArg(filter.State))
		}
		if filter.Before != nil && beforeRunUUID != nil {
			tArg := addArg(filter.Before.UTC())
			idArg := addArg(*beforeRunUUID)
			where = append(where, fmt.Sprintf("(r.created_at, r.run_id) < (%s, %s)", tArg, idArg))
		}
		query := requestSummarySelect
		if len(where) > 0 {
			query += " WHERE " + strings.Join(where, " AND ")
		}
		query += " ORDER BY r.created_at DESC, r.run_id DESC LIMIT " + addArg(limit+1)
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		items := make([]RequestSummary, 0, limit)
		for rows.Next() {
			summary, _, err := scanRequestSummary(rows)
			if err != nil {
				return ErrUnavailable
			}
			items = append(items, summary)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		var next *ListCursor
		if len(items) > limit {
			items = items[:limit]
			last := items[len(items)-1]
			next = &ListCursor{Before: last.CreatedAt, BeforeRunID: last.RunID}
		}
		list = RequestList{Items: items, NextCursor: next}
		return nil
	})
	if err != nil {
		return RequestList{}, err
	}
	return list, nil
}

// GetRequest returns one Ubuntu security update request with its reviewed
// plan, its APT transaction result (when reported) and the host's latest
// inventory state kept strictly separate.
func (s *Service) GetRequest(ctx context.Context, session auth.Session, runID string) (RequestDetail, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return RequestDetail{}, ErrUnavailable
	}
	id, err := canonicalid.Read(runID)
	if err != nil {
		return RequestDetail{}, ErrNotFound
	}
	var detail RequestDetail
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("operations.read", authz.OperationsRead))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		var deviceID uuid.UUID
		err = tx.QueryRow(ctx, `SELECT device_id FROM ubuntu_security_update_requests WHERE run_id=$1`, id).Scan(&deviceID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("operations.read", authz.OperationsRead), devicescope.Target{Kind: devicescope.TargetEndpoint, ID: deviceID})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result != auth.Permit {
			if restricted {
				return ErrNotFound
			}
			return ErrForbidden
		}
		if err := expireDueForRun(ctx, tx, id, now); err != nil {
			return err
		}
		detail, err = loadRequestDetailTx(ctx, tx, id)
		return err
	})
	if err != nil {
		return RequestDetail{}, err
	}
	return detail, nil
}

// CancelRequest cancels a waiting-for-host request before delivery. Returns
// ErrConflict once the request has been delivered or reached a terminal state.
func (s *Service) CancelRequest(ctx context.Context, session auth.Session, runID string) (RequestDetail, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return RequestDetail{}, ErrUnavailable
	}
	id, err := canonicalid.Read(runID)
	if err != nil {
		return RequestDetail{}, ErrNotFound
	}
	var detail RequestDetail
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsCancel, auth.LockShare)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("operations.cancel", authz.OperationsCancel))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		var deviceID uuid.UUID
		var state string
		var expiresAt time.Time
		err = tx.QueryRow(ctx, `SELECT device_id, state, expires_at
			FROM ubuntu_security_update_requests
			WHERE run_id=$1
			FOR UPDATE`, id).Scan(&deviceID, &state, &expiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("operations.cancel", authz.OperationsCancel), devicescope.Target{Kind: devicescope.TargetEndpoint, ID: deviceID})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result != auth.Permit {
			if restricted {
				return ErrNotFound
			}
			return ErrForbidden
		}
		if state == StateWaitingForHost && !expiresAt.After(now) {
			if err := expireLockedRequest(ctx, tx, id, deviceID, now); err != nil {
				return err
			}
			return conflict(ConflictCannotCancel)
		}
		if state != StateWaitingForHost {
			return conflict(ConflictCannotCancel)
		}
		tag, err := tx.Exec(ctx, `UPDATE ubuntu_security_update_requests
			SET state='cancelled', payload=NULL, signature=NULL
			WHERE run_id=$1 AND state='waiting-for-host'`, id)
		if err != nil {
			return ErrUnavailable
		}
		if tag.RowsAffected() != 1 {
			return conflict(ConflictCannotCancel)
		}
		if err := audit.AppendUbuntuSecurityUpdate(ctx, tx, audit.UbuntuSecurityUpdate{
			Event:      audit.UbuntuSecurityUpdateCancelled,
			Actor:      actor.Principal.UserID,
			RunID:      id,
			DeviceID:   deviceID,
			AgentUseID: session.AgentUseID().UUID,
			At:         now,
		}); err != nil {
			return ErrUnavailable
		}
		detail, err = loadRequestDetailTx(ctx, tx, id)
		return err
	})
	if err != nil {
		return RequestDetail{}, err
	}
	return detail, nil
}

func expireDueBatchTx(ctx context.Context, tx pgx.Tx, now time.Time) error {
	type dueRow struct {
		runID    uuid.UUID
		deviceID uuid.UUID
	}
	rows, err := tx.Query(ctx, `SELECT run_id, device_id
		FROM ubuntu_security_update_requests
		WHERE state IN ('waiting-for-host', 'delivered') AND expires_at <= $1
		ORDER BY expires_at ASC, run_id ASC
		LIMIT $2
		FOR UPDATE SKIP LOCKED`, now, expirySweepBatchSize)
	if err != nil {
		return ErrUnavailable
	}
	var due []dueRow
	for rows.Next() {
		var item dueRow
		if err := rows.Scan(&item.runID, &item.deviceID); err != nil {
			rows.Close()
			return ErrUnavailable
		}
		due = append(due, item)
	}
	rows.Close()
	if rows.Err() != nil {
		return ErrUnavailable
	}
	for _, item := range due {
		if err := expireLockedRequest(ctx, tx, item.runID, item.deviceID, now); err != nil {
			return err
		}
	}
	return nil
}

func loadRequestDetailTx(ctx context.Context, tx pgx.Tx, runID uuid.UUID) (RequestDetail, error) {
	var (
		summary          RequestSummary
		packagesRaw      []byte
		agentToken       uuid.NullUUID
		indexExpiresAt   time.Time
		signingKeyEpoch  *int64
		issuedAt         *time.Time
		startedAt        *time.Time
		dpkgExit         *int16
		packageOutcomes  []byte
		resultReceivedAt *time.Time
	)
	err := tx.QueryRow(ctx, `SELECT
			r.run_id::text,
			r.device_id::text,
			e.name,
			r.observation_id::text,
			r.state,
			r.closed_reason,
			r.refusal_reason,
			r.packages,
			r.requested_by_user_id::text,
			CASE WHEN u.display_name_source IN ('scim', 'owner-maintained') THEN u.display_name ELSE NULL END,
			r.agent_token_id,
			r.created_at,
			r.expires_at,
			r.delivered_at,
			r.finished_at,
			r.reboot_required_before,
			r.reboot_required_after,
			r.dpkg_exit_code,
			r.index_expires_at,
			r.signing_key_epoch,
			r.issued_at,
			r.started_at,
			r.package_outcomes,
			r.result_received_at
		FROM ubuntu_security_update_requests r
		JOIN managed_endpoints e ON e.id = r.device_id
		JOIN users u ON u.id = r.requested_by_user_id
		WHERE r.run_id=$1`, runID).Scan(
		&summary.RunID,
		&summary.DeviceID,
		&summary.DeviceName,
		&summary.ObservationID,
		&summary.State,
		&summary.ClosedReason,
		&summary.RefusalReason,
		&packagesRaw,
		&summary.RequestedByUserID,
		&summary.RequestedByDisplayName,
		&agentToken,
		&summary.CreatedAt,
		&summary.ExpiresAt,
		&summary.DeliveredAt,
		&summary.FinishedAt,
		&summary.RebootRequiredBefore,
		&summary.RebootRequiredAfter,
		&dpkgExit,
		&indexExpiresAt,
		&signingKeyEpoch,
		&issuedAt,
		&startedAt,
		&packageOutcomes,
		&resultReceivedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return RequestDetail{}, ErrNotFound
	}
	if err != nil {
		return RequestDetail{}, ErrUnavailable
	}
	var packages []protocol.UbuntuSecurityUpdatePlanPackageV1
	if err := json.Unmarshal(packagesRaw, &packages); err != nil {
		return RequestDetail{}, ErrUnavailable
	}
	summary.RequestedCount, summary.LinkedCount = countSelections(packages)
	summary.PackageCount = len(packages)
	summary.ViaAgentCredential = agentToken.Valid
	summary.CanCancel = summary.State == StateWaitingForHost
	summary.CreatedAt = summary.CreatedAt.UTC()
	summary.ExpiresAt = summary.ExpiresAt.UTC()
	if summary.DeliveredAt != nil {
		t := summary.DeliveredAt.UTC()
		summary.DeliveredAt = &t
	}
	if summary.FinishedAt != nil {
		t := summary.FinishedAt.UTC()
		summary.FinishedAt = &t
	}
	if dpkgExit != nil {
		code := int(*dpkgExit)
		summary.DpkgExitCode = &code
	}
	if issuedAt != nil {
		t := issuedAt.UTC()
		issuedAt = &t
	}
	var txResult *TransactionResult
	if resultReceivedAt != nil && summary.FinishedAt != nil {
		var outcomes []protocol.UbuntuSecurityUpdatePackageOutcomeV1
		if len(packageOutcomes) > 0 {
			if err := json.Unmarshal(packageOutcomes, &outcomes); err != nil {
				return RequestDetail{}, ErrUnavailable
			}
		}
		if outcomes == nil {
			outcomes = []protocol.UbuntuSecurityUpdatePackageOutcomeV1{}
		}
		var startedUTC *time.Time
		if startedAt != nil {
			t := startedAt.UTC()
			startedUTC = &t
		}
		txResult = &TransactionResult{
			Outcome:              summary.State,
			RefusalReason:        summary.RefusalReason,
			StartedAt:            startedUTC,
			FinishedAt:           summary.FinishedAt.UTC(),
			RebootRequiredBefore: summary.RebootRequiredBefore,
			RebootRequiredAfter:  summary.RebootRequiredAfter,
			DpkgExitCode:         summary.DpkgExitCode,
			Packages:             outcomes,
			ReceivedAt:           resultReceivedAt.UTC(),
		}
	}
	deviceUUID, err := canonicalid.Read(summary.DeviceID)
	if err != nil {
		return RequestDetail{}, ErrUnavailable
	}
	latestInventory, err := loadLatestInventoryTx(ctx, tx, deviceUUID, packages)
	if err != nil {
		return RequestDetail{}, err
	}
	return RequestDetail{
		RequestSummary:    summary,
		IndexExpiresAt:    indexExpiresAt.UTC(),
		SigningKeyEpoch:   signingKeyEpoch,
		IssuedAt:          issuedAt,
		Packages:          packages,
		TransactionResult: txResult,
		LatestInventory:   latestInventory,
	}, nil
}

func loadLatestInventoryTx(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, planned []protocol.UbuntuSecurityUpdatePlanPackageV1) (*LatestInventorySnapshot, error) {
	plannedKeys := make(map[[2]string]bool, len(planned))
	for _, pkg := range planned {
		plannedKeys[packageKey(pkg.Name, pkg.Architecture)] = true
	}
	snapshot := &LatestInventorySnapshot{PendingPlannedPackages: []InventoryPackageUpdate{}}
	hasData := false
	var statusTimestamp time.Time
	hasStatusAssessment := false

	state, err := loadStoredDeviceState(ctx, tx, deviceID)
	if err != nil {
		return nil, err
	}
	if state != nil {
		hasData = true
		hasStatusAssessment = true
		statusAt := state.statusAt.UTC()
		snapshot.StatusAt = &statusAt
		snapshot.RebootRequired = state.rebootRequired
		snapshot.AssessmentState = &state.assessmentState
		statusTimestamp = statusAt
		if state.observationID != nil {
			obsStr := state.observationID.String()
			snapshot.ObservationID = &obsStr
		}
		if state.observedAt != nil {
			t := state.observedAt.UTC()
			snapshot.ObservedAt = &t
			statusTimestamp = t
		}
		if state.indexExpiresAt != nil {
			t := state.indexExpiresAt.UTC()
			snapshot.IndexExpiresAt = &t
		}
		if state.assessmentState == protocol.UbuntuSecurityUpdateV1AssessmentStateComplete && len(state.assessmentRaw) > 0 {
			var stored protocol.UbuntuSecurityUpdateAssessmentV1
			if err := json.Unmarshal(state.assessmentRaw, &stored); err == nil && stored.Updates != nil {
				for _, u := range *stored.Updates {
					if plannedKeys[packageKey(u.Name, u.Architecture)] {
						snapshot.PendingPlannedPackages = append(snapshot.PendingPlannedPackages, InventoryPackageUpdate{
							Name:         u.Name,
							Architecture: u.Architecture,
							Installed:    u.Installed,
							Candidate:    u.Candidate,
							Eligibility:  u.Eligibility,
						})
					}
				}
			}
		}
	}

	var collectedAt time.Time
	var factsRaw []byte
	err = tx.QueryRow(ctx, `SELECT collected_at, facts
		FROM device_fact_observations
		WHERE device_id=$1
		ORDER BY collected_at DESC, accepted_at DESC
		LIMIT 1`, deviceID).Scan(&collectedAt, &factsRaw)
	if err == nil {
		hasData = true
		collectedUTC := collectedAt.UTC()
		snapshot.CollectedAt = &collectedUTC
		var facts struct {
			UbuntuSecurityUpdates *struct {
				State          string `json:"state"`
				ObservedAt     string `json:"observedAt"`
				IndexExpiresAt string `json:"indexExpiresAt"`
				Updates        []struct {
					Name         string `json:"name"`
					Architecture string `json:"architecture"`
					Installed    string `json:"installed"`
					Candidate    string `json:"candidate"`
					Eligibility  string `json:"eligibility"`
				} `json:"updates"`
			} `json:"ubuntuSecurityUpdates"`
		}
		if json.Unmarshal(factsRaw, &facts) == nil && facts.UbuntuSecurityUpdates != nil {
			u := facts.UbuntuSecurityUpdates
			factsTimestamp := collectedUTC
			var factsObservedAt *time.Time
			if t, parseErr := time.Parse(time.RFC3339, u.ObservedAt); parseErr == nil {
				utc := t.UTC()
				factsObservedAt = &utc
				factsTimestamp = utc
			}
			var factsIndexExpiresAt *time.Time
			if t, parseErr := time.Parse(time.RFC3339, u.IndexExpiresAt); parseErr == nil {
				utc := t.UTC()
				factsIndexExpiresAt = &utc
			}
			if !hasStatusAssessment || factsTimestamp.After(statusTimestamp) {
				snapshot.AssessmentState = &u.State
				snapshot.ObservationID = nil
				snapshot.ObservedAt = factsObservedAt
				snapshot.IndexExpiresAt = factsIndexExpiresAt
				pending := make([]InventoryPackageUpdate, 0)
				for _, row := range u.Updates {
					if plannedKeys[packageKey(row.Name, row.Architecture)] {
						pending = append(pending, InventoryPackageUpdate{
							Name:         row.Name,
							Architecture: row.Architecture,
							Installed:    row.Installed,
							Candidate:    row.Candidate,
							Eligibility:  row.Eligibility,
						})
					}
				}
				snapshot.PendingPlannedPackages = pending
			}
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnavailable
	}

	if !hasData {
		return nil, nil
	}
	return snapshot, nil
}
