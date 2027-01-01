// Package compliance owns authenticated Homebrew containment evidence and the
// closed Owner-facing compliance projection.
package compliance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/compliancedb"
)

var (
	ErrInvalidInput = errors.New("containment report is invalid")
	ErrUnauthorized = errors.New("containment authority is unavailable")
	ErrConflict     = errors.New("containment report conflicts")
	ErrForbidden    = errors.New("compliance read authority is unavailable")
	ErrNotFound     = errors.New("compliance device is unavailable")
	ErrUnavailable  = errors.New("compliance service is unavailable")
)

type Service struct {
	pool     *pgxpool.Pool
	appender audit.Appender
}

func NewService(pool *pgxpool.Pool, appender audit.Appender) *Service {
	return &Service{pool: pool, appender: appender}
}

type Receipt struct {
	executionID      string
	acceptedAt       time.Time
	complianceStatus string
	outcome          protocol.HomebrewContainmentOutcomeV1
}

func (receipt Receipt) ExecutionID() string                            { return receipt.executionID }
func (receipt Receipt) AcceptedAt() time.Time                          { return receipt.acceptedAt }
func (receipt Receipt) ComplianceStatus() string                       { return receipt.complianceStatus }
func (receipt Receipt) Outcome() protocol.HomebrewContainmentOutcomeV1 { return receipt.outcome }

type resultStatus string

const (
	resultCommitted resultStatus = "committed"
	resultReplayed  resultStatus = "replayed"
)

type Result struct {
	status  resultStatus
	receipt Receipt
}

func (result Result) Status() string   { return string(result.status) }
func (result Result) Receipt() Receipt { return result.receipt }

func (service *Service) Accept(ctx context.Context, sessionToken endpoint.SessionTokenDigest, raw []byte) (Result, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil || len(sessionToken) == 0 {
		return Result{}, ErrUnavailable
	}
	owned := append([]byte(nil), raw...)
	report, err := protocol.DecodeHomebrewContainmentReportV1(owned)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	effectiveRevision, err := containmentEffectiveRevision(report.EffectiveRevision)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	executionID, err := canonicalUUID(report.ExecutionID)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	digest, err := protocol.HashHomebrewContainmentReportV1(report)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	canonicalChanges, err := protocol.CanonicalizeHomebrewContainmentChangesV1(report.UnexpectedChanges)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	changes, err := containmentChangesJSON(canonicalChanges)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	input := acceptanceInput{
		sessionToken: append([]byte(nil), sessionToken...), report: report, effectiveRevision: effectiveRevision,
		executionID: executionID, requestDigest: digest[:], changes: changes,
	}
	var result Result
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		accepted, err := service.acceptTx(ctx, tx, input)
		if err != nil {
			return err
		}
		result = accepted.result
		if accepted.replayed {
			return nil
		}
		entry, err := audit.NewHomebrewContainmentRecorded(
			audit.Server(), accepted.deviceID.String(), report.ExecutionID,
			accepted.result.receipt.acceptedAt, audit.ContainmentOutcome(report.Outcome),
		)
		if err != nil {
			return ErrUnavailable
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrUnauthorized), errors.Is(err, ErrConflict):
			return Result{}, err
		default:
			return Result{}, ErrUnavailable
		}
	}
	return result, nil
}

type acceptanceInput struct {
	sessionToken      []byte
	report            protocol.HomebrewContainmentReportV1
	effectiveRevision int64
	executionID       uuid.UUID
	requestDigest     []byte
	changes           []byte
}

type acceptanceResult struct {
	result   Result
	deviceID uuid.UUID
	replayed bool
}

func (service *Service) acceptTx(ctx context.Context, tx pgx.Tx, input acceptanceInput) (acceptanceResult, error) {
	queries := compliancedb.New(tx)
	locked, err := deviceauthority.ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(input.sessionToken))
	if errors.Is(err, deviceauthority.ErrUnknownToken) || errors.Is(err, deviceauthority.ErrUnauthorized) {
		return acceptanceResult{}, ErrUnauthorized
	}
	if err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	deviceID, err := canonicalid.Read(locked.DeviceID)
	if err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	devicePG := pgconv.UUID(deviceID)
	priorState, priorStatusErr := queries.LockComplianceState(ctx, devicePG)
	if priorStatusErr != nil && !errors.Is(priorStatusErr, pgx.ErrNoRows) {
		return acceptanceResult{}, ErrUnavailable
	}
	if priorStatusErr == nil && (!validCurrentStatus(priorState.Status) || !priorState.UpdatedAt.Valid) {
		return acceptanceResult{}, ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	if priorStatusErr == nil {
		now = nextComplianceAcceptedAt(now, priorState.UpdatedAt.Time)
	}
	if !locked.IdleExpiresAt.After(now) || !locked.AbsoluteExpiry.After(now) {
		return acceptanceResult{}, ErrUnauthorized
	}

	existing, err := queries.GetContainmentReport(ctx, compliancedb.GetContainmentReportParams{
		DeviceID: devicePG, ExecutionID: pgconv.UUID(input.executionID),
	})
	if err == nil {
		if !bytes.Equal(existing.RequestDigest, input.requestDigest) {
			return acceptanceResult{}, ErrConflict
		}
		if !existing.AcceptedAt.Valid {
			return acceptanceResult{}, ErrUnavailable
		}
		status := existing.ComplianceStatus
		if status != "compliant" && status != "non-compliant" {
			return acceptanceResult{}, ErrUnavailable
		}
		outcome, err := receiptOutcome(ctx, tx, devicePG, existing.AcceptedAt.Time, protocol.HomebrewContainmentOutcomeV1(existing.Outcome), status)
		if err != nil {
			return acceptanceResult{}, ErrUnavailable
		}
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, deviceID.String()); err != nil {
			return acceptanceResult{}, ErrUnavailable
		}
		return acceptanceResult{replayed: true, result: Result{status: resultReplayed, receipt: Receipt{
			executionID: input.executionID.String(), acceptedAt: existing.AcceptedAt.Time.UTC(), complianceStatus: status, outcome: outcome,
		}}}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return acceptanceResult{}, ErrUnavailable
	}
	complianceStatus := "compliant"
	if (priorStatusErr == nil && priorState.Status == "non-compliant") || containmentViolation(input.report.Outcome) {
		complianceStatus = "non-compliant"
	}

	if err := queries.InsertContainmentReport(ctx, compliancedb.InsertContainmentReportParams{
		DeviceID: devicePG, ExecutionID: pgconv.UUID(input.executionID), RequestDigest: input.requestDigest,
		Operation: string(input.report.Operation), TargetKind: string(input.report.Target.Kind), TargetIdentity: input.report.Target.Identity,
		EffectiveRevision: input.effectiveRevision, AuthenticatedEnvelopeDigest: input.report.AuthenticatedEnvelopeDigest,
		PlanDigest: input.report.PlanDigest, PreStateDigest: input.report.PreStateDigest,
		PostStateDigest: pgconv.OptionalText(input.report.PostStateDigest), Outcome: string(input.report.Outcome),
		ComplianceStatus: complianceStatus, AcceptedAt: pgconv.Timestamptz(now.UTC()),
	}); err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	if len(input.report.UnexpectedChanges) != 0 {
		if err := queries.InsertContainmentUnexpectedChanges(ctx, compliancedb.InsertContainmentUnexpectedChangesParams{
			DeviceID: devicePG, ExecutionID: pgconv.UUID(input.executionID), Changes: input.changes,
		}); err != nil {
			return acceptanceResult{}, ErrUnavailable
		}
	}
	state, err := queries.UpsertComplianceState(ctx, compliancedb.UpsertComplianceStateParams{
		DeviceID: devicePG, IsViolation: containmentViolation(input.report.Outcome), AcceptedAt: pgconv.Timestamptz(now.UTC()),
		ExecutionID: pgconv.UUID(input.executionID), Outcome: string(input.report.Outcome),
	})
	projectedStatus := complianceStatus
	if priorState.Status == "not-evaluated" && complianceStatus == "compliant" &&
		input.report.Outcome != protocol.HomebrewContainmentOutcomeV1ExecutedContained {
		projectedStatus = "not-evaluated"
	}
	if err != nil || state.Status != projectedStatus {
		return acceptanceResult{}, ErrUnavailable
	}
	outcome, err := receiptOutcome(ctx, tx, devicePG, now, input.report.Outcome, complianceStatus)
	if err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, deviceID.String()); err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	return acceptanceResult{deviceID: deviceID, result: Result{status: resultCommitted, receipt: Receipt{
		executionID: input.executionID.String(), acceptedAt: now.UTC(), complianceStatus: complianceStatus, outcome: outcome,
	}}}, nil
}

func nextComplianceAcceptedAt(now, prior time.Time) time.Time {
	now = now.UTC()
	prior = prior.UTC()
	if now.After(prior) {
		return now
	}
	return prior.Add(time.Microsecond)
}

func receiptOutcome(ctx context.Context, tx pgx.Tx, deviceID pgtype.UUID, acceptedAt time.Time, reportOutcome protocol.HomebrewContainmentOutcomeV1, complianceStatus string) (protocol.HomebrewContainmentOutcomeV1, error) {
	if !ValidContainmentOutcome(reportOutcome) || (complianceStatus != "compliant" && complianceStatus != "non-compliant") {
		return "", ErrUnavailable
	}
	if complianceStatus == "compliant" || containmentViolation(reportOutcome) {
		return reportOutcome, nil
	}
	var outcome string
	err := tx.QueryRow(ctx, `
		SELECT outcome
		FROM homebrew_containment_reports
		WHERE device_id = $1
		  AND accepted_at <= $2
		  AND outcome IN ('containment-breach', 'containment-unknown')
		ORDER BY accepted_at DESC, execution_id DESC
		LIMIT 1`, deviceID, pgconv.Timestamptz(acceptedAt.UTC())).Scan(&outcome)
	if err != nil {
		return "", err
	}
	result := protocol.HomebrewContainmentOutcomeV1(outcome)
	if !ValidContainmentOutcome(result) || !containmentViolation(result) {
		return "", ErrUnavailable
	}
	return result, nil
}

func ValidContainmentOutcome(outcome protocol.HomebrewContainmentOutcomeV1) bool {
	switch outcome {
	case protocol.HomebrewContainmentOutcomeV1PolicyUnavailableOrCorrupt,
		protocol.HomebrewContainmentOutcomeV1TargetDenied,
		protocol.HomebrewContainmentOutcomeV1PredictionUnavailableOrAmbiguous,
		protocol.HomebrewContainmentOutcomeV1PredictedMemberDenied,
		protocol.HomebrewContainmentOutcomeV1PreStateChanged,
		protocol.HomebrewContainmentOutcomeV1ExecutedContained,
		protocol.HomebrewContainmentOutcomeV1ExecutedWithAdmittedDivergence,
		protocol.HomebrewContainmentOutcomeV1ExecutionFailedContained,
		protocol.HomebrewContainmentOutcomeV1ContainmentBreach,
		protocol.HomebrewContainmentOutcomeV1ContainmentUnknown:
		return true
	default:
		return false
	}
}

func containmentEffectiveRevision(value uint64) (int64, error) {
	if value > math.MaxInt64 {
		return 0, ErrInvalidInput
	}
	return int64(value), nil
}

type storedContainmentChange struct {
	Kind       string `json:"kind"`
	Identity   string `json:"identity"`
	ChangeKind string `json:"change_kind"`
	Admission  string `json:"admission"`
}

func containmentChangesJSON(changes []protocol.HomebrewContainmentChangeV1) ([]byte, error) {
	stored := make([]storedContainmentChange, 0, len(changes))
	for _, change := range changes {
		stored = append(stored, storedContainmentChange{
			Kind: string(change.Reference.Kind), Identity: change.Reference.Identity,
			ChangeKind: string(change.Change), Admission: string(change.Admission),
		})
	}
	return json.Marshal(stored)
}

func containmentViolation(outcome protocol.HomebrewContainmentOutcomeV1) bool {
	return outcome == protocol.HomebrewContainmentOutcomeV1ContainmentBreach ||
		outcome == protocol.HomebrewContainmentOutcomeV1ContainmentUnknown
}

// Violation identifies the report that last set the sticky posture.
type Violation struct {
	ExecutionID string `json:"executionId"`
	Outcome     string `json:"outcome"`
}

type DeviceCompliance struct {
	DeviceID          string     `json:"deviceId"`
	Status            string     `json:"status"`
	FirstViolationAt  *time.Time `json:"firstViolationAt"`
	LastViolationAt   *time.Time `json:"lastViolationAt"`
	LatestExecutionID *string    `json:"latestExecutionId"`
	LatestOutcome     *string    `json:"latestOutcome"`
	LatestViolation   *Violation `json:"latestViolation,omitempty"`
}

func (service *Service) Read(ctx context.Context, session auth.Session, deviceID string) (DeviceCompliance, error) {
	if service == nil || service.pool == nil || ctx == nil || (session.AgentGrant == nil && session.Scope != authz.GeneralSession) {
		return DeviceCompliance{}, ErrForbidden
	}
	device, err := canonicalUUID(deviceID)
	if err != nil {
		return DeviceCompliance{}, ErrInvalidInput
	}
	var result DeviceCompliance
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		queries := compliancedb.New(tx)
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return ErrUnavailable
		}
		decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("compliance.read", authz.FleetRead),
			devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result == auth.Invisible {
			return ErrNotFound
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		row, err := queries.GetDeviceCompliance(ctx, pgconv.UUID(device))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || !row.DeviceID.Valid {
			return ErrUnavailable
		}
		result = DeviceCompliance{DeviceID: uuid.UUID(row.DeviceID.Bytes).String(), Status: "not-evaluated"}
		if !row.Status.Valid {
			return nil
		}
		if !validCurrentStatus(row.Status.String) ||
			!row.LatestExecutionID.Valid || !row.LatestOutcome.Valid {
			return ErrUnavailable
		}
		latestExecutionID := uuid.UUID(row.LatestExecutionID.Bytes).String()
		latestOutcome := row.LatestOutcome.String
		result.Status = row.Status.String
		result.LatestExecutionID = &latestExecutionID
		result.LatestOutcome = &latestOutcome
		result.FirstViolationAt = optionalTime(row.FirstViolationAt)
		result.LastViolationAt = optionalTime(row.LastViolationAt)
		if row.ViolationExecutionID != "" {
			result.LatestViolation = &Violation{ExecutionID: row.ViolationExecutionID, Outcome: row.ViolationOutcome}
		}
		if result.Status != "non-compliant" && (result.FirstViolationAt != nil || result.LastViolationAt != nil) ||
			result.Status == "non-compliant" && (result.FirstViolationAt == nil || result.LastViolationAt == nil) {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return DeviceCompliance{}, err
	}
	return result, nil
}

func validCurrentStatus(status string) bool {
	return status == "compliant" || status == "non-compliant" || status == "not-evaluated"
}

func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, ErrInvalidInput)
}

func optionalTime(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	result := value.Time.UTC()
	return &result
}
