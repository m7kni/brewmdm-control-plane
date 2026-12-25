package report

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ComplianceDeviceRow is the managed device verdict from the posture reader.
// Agent-only devices have an empty enrolment ID.
// References are self-contained, not offsets into a separate console response.
type ComplianceDeviceRow struct {
	EnrolmentID   string                  `json:"enrolmentId"`
	DeviceID      *string                 `json:"deviceId"`
	Platform      string                  `json:"platform"`
	PolicyID      string                  `json:"policyId"`
	PolicyVersion int                     `json:"policyVersion"`
	CheckPolicies []posture.AppliedPolicy `json:"checkPolicies"`
	State         posture.State           `json:"state"`
	Reason        posture.Reason          `json:"reason"`
	Rules         []ComplianceRuleRow     `json:"rules"`
}

// ComplianceRuleRow preserves the evaluator's verdict and evidence expiry.
type ComplianceRuleRow struct {
	RuleID             string             `json:"ruleId"`
	State              posture.RuleState  `json:"state"`
	Reason             posture.Reason     `json:"reason"`
	Evidence           []posture.Evidence `json:"evidence"`
	ExceptionExpiresAt *time.Time         `json:"exceptionExpiresAt,omitempty"`
	// Sources indexes the row's CheckPolicies; no sources means the platform default.
	Sources []int `json:"sources"`
}

// ProjectComplianceDevice maps the shared verdict to a self-contained row.
func ProjectComplianceDevice(device posture.Device) ComplianceDeviceRow {
	verdict := device.Verdict
	row := ComplianceDeviceRow{
		EnrolmentID: device.EnrolmentID, DeviceID: device.DeviceID, Platform: device.Platform,
		PolicyID: verdict.PolicyID, PolicyVersion: verdict.PolicyVersion, State: verdict.State, Reason: verdict.Reason,
		CheckPolicies: append([]posture.AppliedPolicy{}, verdict.AppliedPolicies...),
		Rules:         make([]ComplianceRuleRow, 0, len(verdict.Rules)),
	}
	policyIndex := make(map[string]int, len(row.CheckPolicies))
	for i, policy := range row.CheckPolicies {
		policyIndex[policy.ID] = i
	}
	for _, rule := range verdict.Rules {
		item := ComplianceRuleRow{
			RuleID: rule.RuleID, State: rule.State, Reason: rule.Reason,
			Evidence: append([]posture.Evidence{}, rule.Evidence...), Sources: make([]int, 0, len(rule.Sources)),
		}
		for _, id := range rule.Sources {
			item.Sources = append(item.Sources, policyIndex[id])
		}
		if rule.Exception != nil {
			item.ExceptionExpiresAt = &rule.Exception.ExpiresAt
		}
		row.Rules = append(row.Rules, item)
	}
	return row
}

// VisitComplianceDeviceRows supplies the scoped report and export projection.
// The caller checks both reports.read and fleet.read in this transaction.
func VisitComplianceDeviceRows(ctx context.Context, tx pgx.Tx, asOf time.Time, visit func(ComplianceDeviceRow) error) error {
	return posture.VisitComplianceDevices(ctx, tx, asOf, func(device posture.Device) error {
		return visit(ProjectComplianceDevice(device))
	})
}

// DevicePostureSnapshot is the current device view, separate from legacy
// report rows and their historical window. Complete is false at the row bound.
type DevicePostureSnapshot struct {
	Complete bool                  `json:"complete"`
	Devices  []ComplianceDeviceRow `json:"devices"`
}

type devicePostureSessionKey struct{}

func canReadDevicePosture(ctx context.Context, tx pgx.Tx, session auth.Session) (bool, error) {
	if actor, ok := auth.AdmittedAgent(ctx); ok {
		err := auth.RequireAgentGrant(ctx, tx, actor, authz.ReportsRead, false, authz.FleetRead)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return false, nil
		}
		return err == nil, err
	}
	user, userErr := canonicalid.Read(session.UserID)
	id, idErr := canonicalid.Read(session.ID)
	if session.Scope != authz.GeneralSession || session.AgentGrant != nil || session.ReadGrant != nil || userErr != nil || idErr != nil {
		return false, nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return false, err
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, user, id, now, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.CapabilityOperation("report.compliance-rows", authz.ReportsRead, authz.FleetRead))
	return err == nil && decision.Result == auth.Permit, err
}

var errPostureRowLimit = errors.New("device posture row limit reached")

func readDevicePosture(ctx context.Context, tx pgx.Tx, asOf time.Time, limit int) (*DevicePostureSnapshot, error) {
	session, ok := ctx.Value(devicePostureSessionKey{}).(auth.Session)
	if !ok {
		return nil, nil // CSV and scheduled reports never ask for device rows.
	}
	allowed, err := canReadDevicePosture(ctx, tx, session)
	if err != nil || !allowed {
		return nil, err
	}
	snapshot := &DevicePostureSnapshot{Complete: true, Devices: []ComplianceDeviceRow{}}
	err = VisitComplianceDeviceRows(ctx, tx, asOf, func(row ComplianceDeviceRow) error {
		if len(snapshot.Devices) == limit {
			return errPostureRowLimit
		}
		snapshot.Devices = append(snapshot.Devices, row)
		return nil
	})
	if errors.Is(err, errPostureRowLimit) {
		snapshot.Complete = false
		return snapshot, nil
	}
	return snapshot, err
}
