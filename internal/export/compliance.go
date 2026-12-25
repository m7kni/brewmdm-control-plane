package export

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

// CompliancePostureDevices is the only row-bearing compliance export model.
// Its stored model is also its visibility marker; no legacy model acquires it.
const CompliancePostureDevices Model = "compliance-posture-devices"

type exportBrowserSessionKey struct{}

func exportRequestContext(ctx context.Context, session auth.Session) context.Context {
	return context.WithValue(ctx, exportBrowserSessionKey{}, session)
}

func requireComplianceExport(ctx context.Context, tx pgx.Tx, userID string, mutation bool) error {
	if actor, delegated := auth.AdmittedAgent(ctx); delegated {
		if userID != "" && actor.UserID != userID {
			return auth.ErrSessionUnavailable
		}
		return auth.RequireAgentGrant(ctx, tx, actor, authz.FleetRead, mutation, authz.ReportsRead)
	}
	session, ok := ctx.Value(exportBrowserSessionKey{}).(auth.Session)
	if !ok || session.Scope != authz.GeneralSession || session.AgentGrant != nil || session.ReadGrant != nil || (userID != "" && session.UserID != userID) {
		return auth.ErrSessionUnavailable
	}
	user, userErr := canonicalid.Read(session.UserID)
	sid, sidErr := canonicalid.Read(session.ID)
	if userErr != nil || sidErr != nil {
		return auth.ErrSessionUnavailable
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	lock := auth.LockNone
	if mutation {
		lock = auth.LockUpdate
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, user, sid, now, lock)
	if err != nil {
		return err
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.CapabilityOperation("export.compliance", authz.FleetRead, authz.ReportsRead))
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		return auth.ErrSessionUnavailable
	}
	return nil
}

func complianceExportVisible(ctx context.Context, tx pgx.Tx, userID string, mutation bool) (bool, error) {
	err := requireComplianceExport(ctx, tx, userID, mutation)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return false, nil
	}
	return err == nil, err
}

func writeComplianceExport(ctx context.Context, tx pgx.Tx, sourceAt time.Time, write func([]byte) error) error {
	return report.VisitComplianceDeviceRows(ctx, tx, sourceAt, func(row report.ComplianceDeviceRow) error {
		raw, err := json.Marshal(row)
		if err != nil {
			return err
		}
		return write(raw)
	})
}
