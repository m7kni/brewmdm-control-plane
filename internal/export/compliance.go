package export

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

// CompliancePostureDevices is the only row-bearing compliance export model.
// Its stored model is also its visibility marker; no legacy model acquires it.
const CompliancePostureDevices Model = "compliance-posture-devices"

type exportBrowserSessionKey struct{}

func exportRequestContext(ctx context.Context, session auth.Session) context.Context {
	return context.WithValue(ctx, exportBrowserSessionKey{}, session)
}

type exportScope struct {
	restricted bool
	userID     uuid.UUID
	qualified  []uuid.UUID
}

func modelSupportsLimited(model Model) bool {
	switch model {
	case Devices, InstalledPackages, PackageRollups, OperationsOutcomes, VulnerabilityFindings, CompliancePostureDevices:
		return true
	default:
		return false
	}
}

func (scope exportScope) cte(personParam, idsParam string) string {
	return `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows(` + personParam + `::uuid, ` + idsParam + `::uuid[], false, NULL::uuid[])
) `
}

func (scope exportScope) endpointPredicate(endpointExpr string) string {
	return `(
	EXISTS (SELECT 1 FROM access_scope WHERE fleet)
	OR EXISTS (
		SELECT 1 FROM access_scope AS sc
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE dm.endpoint_id = ` + endpointExpr + `
	)
)`
}

func (scope exportScope) enrolmentIDPredicate(enrolmentExpr string) string {
	return `(
	EXISTS (SELECT 1 FROM access_scope WHERE fleet)
	OR EXISTS (
		SELECT 1 FROM access_scope AS sc
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_enrolment_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE dm.enrolment_id = ` + enrolmentExpr + `
	)
	OR EXISTS (
		SELECT 1 FROM mdm_enrolments AS corr_e
		JOIN mdm_agent_device_correlations AS corr ON corr.device_channel_id = corr_e.device_channel_id
		JOIN access_scope AS sc ON NOT sc.fleet
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE corr_e.id = ` + enrolmentExpr + ` AND corr.status = 'verified' AND dm.endpoint_id = corr.agent_device_id
	)
)`
}

func exportModelOperation(model Model) auth.Operation {
	capNeeded := modelCapability(model)
	if capNeeded == authz.FleetRead {
		return auth.OperationFor("export."+string(model), authz.FleetRead)
	}
	return auth.OperationFor("export."+string(model), authz.FleetRead, capNeeded)
}

func resolveExportPrincipal(ctx context.Context, tx pgx.Tx, userID string, lock auth.LockMode) (auth.Principal, bool, error) {
	if session, delegated := auth.AdmittedAgent(ctx); delegated {
		if userID != "" && session.UserID != userID {
			return auth.Principal{}, true, auth.ErrSessionUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, time.Time{}, authz.FleetRead, lock)
		return actor.Principal, true, err
	}
	session, ok := ctx.Value(exportBrowserSessionKey{}).(auth.Session)
	if !ok {
		return auth.Principal{}, false, nil
	}
	if session.Scope != authz.GeneralSession || session.AgentGrant != nil || session.ReadGrant != nil || (userID != "" && session.UserID != userID) {
		return auth.Principal{}, true, auth.ErrSessionUnavailable
	}
	user, userErr := canonicalid.Read(session.UserID)
	sid, sidErr := canonicalid.Read(session.ID)
	if userErr != nil || sidErr != nil {
		return auth.Principal{}, true, auth.ErrSessionUnavailable
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return auth.Principal{}, true, err
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, user, sid, now, lock)
	if err != nil {
		return auth.Principal{}, true, err
	}
	return principal, true, nil
}

func scopeForPrincipalModel(ctx context.Context, tx pgx.Tx, principal auth.Principal, model Model) (exportScope, error) {
	actor := auth.Actor{Principal: principal}
	op := exportModelOperation(model)
	if session, delegated := auth.AdmittedAgent(ctx); delegated {
		actor.TokenUse = session.AgentUseID()
		op.AnyOf[0].Presets = authz.AdministrativePresets()
	}
	qualified, err := auth.QualifyForList(ctx, tx, actor, op)
	if err != nil {
		return exportScope{}, err
	}
	restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return exportScope{}, err
	}
	if restricted && !modelSupportsLimited(model) {
		return exportScope{}, auth.ErrSessionUnavailable
	}
	return exportScope{restricted: restricted, userID: principal.UserID, qualified: qualified}, nil
}

func resolveExportModelScope(ctx context.Context, tx pgx.Tx, userID string, model Model, mutation bool) (exportScope, error) {
	if !validModel(model) {
		return exportScope{}, ErrInvalidInput
	}
	lock := auth.LockNone
	if _, delegated := auth.AdmittedAgent(ctx); mutation && delegated {
		lock = auth.LockShare
	} else if mutation && model == CompliancePostureDevices {
		lock = auth.LockUpdate
	}
	principal, hasSession, err := resolveExportPrincipal(ctx, tx, userID, lock)
	if !hasSession {
		if model == CompliancePostureDevices || devicescope.Narrowed(ctx) {
			return exportScope{}, auth.ErrSessionUnavailable
		}
		return exportScope{}, nil
	}
	if err != nil {
		return exportScope{}, err
	}
	return scopeForPrincipalModel(ctx, tx, principal, model)
}

// Both history and individual downloads use this predicate over job j and
// model scope s. Only treat an endpoint as an erasure reference when the
// same export contains its verified enrolment. Count compliance subjects,
// not references: incomplete legacy indexes and broken pairs fail closed.
const exportJobVisibleSQL = `CASE
	WHEN NOT s.restricted THEN true
	WHEN j.row_count = 0 THEN j.created_by_user_id = s.person
	WHEN j.model = 'compliance-posture-devices' THEN (
		SELECT count(*) = j.row_count AND bool_and(CASE
			WHEN e.id IS NOT NULL THEN public.access_enrolment(s.person,s.qualified,false,NULL::uuid[],d.device_id)
			ELSE public.access_endpoint(s.person,s.qualified,false,NULL::uuid[],d.device_id)
		END)
		FROM materialized_export_devices d
		LEFT JOIN mdm_enrolments e ON e.id = d.device_id
		WHERE d.export_id = j.id AND NOT EXISTS (
			SELECT FROM mdm_agent_device_correlations c
			JOIN mdm_enrolments linked ON linked.device_channel_id = c.device_channel_id
			JOIN materialized_export_devices subject ON subject.export_id = d.export_id AND subject.device_id = linked.id
			WHERE c.agent_device_id = d.device_id AND c.status = 'verified'
		)
	)
	ELSE (
		SELECT count(*) > 0 AND bool_and(
			public.access_endpoint(s.person,s.qualified,false,NULL::uuid[],d.device_id)
			OR (j.model = 'vulnerability-findings' AND public.access_enrolment(s.person,s.qualified,false,NULL::uuid[],d.device_id))
		)
		FROM materialized_export_devices d WHERE d.export_id = j.id
	)
END`

func exportJobAdmitted(ctx context.Context, tx pgx.Tx, exportID, createdBy uuid.UUID, model Model, rowCount int64, scope exportScope) (bool, error) {
	if !scope.restricted {
		return true, nil
	}
	var admitted bool
	err := tx.QueryRow(ctx, `SELECT `+exportJobVisibleSQL+`
		FROM (VALUES ($1::uuid,$2::uuid,$3::text,$4::bigint)) j(id,created_by_user_id,model,row_count)
		CROSS JOIN (VALUES (true,$5::uuid,$6::uuid[])) s(restricted,person,qualified)`,
		exportID, createdBy, model, rowCount, scope.userID, scope.qualified).Scan(&admitted)
	return admitted, err
}

func writeComplianceExport(ctx context.Context, tx pgx.Tx, sourceAt time.Time, scope exportScope, write func([]byte) error) error {
	visit := func(row report.ComplianceDeviceRow) error {
		raw, err := json.Marshal(row)
		if err != nil {
			return err
		}
		return write(raw)
	}
	if scope.restricted {
		return report.VisitComplianceDeviceRowsForScope(ctx, tx, sourceAt, scope.userID, scope.qualified, visit)
	}
	return report.VisitComplianceDeviceRows(ctx, tx, sourceAt, visit)
}
