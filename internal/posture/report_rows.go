package posture

import (
	"context"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

type accessScope struct {
	userID    uuid.UUID
	qualified []uuid.UUID
}

func accessScopeCTE(personParam, idsParam string) string {
	return `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows(` + personParam + `::uuid, ` + idsParam + `::uuid[], false, NULL::uuid[])
) `
}

func enrolmentScopeFilter(enrolmentExpr, channelExpr string) string {
	return ` AND (
	EXISTS (SELECT 1 FROM access_scope WHERE fleet)
	OR EXISTS (
		SELECT 1 FROM access_scope AS sc
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_enrolment_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE dm.enrolment_id = ` + enrolmentExpr + `
	)
	OR EXISTS (
		SELECT 1 FROM mdm_agent_device_correlations AS corr
		JOIN access_scope AS sc ON NOT sc.fleet
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE corr.device_channel_id = ` + channelExpr + ` AND corr.status = 'verified' AND dm.endpoint_id = corr.agent_device_id
	)
)`
}

func endpointScopeFilter(endpointExpr string) string {
	return ` AND (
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

// VisitComplianceDevices evaluates enrolments and remaining active endpoints
// in the caller's authorised snapshot. The caller authorises and bounds output.
// Trusted active correlations are represented by the enrolment, not a second
// endpoint row. The two read paths also serve Device.
func VisitComplianceDevices(ctx context.Context, tx pgx.Tx, asOf time.Time, visit func(Device) error) error {
	return visitComplianceDevices(ctx, tx, asOf, nil, visit)
}

// VisitComplianceDevicesForScope evaluates only enrolments and agent-only
// endpoints visible under the caller's qualifying assignments.
func VisitComplianceDevicesForScope(ctx context.Context, tx pgx.Tx, asOf time.Time, userID uuid.UUID, qualified []uuid.UUID, visit func(Device) error) error {
	if userID == uuid.Nil || len(qualified) == 0 {
		return nil
	}
	return visitComplianceDevices(ctx, tx, asOf, &accessScope{userID: userID, qualified: qualified}, visit)
}

func visitComplianceDevices(ctx context.Context, tx pgx.Tx, asOf time.Time, scope *accessScope, visit func(Device) error) error {
	shipped, err := adminapi.PostureLimitsV1()
	if err != nil {
		return err
	}
	if shipped.FleetDevices == 0 || shipped.FleetDevices >= math.MaxInt32 {
		return ErrUnavailable
	}
	pageSize := int64(shipped.FleetDevices) // #nosec G115 -- bounded above.
	service := Service{limits: shipped}
	switches, err := readSwitches(ctx, tx)
	if err != nil {
		return err
	}
	limits, err := readLimits(ctx, tx)
	if err != nil {
		return err
	}
	if err := service.visitEnrolmentsForScope(ctx, tx, asOf, switches, limits, scope, visit); err != nil {
		return err
	}
	var after *uuid.UUID
	for {
		page, err := readAgentOnlyDevicesForScope(ctx, tx, nil, after, pageSize, scope)
		if err != nil || len(page) == 0 {
			return err
		}
		evaluated, err := service.evaluateAgentDevices(ctx, tx, asOf, page, switches, limits)
		if err != nil {
			return err
		}
		for _, device := range evaluated {
			if err := visit(device); err != nil {
				return err
			}
		}
		if int64(len(page)) < pageSize {
			return nil
		}
		last := page[len(page)-1].id
		after = &last
	}
}

type agentDeviceRow struct {
	id       uuid.UUID
	platform string
}

// A Linux device is not among them: no rule exists for its platform, so it has
// no verdict and is in no compliance total.
func readAgentOnlyDevices(ctx context.Context, tx pgx.Tx, id, after *uuid.UUID, limit int64) ([]agentDeviceRow, error) {
	return readAgentOnlyDevicesForScope(ctx, tx, id, after, limit, nil)
}

func readAgentOnlyDevicesForScope(ctx context.Context, tx pgx.Tx, id, after *uuid.UUID, limit int64, scope *accessScope) ([]agentDeviceRow, error) {
	query := `SELECT endpoint.id, COALESCE(endpoint.platform, 'unknown')
		FROM managed_endpoints endpoint
		WHERE endpoint.status = 'active' AND endpoint.platform IS DISTINCT FROM 'linux' AND ($2::uuid IS NULL OR endpoint.id = $2)
		AND ($3::uuid IS NULL OR endpoint.id > $3)
		AND NOT EXISTS (
			SELECT 1 FROM mdm_agent_device_correlations correlation
			JOIN mdm_enrolments enrolment ON enrolment.device_channel_id = correlation.device_channel_id
			JOIN mdm_devices device ON device.device_channel_id = enrolment.device_channel_id
			WHERE correlation.agent_device_id = endpoint.id AND ` + eligibleEnrolment + ` AND ` + unambiguousCorrelation + `
		)`
	args := []any{policyPlatforms(), id, after, limit}
	if scope != nil {
		query = accessScopeCTE("$5", "$6") + query + endpointScopeFilter("endpoint.id")
		args = append(args, scope.userID, scope.qualified)
	}
	rows, err := tx.Query(ctx, query+` ORDER BY endpoint.id LIMIT $4`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []agentDeviceRow
	for rows.Next() {
		var device agentDeviceRow
		if err := rows.Scan(&device.id, &device.platform); err != nil {
			return nil, err
		}
		result = append(result, device)
	}
	return result, rows.Err()
}

func (service *Service) evaluateAgentDevices(ctx context.Context, tx pgx.Tx, now time.Time, rows []agentDeviceRow, switches switchSet, limits Limits) ([]Device, error) {
	ids := make([]uuid.UUID, 0, len(rows))
	platformOf := make(map[uuid.UUID]string, len(rows))
	for _, row := range rows {
		ids = append(ids, row.id)
		platformOf[row.id] = row.platform
	}
	assigned, err := readAgentCheckPolicyAssignments(ctx, tx, ids, platformOf)
	if err != nil {
		return nil, err
	}
	catalog, err := readInventoryCheckCatalog(ctx, tx)
	if err != nil {
		return nil, err
	}
	subjects := map[uuid.UUID]groups.ComplianceInventorySubject{}
	for _, row := range rows {
		subject := catalog.subject(assigned[row.id], uuid.Nil, row.id)
		if len(subject.Predicates) != 0 {
			subjects[row.id] = subject
		}
	}
	custom, err := groups.ReadComplianceInventory(ctx, tx, subjects, now, limits.FactMaxAge)
	if err != nil {
		return nil, err
	}
	starts, err := readGraceStarts(ctx, tx, nil, ids)
	if err != nil {
		return nil, err
	}
	bounds, err := readHomebrewBounds(ctx, tx, service.limits.CatalogueMaxAge)
	if err != nil {
		return nil, err
	}
	facts, err := readAgentFacts(ctx, tx, ids, now, bounds.CriticalGrace)
	if err != nil {
		return nil, err
	}
	base := switches.apply(MacOSPolicy)
	var mdmRules []string
	for _, rule := range base.Rules {
		if !slices.Contains(HomebrewRuleIDs, rule.ID) {
			mdmRules = append(mdmRules, rule.ID)
		}
	}
	devices := make([]Device, 0, len(rows))
	for _, row := range rows {
		policy := scopedInventoryPolicy(base, assigned[row.id], catalog)
		agent := facts[row.id]
		subject := Subject{FirstFailures: starts[row.id]}
		// Keep the agent-only default as it was. A specifically required Mac
		// check does not pass or become inapplicable merely because its MDM
		// observation is unavailable on this device.
		if len(policy.Applied) == 0 {
			subject.NotApplicable = mdmRules
		}
		if agent != nil && !agent.LastSeenAt.IsZero() && !agent.LastSeenAt.After(now) {
			subject.LastSeenAt = &agent.LastSeenAt
		}
		observeHomebrew(policy, agent, now, bounds, &subject)
		observeInventoryChecks(&subject, custom[row.id])
		id := row.id.String()
		devices = append(devices, Device{DeviceID: &id, Platform: row.platform, Verdict: Evaluate(policy, subject, now, limits)})
	}
	return devices, nil
}
