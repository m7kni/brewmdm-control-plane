package groups

import "github.com/m7kni/brewmdm-control-plane/internal/authz"

// Each capability is the authority of the source read, not its write or
// console-navigation capability. Read only authored bindings: for example,
// Brewfile contributions and cohort delivery rows are derived, not items.
var assignmentSources = []assignmentSource{
	{"profile", authz.OperationsRead, workloadAssignments},
	{"app", authz.OperationsRead, workloadAssignments},
	{"profile-layer", authz.OperationsRead, `SELECT a.id, a.display_name, 'targeted'
		FROM scope, mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r
			ON r.assignment_id = a.id AND r.revision = a.current_revision
		WHERE a.group_id = scope.group_id AND a.selector_kind = 'group' AND a.authoring_kind = 'profile' AND a.cohort_workload_id IS NULL AND r.state = 'claim'`},
	{"declaration-layer", authz.OperationsRead, `SELECT a.id, a.display_name, 'targeted'
		FROM scope, mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r
			ON r.assignment_id = a.id AND r.revision = a.current_revision
		WHERE a.group_id = scope.group_id AND a.selector_kind = 'group' AND a.authoring_kind = 'native-declaration' AND a.cohort_workload_id IS NULL AND r.state = 'claim'`},
	{"brewfile", authz.BrewfilesManage, `SELECT b.id, b.name, 'targeted'
		FROM scope, brewfiles b WHERE b.target_group_id = scope.group_id`},
	{"brew-configuration", authz.BrewConfigurationRead, `SELECT DISTINCT ON (c.target_group_revision) c.id,
		'Homebrew settings (revision ' || c.revision::text || ')', 'targeted'
		FROM scope, brew_configuration_sets c WHERE c.target_group_id = scope.group_id
		ORDER BY c.target_group_revision, c.revision DESC`},
	{"remediation-exclusion", authz.RemediationManage, `SELECT e.group_id, 'Automatic remediation', 'excluded'
		FROM scope, remediation_group_exclusions e WHERE e.group_id = scope.group_id`},
	{"diagnostics-level", authz.EndpointUpdateRead, `SELECT d.group_id, 'Diagnostics levels', 'targeted'
		FROM scope, device_group_diagnostics_levels d WHERE d.group_id = scope.group_id AND d.expires_at > scope.observed_at`},
	{"operation-schedule", authz.OperationsRead, `SELECT s.id, s.package_identity, 'targeted'
		FROM scope, operation_schedule_group_provenance g JOIN operation_schedules s ON s.id = g.schedule_id
		WHERE g.group_id = scope.group_id AND s.state = 'pending' AND s.not_after > scope.observed_at`},
	{"operation-campaign", authz.OperationsRead, `SELECT c.id, c.package_identity, 'targeted'
		FROM scope, operation_campaign_group_provenance g JOIN operation_campaigns c ON c.id = g.campaign_id
		WHERE g.group_id = scope.group_id AND c.state IN ('active', 'awaiting-promotion', 'halted', 'stopping')`},
	// Group provenance has an FK to the exact authored revision. Membership
	// changes do not reassign the operation. Target rows only test liveness.
	{"operation", authz.OperationsRead, `SELECT o.id, o.package_identity, 'targeted'
		FROM scope, operation_device_group_provenance g JOIN operations o ON o.id = g.operation_id
		WHERE g.group_id = scope.group_id AND o.creator_kind = 'console-user' AND o.expires_at > scope.observed_at
		AND EXISTS (SELECT FROM operation_targets t WHERE t.operation_id = o.id AND t.terminal_at IS NULL)
		AND NOT EXISTS (SELECT FROM operation_schedule_materialization_receipts m WHERE m.operation_id = o.id)
		AND NOT EXISTS (SELECT FROM operation_campaign_children c WHERE c.operation_id = o.id)`},
	{"maintenance-window", authz.OperationsRead, `SELECT w.id, w.name, 'targeted'
		FROM scope, maintenance_window_scopes s JOIN maintenance_windows w ON w.id = s.window_id
		WHERE s.group_id = scope.group_id AND s.scope_kind = 'group'`},
	{"posture-exception", authz.FleetRead, `SELECT e.id,
		CASE WHEN octet_length(e.policy_id)::bigint + octet_length(e.rule_id) + octet_length(' / ') <= scope.label_budget
			THEN e.policy_id || ' / ' || e.rule_id END, 'excluded'
		FROM scope, posture_cohort_exceptions e JOIN device_groups g ON g.id = e.live_group_id AND g.current_revision = e.group_revision
		WHERE e.live_group_id = scope.group_id AND e.revoked_at IS NULL
		AND e.granted_at <= scope.observed_at AND e.expires_at > scope.observed_at
		AND NOT EXISTS (SELECT FROM device_group_rules r WHERE r.group_id = e.live_group_id)`},
}

func (r AssignmentRuntimes) allows(kind string) bool {
	switch kind {
	case "profile", "app":
		return r.Cohorts
	case "profile-layer", "declaration-layer":
		return r.Layers
	case "posture-exception":
		return r.Posture
	default:
		return true // These source reads are mounted unconditionally in production.
	}
}

const workloadAssignments = `SELECT h.workload_id,
	CASE WHEN r.kind = 'app' AND octet_length(app.bundle_identifier)::bigint + octet_length(app.expected_version) + octet_length(' ') > scope.label_budget THEN NULL
	ELSE COALESCE(CASE r.kind
		WHEN 'profile' THEN COALESCE(p.display_name, p.profile_identifier)
		WHEN 'app' THEN app.bundle_identifier || ' ' || app.expected_version
		END, 'Unnamed ' || r.kind) END,
	selector.relation
	FROM scope, mdm_cohort_desired_heads h
	JOIN mdm_cohort_desired_revisions r ON r.id = h.revision_id
	CROSS JOIN (VALUES ('includeGroups', 'included'), ('excludeGroups', 'excluded')) selector(field, relation)
	LEFT JOIN mdm_profiles p ON r.kind = 'profile' AND p.id::text = r.body #>> '{proposal,sourceId}'
	LEFT JOIN mdm_enterprise_application_deliveries app ON r.kind = 'app' AND app.id::text = r.body #>> '{proposal,sourceId}'
	WHERE r.kind = $5 AND (r.body -> 'proposal' -> selector.field) ? scope.group_id::text
	AND NOT EXISTS (SELECT FROM mdm_configuration_withdrawal_receipts w WHERE w.publication_id = h.publication_id)`

// AssignedItemKinds supplies the closed wire enum to the OpenAPI document.
func AssignedItemKinds() []string {
	kinds := make([]string, 0, len(assignmentSources)+1)
	for _, source := range assignmentSources {
		kinds = append(kinds, source.kind)
	}
	return append(kinds, endpointSecretKind)
}
