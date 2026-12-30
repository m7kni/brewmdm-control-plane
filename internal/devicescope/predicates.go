package devicescope

// EndpointPredicate tests membership against the caller's access_scope CTE.
// Pass only a trusted SQL expression, never request data.
func EndpointPredicate(endpointExpr string) string {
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

// EnrolmentIDPredicate tests access_scope membership directly or through a
// verified endpoint when only the enrolment ID is available. Pass trusted SQL.
func EnrolmentIDPredicate(enrolmentExpr string) string {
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

// EnrolmentChannelPredicate tests access_scope membership when the query
// already has the enrolment's device channel. Pass trusted SQL for both.
func EnrolmentChannelPredicate(enrolmentExpr, channelExpr string) string {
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
		SELECT 1 FROM mdm_agent_device_correlations AS corr
		JOIN access_scope AS sc ON NOT sc.fleet
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE corr.device_channel_id = ` + channelExpr + ` AND corr.status = 'verified' AND dm.endpoint_id = corr.agent_device_id
	)
)`
}
