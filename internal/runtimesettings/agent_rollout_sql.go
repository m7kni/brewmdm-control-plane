package runtimesettings

// AgentRolloutSettingJoin joins the group aliased source to its automatic
// agent rollout setting, aliased setting, while that setting is on. The
// setting of a deleted group joins nothing.
const AgentRolloutSettingJoin = `JOIN runtime_settings AS setting
  ON setting.key = '` + agentRolloutKeyPrefix + `' || replace(source.id::text, '-', '') AND setting.value->0 = 'true'::jsonb`

// AgentRolloutCoversEnrolmentSQL is true when the MDM enrolment aliased e is in
// the current revision of a group whose rollout setting is on, either as an
// enrolment without an agent or through the agent linked to it.
const AgentRolloutCoversEnrolmentSQL = `EXISTS (SELECT 1 FROM device_groups AS source
 ` + AgentRolloutSettingJoin + `
 WHERE EXISTS (SELECT 1 FROM device_group_enrolment_memberships AS member
   WHERE member.group_id = source.id AND member.revision = source.current_revision AND member.enrolment_id = e.id)
 OR EXISTS (SELECT 1 FROM device_group_memberships AS member
   JOIN mdm_agent_device_correlations AS link ON link.agent_device_id = member.endpoint_id AND link.status='verified'
   WHERE member.group_id = source.id AND member.revision = source.current_revision AND link.device_channel_id = e.device_channel_id))`
