// Package devicesubject describes the MDM device-channel identities represented
// independently of an active agent endpoint in fleet groups.
package devicesubject

// AgentlessEligibility is a SQL predicate for an mdm_enrolments row aliased
// as enrolment. Only a verified active endpoint represents the device.
const AgentlessEligibility = `enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL
AND NOT EXISTS (
	SELECT 1 FROM mdm_agent_device_correlations AS correlation
	JOIN managed_endpoints AS endpoint ON endpoint.id=correlation.agent_device_id
	WHERE correlation.device_channel_id=enrolment.device_channel_id
	AND correlation.status='verified' AND endpoint.status='active')`

// EndpointSerials is a SQL query for every serial number known for a
// managed_endpoints row aliased as endpoint: the one its agent reports, and the
// one of a verified MDM device with an active device enrolment. They can disagree.
const EndpointSerials = `SELECT observation.facts #>> '{hardware,serialNumber}' AS serial
FROM device_fact_heads AS head JOIN device_fact_observations AS observation ON observation.id=head.observation_id
WHERE head.device_id=endpoint.id
UNION ALL
SELECT device.serial_number FROM mdm_agent_device_correlations AS correlation
JOIN mdm_devices AS device ON device.device_channel_id=correlation.device_channel_id
WHERE correlation.agent_device_id=endpoint.id AND correlation.status='verified'
AND EXISTS (SELECT 1 FROM mdm_enrolments AS enrolment WHERE enrolment.device_channel_id=device.device_channel_id
AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL)`

// UnclearEnrolments lists devices whose identity a serial export or an automatic
// app removal cannot assume. A report can make the serial ambiguous even before
// the correlation worker runs. This never grants the reporter membership.
const UnclearEnrolments = `SELECT e.id FROM mdm_enrolments e
 JOIN mdm_devices d USING (device_channel_id)
 LEFT JOIN mdm_agent_device_correlations c USING (device_channel_id)
 WHERE e.user_channel_id IS NULL AND (
 c.status IN ('conflict','high') OR
 (c.status IS DISTINCT FROM 'verified' AND upper(nullif(btrim(d.serial_number),'')) IN (
  SELECT upper(btrim(obs.facts #>> '{hardware,serialNumber}'))
  FROM device_fact_heads h JOIN device_fact_observations obs ON obs.id=h.observation_id
  JOIN managed_endpoints ep ON ep.id=h.device_id AND ep.status='active'
  UNION ALL
  SELECT upper(btrim(device.serial_number)) FROM mdm_devices device
  JOIN mdm_enrolments other USING (device_channel_id)
  WHERE other.user_channel_id IS NULL AND other.enabled AND NOT other.checked_out
  GROUP BY upper(btrim(device.serial_number)) HAVING count(*)>1
 )))`
