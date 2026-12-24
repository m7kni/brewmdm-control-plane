package inventory

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// DeviceNames keeps intended and observed identity separate on fleet reads.
type DeviceNames struct {
	DeviceName   *string `json:"deviceName"`
	LogicalName  *string `json:"logicalName"`
	ModelName    *string `json:"modelName"`
	SerialNumber *string `json:"serialNumber"`
}

// EnrolmentDisplay keeps the device channel's platform and family separate
// from the reported model name.
type EnrolmentDisplay struct {
	DeviceNames
	Platform    *string `json:"platform"`
	ModelFamily *string `json:"modelFamily"`
}

// ReadEnrolmentDisplay takes only IDs already admitted by the caller's fleet read.
func ReadEnrolmentDisplay(ctx context.Context, tx pgx.Tx, ids []string) (map[string]EnrolmentDisplay, error) {
	result := make(map[string]EnrolmentDisplay, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT member.id,names.device_name,names.logical_name,names.model_name,names.device_serial,
		names.device_platform,names.device_family FROM unnest($1::text[]) member(id)`+EnrolmentNames("member.id::uuid"), ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var display EnrolmentDisplay
		if err := rows.Scan(&id, &display.DeviceName, &display.LogicalName, &display.ModelName, &display.SerialNumber,
			&display.Platform, &display.ModelFamily); err != nil {
			return nil, err
		}
		result[id] = display
	}
	return result, rows.Err()
}

// AgentNames joins the single unambiguous active enrolment, if any. An
// explicit clear is distinct from an endpoint with no naming decision yet.
var AgentNames = EnrolmentNames(CorrelatedInformationEnrolment) + `
 LEFT JOIN device_logical_names local_name ON local_name.device_id=endpoint.id
 CROSS JOIN LATERAL (SELECT COALESCE(names.device_name,endpoint.name) AS device_name,
 CASE WHEN names.named_at IS NOT NULL THEN names.logical_name
      WHEN local_name.device_id IS NOT NULL THEN local_name.logical_name
      ELSE COALESCE(names.device_name,endpoint.name) END AS logical_name) identity_names `

// EnrolmentNames joins only acknowledged observations from the selected
// device channel. The caller supplies a fixed SQL expression, never user input.
func EnrolmentNames(enrolmentID string) string {
	return ` LEFT JOIN LATERAL (
 SELECT channel.id AS information_enrolment_id,
        COALESCE(report.device_name, report.host_name) AS device_name,
        report.model_name AS reported_model_name,
        COALESCE(report.model_name, hardware.model_family) AS model_name,
        hardware.serial_number AS device_serial,
        hardware.platform AS device_platform, hardware.model_family AS device_family,
        CASE WHEN intent.enrolment_id IS NOT NULL OR intent.device_id IS NOT NULL THEN intent.logical_name
             ELSE COALESCE(report.device_name, report.host_name) END AS logical_name,
        intent.updated_at AS named_at, intent.updated_by_user_id IS NOT NULL AS edited
 FROM mdm_enrolments channel
 JOIN mdm_devices hardware ON hardware.device_channel_id=channel.device_channel_id
 LEFT JOIN LATERAL (
   SELECT n.* FROM device_logical_names n
   WHERE n.enrolment_id=channel.id OR n.device_id=(
     SELECT endpoint.id FROM managed_endpoints endpoint JOIN mdm_agent_device_correlations link ON link.agent_device_id=endpoint.id
     WHERE link.device_channel_id=channel.device_channel_id AND link.status='verified'
       AND channel.id=(` + CorrelatedInformationEnrolment + `))
   ORDER BY (n.updated_by_user_id IS NOT NULL) DESC,n.updated_at DESC,n.device_id NULLS LAST LIMIT 1
 ) intent ON true
 LEFT JOIN LATERAL (
   SELECT max(NULLIF(btrim(f.value #>> '{}'),'')) FILTER (WHERE f.path='DeviceInformation/QueryResponses/DeviceName') AS device_name,
          max(NULLIF(btrim(f.value #>> '{}'),'')) FILTER (WHERE f.path='DeviceInformation/QueryResponses/HostName') AS host_name,
          max(NULLIF(btrim(f.value #>> '{}'),'')) FILTER (WHERE f.path='DeviceInformation/QueryResponses/ModelName') AS model_name
   FROM mdm_inventory_facts f` + AcknowledgedInformationJoins + `
   WHERE f.enrolment_id=channel.id AND f.request_type='DeviceInformation' AND jsonb_typeof(f.value)='string'
     AND f.path IN ('DeviceInformation/QueryResponses/DeviceName','DeviceInformation/QueryResponses/HostName','DeviceInformation/QueryResponses/ModelName')
 ) report ON true
 WHERE channel.id=(` + enrolmentID + `) AND channel.user_channel_id IS NULL
 ) names ON true `
}
