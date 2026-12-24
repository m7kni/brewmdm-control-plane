package validationtarget

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// ReadMany maps the same persisted target as Read, without deriving authority
// or replacing NULL fields with invented values. Missing targets are omitted.
// It carries the reported build as Read does: Apple's 27.3 rules differ by build.
func ReadMany(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]schema.Target, error) {
	targets := make(map[uuid.UUID]schema.Target, len(ids))
	if len(ids) == 0 {
		return targets, nil
	}
	rows, err := tx.Query(ctx, `SELECT target.enrolment_id, COALESCE(target.operating_system,''),
 COALESCE(target.os_version,''), target.channel, target.enrollment, target.scope,
 target.platform, target.model_family, target.supervision_known, target.supervised, target.ade, target.shared_ipad,
 COALESCE((SELECT build.value #>> '{}'::text[]
  FROM mdm_device_os_observations observation
  JOIN mdm_declaration_status_reports report ON report.id=observation.source_id
  JOIN mdm_enrolments system_enrolment ON system_enrolment.id=report.enrolment_id
  JOIN mdm_declaration_status_facts build ON build.enrolment_id=system_enrolment.id AND build.report_id=report.id
  JOIN mdm_devices device ON device.device_channel_id=observation.device_channel_id
  WHERE target.platform IN ('ios','macos','visionos') AND target.os_version IN ('27.3','27.3.0')
  AND observation.device_channel_id=target.device_channel_id AND observation.os_version=target.os_version
  AND observation.source_kind='ddm_status'
  AND observation.authentication_generation=device.authentication_generation
  AND `+statusfacts.CurrentGenerationFactPredicate("build")+`
  AND system_enrolment.device_channel_id=target.device_channel_id
  AND system_enrolment.user_channel_id IS NULL AND system_enrolment.enabled AND NOT system_enrolment.checked_out
  AND build.path='device.operating-system.build-version' AND jsonb_typeof(build.value)='string'),'')::text
 FROM mdm_enrolment_validation_target target WHERE target.enrolment_id=ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var target schema.Target
		var platform, family pgtype.Text
		if err := rows.Scan(&id, &target.OS, &target.OSVersion, &target.Channel, &target.Enrollment, &target.Scope, &platform, &family, &target.SupervisionKnown, &target.Supervised, &target.ADE, &target.SharedIPad, &target.BuildVersion); err != nil {
			return nil, err
		}
		target.Platform, target.ModelFamily = platform.String, family.String
		targets[id] = target
	}
	return targets, rows.Err()
}
