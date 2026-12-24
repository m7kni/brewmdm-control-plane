package groups

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicesubject"
)

// ExportMember is a stored member, including one no longer in the active
// roster. Only a serial that resolves back to this member may be exported.
type ExportMember struct {
	ID             uuid.UUID
	Endpoint       bool
	Serial, Reason string
}

// ReadExportMembers keeps the stored identities while looking up the same
// serial subjects a plan will see. Count claims across the whole fleet, even
// when only one of the devices belongs to the groups being exported.
func ReadExportMembers(ctx context.Context, q SerialQueryer, ids []uuid.UUID) ([][]ExportMember, error) {
	rows, err := q.Query(ctx, serialSubjects+`, target AS (
 SELECT target.position,g.id,g.current_revision FROM unnest($1::uuid[]) WITH ORDINALITY AS target(id,position) JOIN device_groups g ON g.id=target.id
), member AS (
 SELECT target.position,true AS endpoint,m.endpoint_id AS id FROM target JOIN device_group_memberships m ON m.group_id=target.id AND m.revision=target.current_revision
 UNION ALL
 SELECT target.position,false,m.enrolment_id FROM target JOIN device_group_enrolment_memberships m ON m.group_id=target.id AND m.revision=target.current_revision
), duplicate AS (
 SELECT serial FROM device,unnest(device.serials) AS claim(serial) GROUP BY serial HAVING count(*)>1
)
SELECT m.position,m.endpoint,m.id,coalesce(d.serials[1],''),
 CASE WHEN e.active AND e.endpoint_id IS NOT NULL THEN 'now has an agent'
      WHEN d.id IS NULL THEN 'left management'
      WHEN cardinality(d.serials)>1 THEN 'more than one serial number'
      WHEN m.endpoint AND cardinality(d.serials)=0 AND r.serial IS NOT NULL THEN 'unconfirmed agent report'
      WHEN d.serials[1] IN (SELECT serial FROM duplicate) THEN 'serial number names more than one device'
      WHEN NOT m.endpoint AND m.id IN (`+devicesubject.UnclearEnrolments+`) THEN 'unconfirmed agent report'
      ELSE '' END
 FROM member m LEFT JOIN device d ON d.endpoint=m.endpoint AND d.id=m.id
 LEFT JOIN enrolled e ON NOT m.endpoint AND e.id=m.id
 LEFT JOIN reported r ON m.endpoint AND r.device_id=m.id ORDER BY m.position,m.id,m.endpoint DESC`, ids)
	if err != nil {
		return nil, ErrUnavailable
	}
	result := make([][]ExportMember, len(ids))
	var position int64
	var m ExportMember
	_, err = pgx.ForEachRow(rows, []any{&position, &m.Endpoint, &m.ID, &m.Serial, &m.Reason}, func() error {
		if m.Reason == "" && !ValidSerial(m.Serial) {
			m.Reason = "no usable serial number"
		}
		if m.Reason != "" {
			m.Serial = ""
		}
		result[position-1] = append(result[position-1], m)
		return nil
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}
