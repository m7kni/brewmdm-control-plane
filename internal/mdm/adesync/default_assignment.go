package adesync

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// Read the setting once so every page in a sync uses the same defaults.
// Hold the selected profiles until queued assignments are visible to retirement,
// even if an administrator clears a default during the sync.
func readDefaults(ctx context.Context, tx pgx.Tx, server string) (map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT q.platform,q.profile_uuid FROM mdm_ade_profile_defaults q
 JOIN mdm_ade_profiles p USING (server_id,profile_uuid)
 WHERE q.server_id=$1 AND p.retired_at IS NULL FOR SHARE OF p`, server)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var platform, profile string
		if err = rows.Scan(&platform, &profile); err != nil {
			return nil, err
		}
		out[platform] = profile
	}
	return out, rows.Err()
}

// QueueDefaultAssignments adds eligible devices from the current projection to
// the existing automatic assignment queue. The caller must hold the active
// profile row through commit, so retirement sees the queued work.
func QueueDefaultAssignments(ctx context.Context, tx pgx.Tx, server, platform, profile string) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_ade_default_assignments(server_id,serial_number,profile_uuid)
 SELECT d.server_id,d.serial_number,$3::text FROM mdm_ade_devices d
 WHERE d.server_id=$1 AND (`+defaultAssignmentPlatform+`)=$2 AND `+defaultAssignmentUnqueued+`
 ORDER BY d.serial_number ON CONFLICT DO NOTHING`, server, platform, profile)
	return err
}

// DefaultEligibleDevices counts what a new default could queue from the
// caller's snapshot. It does not promise that a later write will see it too.
func DefaultEligibleDevices(ctx context.Context, tx pgx.Tx, server string) (map[string]int64, error) {
	rows, err := tx.Query(ctx, `SELECT platform,count(*) FROM (
 SELECT `+defaultAssignmentPlatform+` AS platform FROM mdm_ade_devices d
 WHERE d.server_id=$1 AND (`+defaultAssignmentUnqueued+` OR (
 `+returnedDefaultEligible+` AND NOT EXISTS (SELECT 1 FROM mdm_ade_profile_changes c WHERE c.id=`+returnedDefaultChange+`)))
 ) eligible WHERE platform IS NOT NULL GROUP BY platform`, server)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[string]int64{"macos": 0, "ios": 0, "ipados": 0}
	for rows.Next() {
		var platform string
		var count int64
		if err := rows.Scan(&platform, &count); err != nil {
			return nil, err
		}
		counts[platform] = count
	}
	return counts, rows.Err()
}

const defaultAssignmentUnqueued = defaultAssignmentEligible + `
 AND NOT EXISTS (SELECT 1 FROM mdm_ade_default_assignments q WHERE q.server_id=d.server_id AND q.serial_number=d.serial_number)`

const defaultAssignmentPlatform = `CASE d.document->>'device_family' WHEN 'Mac' THEN 'macos' WHEN 'iPhone' THEN 'ios' WHEN 'iPad' THEN 'ipados' END`

// Check the same exclusions at enqueue and immediately before dispatch. In
// particular, an accepted command might not be in the provider projection yet.
const defaultAssignmentEligible = defaultAssignmentUncontested + `
 AND NOT EXISTS (SELECT 1 FROM mdm_ade_profile_assignments a WHERE a.server_id=d.server_id AND a.serial_number=d.serial_number AND a.state='SUCCESS')`

const defaultAssignmentUncontested = `NOT d.deleted AND d.document->>'profile_status'='empty' AND d.document->>'profile_uuid' IS NULL
 AND NOT EXISTS (
   SELECT 1 FROM mdm_ade_bridge_assignment_receipts explicit
   WHERE explicit.server_id=d.server_id AND explicit.serial_number=d.serial_number AND explicit.state='SUCCESS'
   AND NOT EXISTS (SELECT 1 FROM mdm_ade_default_assignment_intents i WHERE i.intent_id=explicit.intent_id)
 )
 AND NOT EXISTS (SELECT 1 FROM mdm_ade_assignment_intents i WHERE i.server_id=d.server_id AND d.serial_number=ANY(i.serials)
   AND NOT EXISTS (SELECT 1 FROM mdm_ade_assignment_completions c WHERE c.intent_id=i.intent_id))
 AND NOT EXISTS (SELECT 1 FROM mdm_ade_profile_changes c JOIN mdm_ade_profile_change_devices v ON v.change_id=c.id
   WHERE c.server_id=d.server_id AND c.outcome='pending' AND c.requested_by_user_id IS NOT NULL AND v.serial_number=d.serial_number)`

// AssignDefault sends only devices still lacking a profile when the intent is
// registered. It shares the explicit assignment path's bounded throttle retry.
func (s *Service) AssignDefault(ctx context.Context, change uuid.UUID, id string, serials []string) (ade.AssignmentResponse, error) {
	if change == uuid.Nil {
		return ade.AssignmentResponse{}, ErrInvalid
	}
	return s.assign(ctx, id, serials, &change)
}

// defaultAssignmentSerials runs under the sync state lock. Protect assignments
// not yet reflected in the provider projection, including unanswered intents.
const defaultAssignmentSerials = `SELECT d.serial_number FROM mdm_ade_devices d
 JOIN mdm_ade_profile_change_devices v USING (serial_number)
 JOIN mdm_ade_profile_changes c ON c.id=v.change_id AND c.server_id=d.server_id
 JOIN mdm_ade_profiles p ON p.server_id=c.server_id AND p.profile_uuid=c.profile_uuid
 WHERE d.server_id=$1 AND c.profile_uuid=$2 AND d.serial_number=ANY($3::text[]) AND c.id=$4
 AND c.outcome='pending' AND c.requested_by_user_id IS NULL AND p.platform=(` + defaultAssignmentPlatform + `)
 AND ((` + defaultAssignmentEligible + ` AND EXISTS (
 SELECT 1 FROM mdm_ade_default_assignments q WHERE q.server_id=d.server_id AND q.serial_number=d.serial_number AND q.change_id=c.id
 )) OR (c.id=` + returnedDefaultChange + ` AND ` + returnedDefaultEligible + `))
 ORDER BY d.serial_number`
