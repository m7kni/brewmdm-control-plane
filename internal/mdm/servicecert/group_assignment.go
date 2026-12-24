package servicecert

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// GroupAssignment is the last explicit publication, not necessarily the most recent edit.
type GroupAssignment struct {
	Revision int64    `json:"revision"`
	GroupIDs []string `json:"groupIds"`
}

const (
	groupInstall  = "install"
	groupRenew    = "renew"
	groupWithdraw = "withdraw"
)

func parseGroupIDs(values []string) ([]uuid.UUID, error) {
	if values == nil {
		return nil, nil
	}
	ids := make([]uuid.UUID, 0, len(values))
	seen := make(map[uuid.UUID]bool, len(values))
	for _, value := range values {
		id, err := canonicalid.Read(value)
		if err != nil || seen[id] {
			return nil, ErrInvalid
		}
		ids = append(ids, id)
		seen[id] = true
	}
	return ids, nil
}

func readGroupAssignment(ctx context.Context, tx pgx.Tx, configuration uuid.UUID) (*GroupAssignment, error) {
	var result GroupAssignment
	err := tx.QueryRow(ctx, `SELECT revision, ARRAY(SELECT unnest(group_ids)::text)
FROM mdm_service_certificate_revisions WHERE configuration_id=$1 AND group_ids IS NOT NULL
ORDER BY revision DESC LIMIT 1`, configuration).Scan(&result.Revision, &result.GroupIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	return &result, nil
}

// Use both native enrolment membership and verified agent correlations. UNION
// makes overlapping groups one delivery. User scope selects only a lone live
// user channel, but an existing user-channel install stays while its Mac is in scope.
const groupTargetsSQL = `WITH publications AS (
 SELECT DISTINCT ON (r.configuration_id) r.configuration_id,r.revision,r.group_ids,r.settings,r.created_by_user_id
 FROM mdm_service_certificate_revisions r WHERE r.group_ids IS NOT NULL AND ($1::uuid IS NULL OR r.configuration_id=$1)
 ORDER BY r.configuration_id,r.revision DESC
), members AS (
 SELECT p.configuration_id,m.enrolment_id FROM publications p JOIN device_groups g ON g.id=ANY(p.group_ids)
 JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 UNION
 SELECT p.configuration_id,e.id FROM publications p JOIN device_groups g ON g.id=ANY(p.group_ids)
 JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 JOIN managed_endpoints ep ON ep.id=m.endpoint_id AND ep.status='active'
 JOIN mdm_agent_device_correlations c ON c.agent_device_id=m.endpoint_id AND c.status='verified'
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id AND e.enrolment_type='device' AND e.user_channel_id IS NULL
), targets AS (
 SELECT p.configuration_id,p.revision,p.created_by_user_id,p.settings,de.id AS device_id,de.device_channel_id,
 COALESCE(p.settings->>'channel','device') AS channel,
 CASE WHEN COALESCE(p.settings->>'channel','device')='device' THEN de.id WHEN dv.platform='macos' THEN u.id END AS enrolment_id
 FROM members m JOIN publications p USING (configuration_id)
 JOIN mdm_enrolments de ON de.id=m.enrolment_id AND de.enabled AND NOT de.checked_out AND de.enrolment_type='device' AND de.user_channel_id IS NULL
 JOIN mdm_devices dv ON dv.device_channel_id=de.device_channel_id AND dv.platform IN ('macos','ios')
 LEFT JOIN LATERAL (SELECT (array_agg(e.id))[1] AS id FROM mdm_enrolments e
   WHERE p.settings->>'channel'='user' AND e.device_channel_id=de.device_channel_id AND e.user_channel_id IS NOT NULL
   AND e.enrolment_type='user' AND e.enabled AND NOT e.checked_out HAVING count(*)=1) u ON true
 WHERE NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=de.device_channel_id)
)`

const deviceNameSQL = `COALESCE(NULLIF((SELECT f.value #>> '{}' FROM mdm_inventory_facts f
 WHERE f.enrolment_id=de.id AND f.path='DeviceInformation/QueryResponses/DeviceName' AND jsonb_typeof(f.value)='string'),''),
 (SELECT NULLIF(ep.name,'') FROM mdm_agent_device_correlations c JOIN managed_endpoints ep ON ep.id=c.agent_device_id
  WHERE c.device_channel_id=de.device_channel_id AND c.status='verified' AND ep.name<>'' ORDER BY ep.id LIMIT 1),'')`

func groupRoster(ctx context.Context, tx pgx.Tx, configuration uuid.UUID) (map[uuid.UUID]Delivery, error) {
	rows, err := tx.Query(ctx, groupTargetsSQL+`
SELECT COALESCE(t.enrolment_id,t.device_id), t.device_id, t.channel, t.revision, t.enrolment_id IS NULL, `+deviceNameSQL+`
FROM targets t JOIN mdm_enrolments de ON de.id=t.device_id`, configuration)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	roster := make(map[uuid.UUID]Delivery)
	for rows.Next() {
		var target Delivery
		var enrolment, device uuid.UUID
		var waiting bool
		if err := rows.Scan(&enrolment, &device, &target.Channel, &target.Revision, &waiting, &target.DeviceName); err != nil {
			return nil, ErrUnavailable
		}
		target.EnrolmentID, target.State = enrolment.String(), StateAwaitingInstall
		if waiting {
			target.State = StateWaitingForChannel
		}
		if target.Channel == ChannelUser {
			target.DeviceEnrolmentID = device.String()
		}
		roster[enrolment] = target
	}
	return roster, rows.Err()
}

func sortDeliveries(deliveries []Delivery) {
	sort.Slice(deliveries, func(i, j int) bool {
		if deliveries[i].DeviceName != deliveries[j].DeviceName {
			return deliveries[i].DeviceName < deliveries[j].DeviceName
		}
		return deliveries[i].EnrolmentID < deliveries[j].EnrolmentID
	})
}

// An acknowledged removal ends the installed generation. Failed removals do not.
const activeInstallSQL = `d.outcome='installed' AND d.group_action IS DISTINCT FROM 'withdraw' AND NOT EXISTS (
 SELECT 1 FROM mdm_service_certificate_deliveries w WHERE w.configuration_id=d.configuration_id AND w.enrolment_id=d.enrolment_id
 AND w.generation>d.generation AND w.group_action='withdraw' AND w.outcome='installed')`

func currentGroupMemberSQL(configuration, enrolment string) string {
	return `EXISTS (SELECT 1 FROM targets t JOIN mdm_enrolments member ON member.id=` + enrolment + `
 WHERE t.configuration_id=` + configuration + ` AND (t.enrolment_id=member.id OR
 (t.channel='user' AND member.enrolment_type='user' AND member.device_channel_id=t.device_channel_id)))`
}

// Scope and rights filter the bounded batch before a target is locked. A
// sole-route revision is never removed by membership alone. A replacement of
// sole-route Wi-Fi is automatic only if it preserves the recovery boundary.
var dueGroupActionsSQL = groupTargetsSQL + `, installed AS (
 SELECT DISTINCT ON (d.configuration_id,d.enrolment_id) d.configuration_id,d.enrolment_id,d.revision,d.group_action,r.settings
 FROM mdm_service_certificate_deliveries d JOIN mdm_service_certificate_revisions r USING (configuration_id,revision)
 WHERE ($1::uuid IS NULL OR d.configuration_id=$1) AND ` + activeInstallSQL + `
 ORDER BY d.configuration_id,d.enrolment_id,d.generation DESC
), work AS (
 SELECT t.configuration_id,t.enrolment_id,t.revision,t.created_by_user_id,'install' AS action
 FROM targets t LEFT JOIN installed i USING (configuration_id,enrolment_id)
 WHERE t.enrolment_id IS NOT NULL AND NOT ` + pairRevokedSQL("t.configuration_id", "t.enrolment_id") + `
 AND (i.revision IS NULL OR (i.group_action IS NOT NULL AND t.revision>i.revision AND (
  i.settings->>'soleManagementRoute' IS DISTINCT FROM 'true' OR
  (t.settings->>'soleManagementRoute'='true' AND t.settings->'wifi'->>'ssid'=i.settings->'wifi'->>'ssid'
   AND ` + trustPreservedSQL("i.settings->'trustAnchors'", "t.settings->'trustAnchors'", false) + `
   AND ` + trustPreservedSQL("i.settings->'wifi'->'trustedServerNames'", "t.settings->'wifi'->'trustedServerNames'", true) + `))))
 UNION
 SELECT i.configuration_id,i.enrolment_id,i.revision,p.created_by_user_id,'withdraw'
 FROM installed i JOIN publications p USING (configuration_id)
 WHERE i.group_action IS NOT NULL AND i.settings->>'soleManagementRoute' IS DISTINCT FROM 'true'
 AND NOT ` + currentGroupMemberSQL("i.configuration_id", "i.enrolment_id") + `
)
SELECT w.configuration_id,w.enrolment_id,w.revision,w.created_by_user_id,w.action
FROM work w JOIN mdm_enrolments e ON e.id=w.enrolment_id AND e.enabled AND NOT e.checked_out
JOIN LATERAL (SELECT de.id FROM mdm_enrolments de WHERE de.device_channel_id=e.device_channel_id
 AND de.enrolment_type='device' AND de.user_channel_id IS NULL AND de.enabled AND NOT de.checked_out
 AND (e.user_channel_id IS NOT NULL OR de.id=e.id) ORDER BY de.updated_at DESC,de.id DESC LIMIT 1) parent ON true
JOIN mdm_issued_access_rights ar ON ar.enrolment_id=parent.id AND (ar.rights_mask & $4::bigint)=$4
LEFT JOIN LATERAL (SELECT outcome,outcome_at,revision,group_action FROM mdm_service_certificate_deliveries d
 WHERE d.configuration_id=w.configuration_id AND d.enrolment_id=w.enrolment_id ORDER BY generation DESC LIMIT 1) last ON true
WHERE ($2::uuid IS NULL OR w.enrolment_id=$2)
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
 AND last.outcome IS DISTINCT FROM 'pending'
 AND (last.outcome IS DISTINCT FROM 'failed' OR last.revision<>w.revision OR last.group_action IS DISTINCT FROM w.action
      OR last.outcome_at + make_interval(secs => $3::double precision) <= clock_timestamp())
ORDER BY last.outcome_at NULLS FIRST,w.configuration_id,w.enrolment_id LIMIT $5`

// Match the settings recovery check. An unrestricted old value must stay
// unrestricted; otherwise every old anchor or server name must remain.
func trustPreservedSQL(before, after string, fold bool) string {
	before, after = "COALESCE("+before+",'[]'::jsonb)", "COALESCE("+after+",'[]'::jsonb)"
	equals := "old.value = new.value"
	if fold {
		equals = "lower(old.value) = lower(new.value)"
	}
	return `NOT (jsonb_array_length(` + before + `)=0 AND jsonb_array_length(` + after + `)>0)
 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(` + before + `) old(value)
 WHERE NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(` + after + `) new(value) WHERE ` + equals + `))`
}

type groupAction struct {
	configuration, enrolment, actor uuid.UUID
	revision                        int64
	action                          string
}

func (s *Service) dueGroupActions(ctx context.Context, tx pgx.Tx, configuration, enrolment *uuid.UUID, limit int64) ([]groupAction, error) {
	rows, err := tx.Query(ctx, dueGroupActionsSQL, configuration, enrolment, float64(s.limits.RenewalRetrySeconds), s.installRight, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (groupAction, error) {
		var action groupAction
		err := row.Scan(&action.configuration, &action.enrolment, &action.revision, &action.actor, &action.action)
		return action, err
	})
}

func (s *Service) reconcileGroupAssignments(ctx context.Context) (int, error) {
	var actions []groupAction
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		actions, err = s.dueGroupActions(ctx, tx, nil, nil, int64(s.limits.RenewalBatchItems)) // #nosec G115 -- limits reader bounds batch size.
		return err
	})
	if err != nil {
		return 0, err
	}
	queued := 0
	var failures error
	for _, candidate := range actions {
		if err := ctx.Err(); err != nil {
			if !errors.Is(failures, err) {
				failures = errors.Join(failures, err)
			}
			return queued, failures
		}
		err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{candidate.enrolment}}); err != nil {
				return err
			}
			if err := settle(ctx, tx, candidate.configuration, candidate.enrolment); err != nil {
				return err
			}
			current, err := s.dueGroupActions(ctx, tx, &candidate.configuration, &candidate.enrolment, 1)
			if err != nil {
				return err
			}
			if len(current) == 0 {
				return ErrConflict
			}
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			a := current[0]
			return s.queue(ctx, tx, a.configuration, a.revision, a.enrolment, "install", a.action, &a.actor, commandorigin.Automatic("certificate assignment"), now)
		})
		switch {
		case err == nil:
			queued++
		case errors.Is(err, ErrTarget), errors.Is(err, ErrConflict), errors.Is(err, pgx.ErrNoRows), errors.Is(err, mdmboundary.ErrEnrolmentRetired):
			// The desired action changed, or this enrolment is no longer eligible.
		default:
			failures = errors.Join(failures, err)
			if ctx.Err() != nil {
				return queued, failures
			}
		}
	}
	return queued, failures
}

func groupStillApplies(ctx context.Context, tx pgx.Tx, configuration, enrolment uuid.UUID, revision *int64) (bool, error) {
	var applies bool
	if revision == nil {
		err := tx.QueryRow(ctx, groupTargetsSQL+` SELECT `+currentGroupMemberSQL("$1", "$2"), configuration, enrolment).Scan(&applies)
		return applies, err
	}
	err := tx.QueryRow(ctx, groupTargetsSQL+` SELECT EXISTS(SELECT 1 FROM targets WHERE enrolment_id=$2 AND revision=$3)`, configuration, enrolment, *revision).Scan(&applies)
	return applies, err
}

// A withdrawal uses the existing RemoveProfile command and this certificate's
// reserved identifier. Recheck scope before sending, even if it was already queued.
func materialiseGroupWithdrawal(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery) ([]byte, error) {
	var configuration uuid.UUID
	var slug string
	err := tx.QueryRow(ctx, `SELECT d.configuration_id,c.slug FROM mdm_service_certificate_deliveries d
 JOIN mdm_service_certificate_configurations c ON c.id=d.configuration_id
 JOIN mdm_service_certificate_revisions r USING (configuration_id,revision)
 WHERE d.queue_id=$1 AND d.command_uuid=$2 AND d.enrolment_id=$3 AND d.outcome='pending' AND d.group_action='withdraw'
 AND r.settings->>'soleManagementRoute' IS DISTINCT FROM 'true'`, d.QueueID, d.CommandUUID, d.EnrolmentID).Scan(&configuration, &slug)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	scoped, err := groupStillApplies(ctx, tx, configuration, d.EnrolmentID, nil)
	if err != nil {
		return nil, err
	}
	if scoped {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if _, _, err := eligibleTargetFor(ctx, tx, d.EnrolmentID, "RemoveProfile"); err != nil {
		if errors.Is(err, ErrTarget) {
			return nil, mdmcommand.ErrSecretUnavailable
		}
		return nil, err
	}
	return plist.Marshal(map[string]any{"CommandUUID": d.CommandUUID, "Command": map[string]string{"RequestType": "RemoveProfile", "Identifier": ProfileIdentifier(slug)}})
}

func retryAt(at *time.Time, retry time.Duration) *time.Time {
	if at == nil {
		return nil
	}
	next := at.UTC().Add(retry)
	return &next
}
