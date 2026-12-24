package agentrollout

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
)

// activeEnrolmentSQL admits a Mac's current enrolment on its device channel.
// User Enrollment, user channels and ended or retired enrolments are not
// targets.
const activeEnrolmentSQL = `e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
 AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id
  AND NOT EXISTS (SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))`

// Only a confirmed link or an earlier enrolment through this delivery
// channel establishes that an active agent is already enrolled.
const linkedAgentSQL = `(EXISTS (SELECT 1 FROM mdm_agent_device_correlations link JOIN managed_endpoints agent ON agent.id=link.agent_device_id
  WHERE link.device_channel_id=e.device_channel_id AND link.status='verified' AND agent.status='active')
 OR EXISTS (SELECT 1 FROM mdm_agent_rollout_deliveries earlier JOIN managed_endpoints agent ON agent.id=earlier.endpoint_id
  WHERE earlier.enrolment_id=e.id AND earlier.state='enrolled' AND agent.status='active'))`

// eligibleSQL selects Macs a token may be sent to, with the setting that asks
// for it. $1 is Apple's right to install profiles. A Mac in several such
// groups follows the group with the lowest ID, so the choice does not move.
const eligibleSQL = ` FROM mdm_enrolments e
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
 JOIN LATERAL (SELECT source.id AS source_group,setting.revision,(setting.value->>1)::uuid AS target_group
  FROM device_groups AS source ` + runtimesettings.AgentRolloutSettingJoin + `
  JOIN device_group_enrolment_memberships member ON member.group_id=source.id AND member.revision=source.current_revision
  WHERE member.enrolment_id=e.id ORDER BY source.id LIMIT 1) policy ON true
 WHERE ` + activeEnrolmentSQL + ` AND d.platform='macos' AND e.supervised IS TRUE AND d.authentication_generation IS NOT NULL
 AND (rights.rights_mask & $1::bigint)=$1 AND NOT ` + linkedAgentSQL + `
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_rollout_deliveries running WHERE running.enrolment_id=e.id AND running.state IN ('queued','delivered'))`

// lastAskedSQL is the attempt an Owner last asked for since the Mac enrolled, or 0.
const lastAskedSQL = `COALESCE((SELECT max(asked.attempt) FROM mdm_agent_rollout_deliveries asked WHERE asked.enrolment_id=e.id
   AND asked.authentication_generation=d.authentication_generation AND asked.owner_requested),0)`

// dueSQL adds what limits the server's own deliveries but not one an Owner
// asks for: no agent has already contacted the server from this enrolment, no
// delivery has enrolled one since the Mac enrolled or an Owner last asked, at
// most $2 failed attempts in that time, and $3 seconds between them. So the
// server does not replace an agent it enrolled that was then revoked or
// retired. A delivery the setting itself ended does not count as failed. Nor
// does a lapsed token, which a Mac that was off or updating leaves behind: the
// server keeps trying, and after $2 lapses waits $4 seconds between them.
const dueSQL = ` AND NOT EXISTS (SELECT 1 FROM mdm_setup_agent_contacts contact JOIN managed_endpoints agent ON agent.id=contact.endpoint_id
  WHERE contact.enrolment_id=e.id AND contact.authentication_generation=d.authentication_generation AND agent.status='active')
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_rollout_deliveries done WHERE done.enrolment_id=e.id
  AND done.authentication_generation=d.authentication_generation AND done.state='enrolled' AND done.attempt>=` + lastAskedSQL + `)
 AND (SELECT count(*) FROM mdm_agent_rollout_deliveries failed WHERE failed.enrolment_id=e.id
  AND failed.authentication_generation=d.authentication_generation AND failed.state='closed'
  AND failed.close_reason NOT IN ('policy-off','policy-changed','left-group','expired') AND failed.attempt>` + lastAskedSQL + `)<$2
 AND NOT ((SELECT count(*) FROM mdm_agent_rollout_deliveries lapsed WHERE lapsed.enrolment_id=e.id
   AND lapsed.authentication_generation=d.authentication_generation AND lapsed.close_reason='expired' AND lapsed.attempt>` + lastAskedSQL + `)>=$2
  AND EXISTS (SELECT 1 FROM mdm_agent_rollout_deliveries lapsed WHERE lapsed.enrolment_id=e.id
   AND lapsed.authentication_generation=d.authentication_generation AND lapsed.close_reason='expired' AND lapsed.settled_at>clock_timestamp()-make_interval(secs=>$4)))
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_rollout_deliveries recent WHERE recent.enrolment_id=e.id
  AND recent.authentication_generation=d.authentication_generation AND recent.state='closed'
  AND recent.close_reason NOT IN ('policy-off','policy-changed') AND recent.settled_at>clock_timestamp()-make_interval(secs=>$3))`

const dueEnrolmentsSQL = `SELECT e.id,e.id,e.device_channel_id` + eligibleSQL + dueSQL + ` AND e.id>$5 ORDER BY e.id LIMIT $6`

const targetColumns = `SELECT d.authentication_generation,policy.source_group,policy.revision,policy.target_group`

const dueTargetSQL = targetColumns + eligibleSQL + dueSQL + ` AND e.id=$5`

const eligibleTargetSQL = targetColumns + eligibleSQL + ` AND e.id=$2`

type target struct {
	generation, sourceGroup, targetGroup uuid.UUID
	revision                             int64
}

func scanTarget(row pgx.Row) (target, bool, error) {
	var value target
	err := row.Scan(&value.generation, &value.sourceGroup, &value.revision, &value.targetGroup)
	if errors.Is(err, pgx.ErrNoRows) {
		return target{}, false, nil
	}
	return value, err == nil, err
}

// installRight is Apple's issued right to install and remove profiles.
func installRight() (int64, error) {
	right := mdmschema.AppleAccessRightBits["AllowInstallationRemoval"]
	if right <= 0 {
		return 0, ErrUnavailable
	}
	return right, nil
}

// endedSQL gives the first reason the Mac no longer qualifies for a delivery,
// or NULL. Admission, token minting and the sweep all use it, so a change that
// closes a delivery in one closes it in all.
const endedSQL = `CASE
 WHEN NOT (` + activeEnrolmentSQL + `) THEN 'enrolment-ended'
 WHEN d.authentication_generation IS DISTINCT FROM delivery.authentication_generation THEN 'generation-rotated'
 WHEN ` + linkedAgentSQL + ` THEN 'already-enrolled'
 WHEN source.id IS NULL OR setting.key IS NULL THEN 'policy-off'
 WHEN setting.revision<>delivery.policy_revision OR setting.value->>1 IS DISTINCT FROM delivery.target_group_id::text THEN 'policy-changed'
 WHEN NOT EXISTS (SELECT 1 FROM device_group_enrolment_memberships member WHERE member.group_id=source.id
  AND member.revision=source.current_revision AND member.enrolment_id=e.id) THEN 'left-group'
 END`

const deliveryFrom = ` FROM mdm_agent_rollout_deliveries delivery
 JOIN mdm_enrolments e ON e.id=delivery.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 LEFT JOIN (device_groups AS source ` + runtimesettings.AgentRolloutSettingJoin + `) ON source.id=delivery.source_group_id`

const endedReasonSQL = `SELECT ` + endedSQL + deliveryFrom + ` WHERE delivery.id=$1`

// settleReasonSQL adds how a delivery that still qualifies can fail: its
// profile command was refused, withdrawn or never collected, its token ran out
// unused, or an agent used the token and did not finish enrolling.
const settleReasonSQL = `COALESCE(` + endedSQL + `,CASE
 WHEN queue.state IN ('failed','parked','cancelled') OR (delivery.state='queued' AND (queue.id IS NULL OR install.expires_at<=clock_timestamp())) THEN 'carrier-refused'
 WHEN delivery.state='queued' THEN NULL
 WHEN token.state='consumed' THEN CASE WHEN EXISTS (SELECT 1 FROM preauthorized_enrollment_authorization_uses used
   JOIN device_enrollment_claims claim ON claim.id=used.claim_id
   WHERE used.authorization_id=token.id AND used.consumed_at IS NOT NULL AND used.terminal_at IS NULL AND claim.expires_at>clock_timestamp()) THEN NULL ELSE 'incomplete' END
 WHEN token.id IS NULL OR token.state IN ('expired','revoked') OR token.expires_at<=clock_timestamp() THEN 'expired'
 END)`

const settleFrom = deliveryFrom + `
 LEFT JOIN mdm_commands install ON install.id=delivery.install_command_id
 LEFT JOIN mdm_enrolment_queue queue ON queue.command_id=delivery.install_command_id AND queue.enrolment_id=delivery.enrolment_id
 LEFT JOIN LATERAL (SELECT latest.id,latest.state,latest.expires_at FROM preauthorized_enrollment_authorizations latest
  WHERE latest.managed_delivery_id=delivery.id ORDER BY latest.created_at DESC,latest.id DESC LIMIT 1) token ON true`

const settlingDeliveriesSQL = `SELECT delivery.id,delivery.enrolment_id,e.device_channel_id` + settleFrom + `
 WHERE delivery.state IN ('queued','delivered') AND delivery.id>$1 AND ` + settleReasonSQL + ` IS NOT NULL ORDER BY delivery.id LIMIT $2`

const settleDeliveryReasonSQL = `SELECT ` + settleReasonSQL + settleFrom + ` WHERE delivery.id=$1`

func readReason(ctx context.Context, tx pgx.Tx, query string, id uuid.UUID) (string, error) {
	var reason *string
	if err := tx.QueryRow(ctx, query, id).Scan(&reason); err != nil {
		return "", err
	}
	if reason == nil {
		return "", nil
	}
	return *reason, nil
}

// Installer package and app identifiers of the two agent builds.
const (
	productionPackage = "app.brewmdm.agent.production"
	testPackage       = "uk.brewmdm.agent.test"
)

// installedAppSQL reads the agent from the Mac's own app list, by its app or
// its daemon. macOS builds the list from its search index, which can leave out
// an app new in /Applications while it already lists the daemon. Only a list
// acknowledged since the Mac last enrolled counts: enrolling again clears the
// command queue but not the retained facts.
const installedAppSQL = `SELECT COALESCE(bool_or(fact.value IN ('"app.brewmdm.app"'::jsonb,'"app.brewmdm.daemon"'::jsonb)),false),
 COALESCE(bool_or(fact.value IN ('"uk.brewmdm.app"'::jsonb,'"uk.brewmdm.daemon"'::jsonb)),false)
 FROM mdm_inventory_facts fact
 JOIN mdm_enrolment_queue queue ON queue.enrolment_id=fact.enrolment_id AND queue.command_id=fact.command_id AND queue.state='acknowledged'
 JOIN mdm_command_results result ON result.queue_id=queue.id AND result.status='Acknowledged'
 LEFT JOIN mdm_inventory_facts installing ON installing.enrolment_id=fact.enrolment_id AND installing.command_id=fact.command_id
  AND installing.path=replace(fact.path,'/Identifier','/Installing')
 WHERE fact.enrolment_id=$1 AND fact.request_type='InstalledApplicationList'
 AND fact.path LIKE 'InstalledApplicationList/InstalledApplicationList/%/Identifier'
 AND installing.value IS DISTINCT FROM 'true'::jsonb`

// agentVariant says which agent build the Mac reports installed. A token is
// sent only to a Mac with an agent there to use it, whoever installed it. The
// production build wins if both are present.
func agentVariant(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (updatevariant.Variant, bool, error) {
	facts, _, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, enrolment)
	if err != nil {
		return "", false, err
	}
	production, test := false, false
	for _, item := range facts.Items {
		packages, err := item.PackageList()
		if err != nil {
			return "", false, err
		}
		for _, entry := range packages {
			if entry.InstalledVersion() == nil {
				continue
			}
			production = production || entry.Identifier == productionPackage
			test = test || entry.Identifier == testPackage
		}
	}
	var productionApp, testApp bool
	if err := tx.QueryRow(ctx, installedAppSQL, enrolment).Scan(&productionApp, &testApp); err != nil {
		return "", false, err
	}
	switch {
	case production || productionApp:
		return updatevariant.Production, true, nil
	case test || testApp:
		return updatevariant.Test, true, nil
	default:
		return "", false, nil
	}
}

// withdrawInstallSQL cancels a closed delivery's profile command if the Mac
// has not been offered it. One already offered finds its delivery closed and
// gets no token.
const withdrawInstallSQL = `UPDATE mdm_enrolment_queue q SET state='cancelled',updated_at=clock_timestamp()
 WHERE q.command_id=$1 AND q.enrolment_id=$2 AND ` + command.PendingCancellationSQL
