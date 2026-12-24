package devicemessage

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

// GraceCheck is the opt-in policy revision and display metadata for a rule.
type GraceCheck struct {
	Policy   uuid.UUID
	Revision int
	EndsAt   time.Time
	RuleName string // The name of a custom check, never its predicate or observed value.
}

// GraceEligibility rechecks actionable grace using the same evaluator as the
// sweep, in the device's authorised transaction. It does not admit an episode.
type GraceEligibility interface {
	CurrentGraceNoticeChecks(context.Context, pgx.Tx, time.Time, uuid.UUID) (map[string]GraceCheck, error)
}

// WithGraceEligibility adds the production posture reader. Without it the
// service still serves ordinary notices, but can never serve a grace notice.
func (s *Service) WithGraceEligibility(reader GraceEligibility) *Service {
	return &Service{pool: s.pool, grace: reader}
}

// graceAudience is shared by the producer and both device reads. Endpoint
// correlation proves a Mac, not a person or the reported local user ID.
const graceAudience = `FROM mdm_enrolments enrolment
 JOIN mdm_devices mac ON mac.device_channel_id=enrolment.device_channel_id
 JOIN mdm_agent_device_correlations link ON link.device_channel_id=mac.device_channel_id AND link.status='verified'
 JOIN managed_endpoints endpoint ON endpoint.id=link.agent_device_id AND endpoint.status='active' AND endpoint.platform='macos'
 JOIN device_directory_assignments holder ON holder.target_enrolment_id=enrolment.id AND holder.ended_at IS NULL AND holder.kind='user' AND holder.verified
 JOIN oidc_identities identity ON identity.id=holder.oidc_identity_id AND identity.issuer=holder.provider AND identity.subject=holder.subject_id AND identity.state='active'
 JOIN oidc_connections connection ON connection.id=identity.connection_id AND connection.issuer=identity.issuer AND connection.state='active'
 JOIN users account ON account.id=identity.user_id AND account.state='active'
 JOIN scim_identities directory ON directory.oidc_identity_id=identity.id AND directory.connection_id=identity.connection_id AND directory.user_id=identity.user_id AND directory.active
 WHERE enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL AND enrolment.enrolment_type='device'
   AND mac.platform='macos' AND mac.authentication_generation IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=mac.device_channel_id)
   AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=endpoint.id
       AND other.id<>link.id AND other.status IN ('verified','high'))`

// QueueGraceNotice is called only for the sweep's accepted insert, inside its
// transaction. A missing audience is final for this episode, not a pending send.
func QueueGraceNotice(ctx context.Context, tx pgx.Tx, now time.Time, enrolment, episode uuid.UUID, rule string, check GraceCheck) error {
	var endpoint, generation, correlation, assignment, connection, directory, identity, account uuid.UUID
	err := tx.QueryRow(ctx, `SELECT endpoint.id, mac.authentication_generation, COALESCE(link.authority_epoch,link.id), holder.id,
 connection.id, directory.id, identity.id, account.id `+graceAudience+`
 AND enrolment.id=$1`, enrolment).Scan(&endpoint, &generation, &correlation, &assignment, &connection, &directory, &identity, &account)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// Match the SCIM mutation order. Either the notice commits before a loss
	// (the loss retires it), or a moved row requires this snapshot to retry.
	for _, lock := range []struct {
		sql string
		id  uuid.UUID
	}{
		{`SELECT id FROM oidc_connections WHERE id=$1 FOR SHARE`, connection},
		{`SELECT id FROM scim_identities WHERE id=$1 FOR SHARE`, directory},
		{`SELECT id FROM oidc_identities WHERE id=$1 FOR SHARE`, identity},
		{`SELECT id FROM users WHERE id=$1 FOR SHARE`, account},
	} {
		var locked uuid.UUID
		if err := tx.QueryRow(ctx, lock.sql, lock.id).Scan(&locked); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
	}
	expiry := check.EndsAt
	if bound := now.UTC().AddDate(0, 0, wire.CompanionNoticesV1ExpiryMaximumDays); bound.Before(expiry) {
		expiry = bound
	}
	deadline := "Compliance grace ends " + check.EndsAt.UTC().Format("2006-01-02 15:04 UTC")
	title, body := graceRemediation(rule, check.RuleName)
	if _, err := encodeQuerySuccess(Notices{Messages: []DeviceMessage{{
		ID: episode.String(), Title: title, Body: body, DeadlineText: &deadline, SentAt: now.UTC(), ExpiresAt: expiry.UTC(),
	}}, PendingChanges: PendingChanges{OSUpdateState: OSUpdatesNotEnrolled, OSUpdates: []OSUpdate{}, Operations: []Operation{}}}); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte("brewmdm.posture-grace.notice/v1\x00" + episode.String()))
	fingerprint := sha256.Sum256([]byte(title + "\x00" + body + "\x00" + deadline))
	if _, err := tx.Exec(ctx, `INSERT INTO device_messages(id,author_kind,target_kind,target_id,target_name,title,body,deadline_text,
 recipient_count,members_without_agent,created_at,expires_at,idempotency_digest,request_fingerprint)
 VALUES ($1,'posture-grace','device',$2,'This Mac',$3,$4,$5,1,0,$6,$7,$8,$9)`, episode, endpoint, title, body, deadline, now, expiry, digest[:], fingerprint[:]); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO device_message_recipients(message_id,device_id,grace_episode_id,grace_enrolment_id,grace_authentication_generation,
 grace_correlation_epoch,grace_assignment_id,grace_policy_id,grace_policy_revision) VALUES ($1,$2,$1,$3,$4,$5,$6,$7,$8)`,
		episode, endpoint, enrolment, generation, correlation, assignment, check.Policy, check.Revision)
	return err
}

func graceRemediation(rule, ruleName string) (string, string) {
	switch rule {
	case "storage-encryption":
		return "Turn on FileVault", "Turn on FileVault in System Settings before the compliance grace period ends."
	case "firewall":
		return "Turn on the firewall", "Turn on the firewall in System Settings before the compliance grace period ends."
	case "os-current":
		return "macOS version does not meet policy", "If this Mac needs a newer version, use Software Update in System Settings and follow your organisation's guidance. If it is newer than allowed, ask your IT administrator for help."
	case "system-integrity-protection":
		return "System Integrity Protection needs attention", "Contact your IT administrator for help turning on System Integrity Protection."
	case "agent-reporting":
		return "BrewMDM agent is not reporting", "Connect this Mac to the internet. If reporting does not resume, contact your IT administrator."
	case "homebrew-policy-conformance":
		return "Homebrew policy did not apply", "Contact your IT administrator to help apply your organisation's Homebrew policy."
	case "critical-vulnerabilities":
		return "Critical vulnerabilities need attention", "Ask your IT administrator which affected software to update or remove."
	case "homebrew-current":
		return "Homebrew needs an update", "Follow your organisation's guidance to update Homebrew to a supported release, or ask your IT administrator for help."
	default:
		if ruleName != "" {
			return "A compliance check failed", "This Mac failed the “" + ruleName + "” check. Contact your IT administrator for help fixing it before grace ends."
		}
		return "This Mac needs attention", "Contact your IT administrator for help before the compliance grace period ends."
	}
}

// activeGraceNotices matches only currently scoped messages. The check lookup
// runs once for the enrolled Mac, and only when a scoped notice could be read.
func (s *Service) activeGraceNotices(ctx context.Context, tx pgx.Tx, device uuid.UUID, now time.Time, only *uuid.UUID) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	if s.grace == nil {
		return ids, nil
	}
	rows, err := tx.Query(ctx, `SELECT message.id, episode.enrolment_id, episode.rule_id, recipient.grace_policy_id, recipient.grace_policy_revision
 FROM device_message_recipients recipient JOIN device_messages message ON message.id=recipient.message_id
 JOIN posture_grace_starts episode ON episode.episode_id=recipient.grace_episode_id AND episode.enrolment_id=recipient.grace_enrolment_id
 WHERE recipient.device_id=$1 AND ($3::uuid IS NULL OR message.id=$3) AND NOT recipient.grace_revoked
   AND message.author_kind='posture-grace' AND message.expires_at>$2 AND message.withdrawn_at IS NULL
   AND EXISTS (SELECT 1 `+graceAudience+` AND enrolment.id=recipient.grace_enrolment_id AND endpoint.id=recipient.device_id
     AND mac.authentication_generation=recipient.grace_authentication_generation AND holder.id=recipient.grace_assignment_id
     AND COALESCE(link.authority_epoch,link.id)=recipient.grace_correlation_epoch)`, device, now, only)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		message, enrolment, policy uuid.UUID
		rule                       string
		revision                   int
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
		var c candidate
		err := row.Scan(&c.message, &c.enrolment, &c.rule, &c.policy, &c.revision)
		return c, err
	})
	if err != nil || len(candidates) == 0 {
		return nil, err
	}
	enrolment := candidates[0].enrolment
	checks, err := s.grace.CurrentGraceNoticeChecks(ctx, tx, now, enrolment)
	if err != nil {
		return nil, err
	}
	for _, c := range candidates {
		if check, ok := checks[c.rule]; c.enrolment == enrolment && ok && check.Policy == c.policy && check.Revision == c.revision {
			ids = append(ids, c.message)
		}
	}
	return ids, nil
}
