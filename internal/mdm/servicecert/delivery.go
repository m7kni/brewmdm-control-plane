package servicecert

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var _ mdmcommand.SecretMaterialiser = (*Service)(nil)

// custodyTimeout bounds the challenge open during delivery.
const custodyTimeout = 5 * time.Second

// Materialise builds the InstallProfile body for a queued service-certificate
// delivery inside the selecting transaction. It re-proves the target, opens
// the challenge, renders the profile and returns the command; nothing it
// builds is stored, logged or returned anywhere else. A delivery that is not
// a pending service-certificate install, or whose target or device values no
// longer qualify, is mdmcommand.ErrSecretUnavailable and parks.
func (s *Service) Materialise(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery) ([]byte, error) {
	if s == nil || tx == nil || (d.RequestType != "InstallProfile" && d.RequestType != "RemoveProfile") || d.EnrolmentID == uuid.Nil || d.QueueID == uuid.Nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if !canonicalid.Valid(d.CommandUUID) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if d.RequestType == "RemoveProfile" {
		return materialiseGroupWithdrawal(ctx, tx, d)
	}
	var deliveryID, configuration, challengeID uuid.UUID
	var revision int64
	var slug, action string
	var raw []byte
	var revokedRenewal bool
	var sealed brewcrypto.SealedMDMServiceCertificateChallenge
	// A renewal re-requests the identity of the generation the device has
	// installed. Once an Owner recorded a revocation, only an Owner delivery
	// issues a new one: a renewal queued before the record parks here and
	// settles failed, and the sweep does not retry it.
	err := tx.QueryRow(ctx, `SELECT d.id,d.configuration_id,d.revision,c.slug,r.settings,COALESCE(d.group_action,''),
(d.reason='renewal' OR d.group_action IS NOT DISTINCT FROM 'install') AND `+pairRevokedSQL("d.configuration_id", "d.enrolment_id")+`,
COALESCE(ch.id,'00000000-0000-0000-0000-000000000000'),COALESCE(ch.dek_generation,0),COALESCE(ch.aad_version,0),ch.nonce,ch.ciphertext,ch.tag
FROM mdm_service_certificate_deliveries d
JOIN mdm_service_certificate_configurations c ON c.id=d.configuration_id
JOIN mdm_service_certificate_revisions r ON r.configuration_id=d.configuration_id AND r.revision=d.revision
LEFT JOIN mdm_service_certificate_challenges ch ON ch.id=r.challenge_id
WHERE d.queue_id=$1 AND d.command_uuid=$2 AND d.enrolment_id=$3 AND d.outcome='pending' AND d.group_action IS DISTINCT FROM 'withdraw'`, d.QueueID, d.CommandUUID, d.EnrolmentID).
		Scan(&deliveryID, &configuration, &revision, &slug, &raw, &action, &revokedRenewal, &challengeID, &sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	if revokedRenewal {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	settings, err := decodeSettings(raw)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if action == groupInstall || action == groupRenew && !settings.SoleManagementRoute {
		var exact *int64
		if action == groupInstall {
			exact = &revision
		}
		applies, err := groupStillApplies(ctx, tx, configuration, d.EnrolmentID, exact)
		if err != nil {
			return nil, err
		}
		if !applies {
			return nil, mdmcommand.ErrSecretUnavailable
		}
	}
	if action == groupInstall {
		var installed []byte
		err := tx.QueryRow(ctx, `SELECT r.settings FROM mdm_service_certificate_deliveries d
 JOIN mdm_service_certificate_revisions r USING (configuration_id,revision)
 WHERE d.configuration_id=$1 AND d.enrolment_id=$2 AND `+activeInstallSQL+` ORDER BY d.generation DESC LIMIT 1`, configuration, d.EnrolmentID).Scan(&installed)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			previous, err := decodeSettings(installed)
			if err != nil || LeavesRecoveryBoundary(&previous, settings) {
				return nil, mdmcommand.ErrSecretUnavailable
			}
		}
	}
	target, device, err := eligibleTarget(ctx, tx, d.EnrolmentID)
	if errors.Is(err, ErrTarget) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	if settings.DeliveryChannel() != target.Channel {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	// Custody reads the instance envelope on its own connection while this
	// transaction holds the queue entry: bound the wait. Only a challenge whose
	// ciphertext is refused parks the entry; every other custody failure
	// (envelope, key, database, timeout) is transient, so the delivery rolls
	// back and the device asks again.
	bounded, cancel := context.WithTimeout(ctx, custodyTimeout)
	defer cancel()
	var challenge []byte
	if settings.BuiltIn {
		if s.builtIn == nil || settings.CAURL != s.builtIn.deviceOrigin+settings.builtInPath() || challengeID != uuid.Nil {
			return nil, mdmcommand.ErrSecretUnavailable
		}
		challenge, err = s.builtIn.deliveryToken(bounded, tx, deliveryID, settings.IssuerProtocol())
		if errors.Is(err, ErrConflict) {
			// Already issued: do not stall the device queue on a re-fetch.
			return nil, mdmcommand.ErrSecretUnavailable
		}
	} else {
		challenge, err = s.custody.OpenMDMServiceCertificateChallenge(bounded, challengeID.String(), sealed)
	}
	if errors.Is(err, brewcrypto.ErrMDMServiceCertificateChallengeRefused) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, errors.New("service certificate challenge custody is unavailable")
	}
	defer clear(challenge)
	if err := s.fillDirectoryEmail(bounded, tx, settings, challenge, &device); err != nil {
		return nil, err
	}
	profile, err := RenderProfile(RenderInput{Slug: slug, Settings: settings, Challenge: challenge, Device: device, DeliveryID: deliveryID, Target: target})
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	defer clear(profile)
	body, err := plist.Marshal(installProfileCommand{CommandUUID: d.CommandUUID, Command: installProfileRequest{RequestType: "InstallProfile", Payload: profile}})
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	return body, nil
}

type installProfileRequest struct {
	RequestType string `plist:"RequestType"`
	Payload     []byte `plist:"Payload"`
}

type installProfileCommand struct {
	CommandUUID string                `plist:"CommandUUID"`
	Command     installProfileRequest `plist:"Command"`
}

// Reconcile records the outcome of every settled delivery and queues the
// renewals that are due: an installed generation whose renewal window has
// opened (from the signed built-in leaf, a matched external certificate
// observation, or the stated validity when neither is available), or a
// failed renewal whose retry interval has passed. A renewal is an
// in-place InstallProfile of the revision the device has installed under the same identifier;
// the installed certificate stays in service as the fallback until the device
// acknowledges the replacement. It also reconciles published group scope and
// returns how many commands it queued. Group-scope and per-target failures are
// isolated so one broken target or group sweep error does not skip unrelated
// group actions or renewals; every failure is joined into the returned error.
func (s *Service) Reconcile(ctx context.Context) (int, error) {
	if s == nil {
		return 0, ErrUnavailable
	}
	type candidate struct {
		configuration, enrolment uuid.UUID
		datedDelivery            *uuid.UUID
	}
	policy := s.policy()
	var candidates []candidate
	if err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM mdm_service_ca_issuance_tokens WHERE expires_at <= statement_timestamp()`); err != nil {
			return ErrUnavailable
		}
		return revokeServiceLeaves(ctx, tx, uuid.Nil, uuid.Nil, uuid.Nil)
	}); err != nil {
		return 0, err
	}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := settle(ctx, tx, uuid.Nil, uuid.Nil); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		// latest: each pair's newest generation; installed: its newest
		// installed generation and that revision's validity and window. Pin
		// the first observed issuer using the same match and snapshot as the
		// renewal decision. If another sweep won the pin, reconsider the pair
		// on the next sweep instead of acting on the losing match. A
		// pair standing revoked (pairRevokedSQL) is not renewed: renewing
		// would re-request the revoked identity without the Owner deciding
		// to. A latest failed generation of any reason (a failed renewal or a failed
		// manual re-delivery) with an earlier installed generation is retried,
		// so renewal never stops. Only eligible targets are candidates (enabled
		// Mac, iPhone or iPad device channel or macOS user channel, not retired,
		// whose device enrolment has an issued-rights row that grants profile
		// installation), so ineligible pairs never fill the
		// batch and starve eligible Macs; queue re-proves eligibility anyway.
		rows, err := tx.Query(ctx, groupTargetsSQL+`, latest AS (
  SELECT DISTINCT ON (configuration_id,enrolment_id) configuration_id,enrolment_id,outcome,outcome_at,group_action
  FROM mdm_service_certificate_deliveries WHERE group_action IS DISTINCT FROM 'withdraw' OR outcome<>'failed'
  ORDER BY configuration_id,enrolment_id,generation DESC
), latest_installed AS (
  SELECT DISTINCT ON (configuration_id,enrolment_id) id,configuration_id,enrolment_id,revision,generation,outcome,outcome_at,identity_common_name,observed_issuer,group_action
  FROM mdm_service_certificate_deliveries d WHERE `+activeInstallSQL+` ORDER BY configuration_id,enrolment_id,generation DESC
), installed AS (
  SELECT d.id,d.configuration_id,d.enrolment_id,d.outcome_at,d.observed_issuer AS pinned_issuer,
    d.group_action,r.settings->>'soleManagementRoute'='true' AS sole_route,
    (r.settings->>'validityDays')::bigint AS validity,(r.settings->>'renewalWindowDays')::bigint AS renewal,
    COALESCE(issued.not_before,cert.not_before) AS not_before,COALESCE(issued.not_after,cert.not_after) AS not_after,
    cert.issuer AS observed_issuer,CASE WHEN issued.not_after IS NOT NULL THEN d.id END AS dated_delivery
  FROM latest_installed d JOIN mdm_service_certificate_revisions r ON r.configuration_id=d.configuration_id AND r.revision=d.revision
  `+issuedValidityJoinSQL("d.outcome")+`
  LEFT JOIN LATERAL (`+policy.observedCertificateSQL("d.outcome", "d.outcome_at")+`) cert ON true
), pinned AS (
  UPDATE mdm_service_certificate_deliveries d SET observed_issuer=i.observed_issuer FROM installed i
  WHERE d.id=i.id AND d.observed_issuer IS NULL AND i.observed_issuer IS NOT NULL RETURNING d.id
)
SELECT l.configuration_id,l.enrolment_id,i.dated_delivery FROM latest l JOIN installed i USING (configuration_id,enrolment_id)
LEFT JOIN pinned p ON p.id=i.id
JOIN mdm_enrolments e ON e.id=l.enrolment_id
JOIN mdm_devices dv ON dv.device_channel_id=e.device_channel_id AND dv.platform IN ('macos','ios')
JOIN LATERAL (SELECT owner.id FROM mdm_enrolments owner WHERE owner.device_channel_id=e.device_channel_id AND owner.user_channel_id IS NULL
  AND owner.enrolment_type='device' AND owner.enabled AND NOT owner.checked_out AND (e.user_channel_id IS NOT NULL OR owner.id=e.id)
  ORDER BY owner.updated_at DESC,owner.id DESC LIMIT 1) device_enrolment ON true
JOIN mdm_issued_access_rights ar ON ar.enrolment_id=device_enrolment.id AND ar.rights_mask IS NOT NULL AND (ar.rights_mask & $5) = $5
WHERE e.enabled AND NOT e.checked_out
  AND ((e.enrolment_type='device' AND e.user_channel_id IS NULL) OR (e.enrolment_type='user' AND e.user_channel_id IS NOT NULL AND dv.platform='macos'))
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
  AND NOT `+pairRevokedSQL("l.configuration_id", "l.enrolment_id")+`
  AND l.group_action IS DISTINCT FROM 'withdraw'
  AND (i.group_action IS NULL OR i.sole_route OR `+currentGroupMemberSQL("l.configuration_id", "l.enrolment_id")+`)
  AND ((l.outcome='installed' AND (i.pinned_issuer IS NOT NULL OR i.observed_issuer IS NULL OR p.id IS NOT NULL)
    AND $2 >= GREATEST(i.outcome_at + CASE WHEN i.not_after IS NULL THEN make_interval(secs => $6::double precision)
      ELSE LEAST(make_interval(secs => $6::double precision), GREATEST((i.not_after - i.outcome_at) * ((100 - $7::double precision) / 100), interval '0')) END,
      COALESCE(i.not_after - LEAST(make_interval(days => i.renewal::int), (i.not_after - i.not_before) * ($7::double precision / 100)),
        i.outcome_at + make_interval(days => (i.validity-i.renewal)::int))))
   OR (l.outcome='failed' AND $2 >= l.outcome_at + make_interval(secs => $3::double precision)))
ORDER BY l.configuration_id,l.enrolment_id LIMIT $4`, nil, now, float64(s.limits.RenewalRetrySeconds), int64(s.limits.RenewalBatchItems), s.installRight,
			float64(s.limits.RenewalMinimumAgeSeconds), float64(s.limits.RenewalWindowLifetimePercent)) // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item candidate
			if err := rows.Scan(&item.configuration, &item.enrolment, &item.datedDelivery); err != nil {
				return ErrUnavailable
			}
			candidates = append(candidates, item)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, err
	}
	queued, failures := s.reconcileGroupAssignments(ctx)
	for _, item := range candidates {
		if err := ctx.Err(); err != nil {
			if !errors.Is(failures, err) {
				failures = errors.Join(failures, err)
			}
			return queued, failures
		}
		err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{item.enrolment}}); err != nil {
				if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
					return ErrTarget
				}
				return err
			}
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			// An acknowledgement or revocation can have arrived since selection.
			if err := settle(ctx, tx, item.configuration, item.enrolment); err != nil {
				return err
			}
			var installedID uuid.UUID
			var revision int64
			var revoked, managed, soleRoute bool
			if err := tx.QueryRow(ctx, `SELECT d.id,d.revision,`+pairRevokedSQL("d.configuration_id", "d.enrolment_id")+`,
 d.group_action IS NOT NULL,COALESCE(r.settings->>'soleManagementRoute'='true',false)
 FROM mdm_service_certificate_deliveries d JOIN mdm_service_certificate_revisions r USING (configuration_id,revision)
 WHERE d.configuration_id=$1 AND d.enrolment_id=$2 AND `+activeInstallSQL+` ORDER BY d.generation DESC LIMIT 1`, item.configuration, item.enrolment).Scan(&installedID, &revision, &revoked, &managed, &soleRoute); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrTarget
				}
				return ErrUnavailable
			}
			// Do not apply one built-in leaf's schedule to a replacement
			// acknowledged while this sweep waited on the target.
			if revoked || item.datedDelivery != nil && installedID != *item.datedDelivery {
				return ErrTarget
			}
			action := ""
			if managed {
				action = groupRenew
				if !soleRoute {
					applies, err := groupStillApplies(ctx, tx, item.configuration, item.enrolment, nil)
					if err != nil {
						return err
					}
					if !applies {
						return ErrTarget
					}
				}
			}
			return s.queue(ctx, tx, item.configuration, revision, item.enrolment, "renewal", action, nil, commandorigin.Automatic("certificate renewal"), now)
		})
		switch {
		case err == nil:
			queued++
		case errors.Is(err, ErrTarget), errors.Is(err, ErrConflict):
			// An ineligible target keeps its installed certificate; the next
			// sweep looks again. A concurrent renewal already holds the pair.
		default:
			failures = errors.Join(failures, err)
			if ctx.Err() != nil {
				return queued, failures
			}
		}
	}
	return queued, failures
}

// settle records the outcome of every pending delivery whose queue entry has
// settled (acknowledged, failed, parked, cancelled or gone). With a configuration
// and an enrolment it settles only that pair, so a new delivery need not wait
// for the next sweep; with uuid.Nil for both it settles every pair.
func settle(ctx context.Context, tx pgx.Tx, configuration, enrolment uuid.UUID) error {
	pair := configuration != uuid.Nil && enrolment != uuid.Nil
	if (configuration != uuid.Nil) != (enrolment != uuid.Nil) {
		return ErrUnavailable
	}
	// A failed delivery records whether the device named an external CA
	// fault, so the cause outlives the command result.
	type settled struct {
		id          uuid.UUID
		outcome     string
		outcomeAt   time.Time
		issuerFault bool
	}
	rows, err := tx.Query(ctx, `SELECT d.id,`+liveOutcomeSQL+`,`+liveOutcomeAtSQL+`,CASE WHEN res.status='Error' AND d.group_action IS DISTINCT FROM 'withdraw' THEN res.raw_payload END
FROM mdm_service_certificate_deliveries d LEFT JOIN mdm_enrolment_queue q ON q.id=d.queue_id LEFT JOIN mdm_command_results res ON res.queue_id=d.queue_id
WHERE (d.outcome='pending' OR (d.outcome='failed' AND `+lateGroupAcknowledgementSQL+`))
AND (NOT $1 OR (d.configuration_id=$2 AND d.enrolment_id=$3))`, pair, configuration, enrolment)
	if err != nil {
		return ErrUnavailable
	}
	var updates []settled
	for rows.Next() {
		var item settled
		var at *time.Time
		var errorResult []byte
		if err := rows.Scan(&item.id, &item.outcome, &at, &errorResult); err != nil {
			rows.Close()
			return ErrUnavailable
		}
		if item.outcome == "pending" || at == nil {
			continue
		}
		item.outcomeAt, item.issuerFault = *at, item.outcome == "failed" && issuerUnavailable(errorResult)
		updates = append(updates, item)
	}
	rows.Close()
	if rows.Err() != nil {
		return ErrUnavailable
	}
	for _, item := range updates {
		if _, err := tx.Exec(ctx, `UPDATE mdm_service_certificate_deliveries SET outcome=$2,outcome_at=$3,issuer_fault=$4 WHERE id=$1 AND (outcome='pending' OR (group_action IS NOT NULL AND outcome='failed' AND $2='installed'))`, item.id, item.outcome, item.outcomeAt, item.issuerFault); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

// Runner sweeps Reconcile on a cadence.
type Runner struct {
	Service *Service
	Cadence time.Duration
	Logger  *slog.Logger
}

// Run sweeps until ctx ends. A failed sweep is logged without detail and
// retried on the next tick.
func (r Runner) Run(ctx context.Context) error {
	if r.Service == nil || r.Cadence <= 0 {
		return errors.New("service certificate renewal runner is not configured")
	}
	logger := r.Logger
	if logger == nil {
		logger = obs.Logger(ctx)
	}
	ticker := time.NewTicker(r.Cadence)
	defer ticker.Stop()
	for {
		if _, err := r.Service.Reconcile(ctx); err != nil && ctx.Err() == nil {
			logger.WarnContext(ctx, "service certificate renewal sweep failed")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
