package appconfig

import (
	"bytes"
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

// Placeholder is the only queued body for a library ApplicationConfiguration.
// Both applying and clearing are materialised in the authenticated queue poll.
const Placeholder = "BREWMDM-SEALED:ApplicationConfiguration"

var ErrUndeliverable = errors.New("app configuration intent is not deliverable")

const bundleLockKey = `hashtextextended('mdm.app-configuration:' || $1::text,0)`

// ReconcileTx advances one device's desired state from the current library and
// assignments. The lifecycle scope also serialises declarative publication.
func ReconcileTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, expires time.Time) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, coverageSQL+` UNION SELECT t.bundle_identifier FROM mdm_app_config_targets t
 JOIN mdm_enrolments e ON e.id=t.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=t.authentication_generation
 WHERE t.enrolment_id=$1 ORDER BY bundle_identifier`, enrolment)
	if err != nil {
		return err
	}
	bundles, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(bundles) == 0 {
		return err
	}
	generation, eligible, err := eligibleTarget(ctx, tx, enrolment)
	if err != nil || !generation.Valid {
		return err
	}
	// Match assignment edits and dynamic removal results: lifecycle, group
	// lease, then bundle. Connect may need the lease again at command offer
	// while still holding these bundle locks. The list above is discovery;
	// reconcileBundle rechecks actual coverage after the locks are held.
	if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
		return err
	}
	for _, bundle := range bundles {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(`+bundleLockKey+`)`, bundle); err != nil {
			return err
		}
		if err := reconcileBundle(ctx, tx, enrolment, generation, bundle, eligible, expires); err != nil {
			return err
		}
	}
	return nil
}

func readDesired(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) (pgtype.Int8, error) {
	var desired pgtype.Int8
	err := tx.QueryRow(ctx, `SELECT max(revision) FROM mdm_app_config_revisions
 WHERE bundle_identifier=$2 AND EXISTS (SELECT 1 FROM (`+coverageSQL+`) coverage WHERE coverage.bundle_identifier=$2)`, enrolment, bundle).Scan(&desired)
	return desired, err
}

func reconcileBundle(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, generation pgtype.UUID, bundle string, eligible bool, expires time.Time) error {
	desired, err := readDesired(ctx, tx, enrolment, bundle)
	if err != nil {
		return err
	}
	var intent uuid.UUID
	var previous pgtype.Int8
	var wasConflict, affected bool
	err = tx.QueryRow(ctx, `SELECT t.intent_id,t.desired_revision,t.ddm_conflict,t.acknowledged_revision IS NOT NULL OR EXISTS (
 SELECT 1 FROM mdm_app_config_commands c JOIN mdm_enrolment_queue q ON q.id=c.queue_id
 WHERE (c.enrolment_id,c.authentication_generation,c.bundle_identifier)=(t.enrolment_id,t.authentication_generation,t.bundle_identifier)
   AND c.revision IS NOT NULL AND q.attempts>0)
FROM mdm_app_config_targets t WHERE (t.enrolment_id,t.authentication_generation,t.bundle_identifier)=($1,$2,$3)`, enrolment, generation, bundle).Scan(&intent, &previous, &wasConflict, &affected)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if intent == uuid.Nil && !desired.Valid {
		return nil
	}
	if !desired.Valid && affected {
		canClear, err := clearAllowed(ctx, tx, enrolment, bundle, generation)
		if err != nil || !canClear {
			return err
		}
	}
	conflict, err := declarativeConflict(ctx, tx, enrolment, bundle)
	if err != nil {
		return err
	}
	if intent == uuid.Nil || desired != previous || conflict != wasConflict {
		intent = uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_app_config_targets(enrolment_id,authentication_generation,bundle_identifier,desired_revision,ddm_conflict,intent_id)
VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (enrolment_id,authentication_generation,bundle_identifier)
DO UPDATE SET desired_revision=EXCLUDED.desired_revision,ddm_conflict=EXCLUDED.ddm_conflict,intent_id=EXCLUDED.intent_id`, enrolment, generation, bundle, desired, conflict, intent); err != nil {
			return err
		}
		if conflict {
			return recordDeliveryEvent(ctx, tx, intent, nil, "declarative-conflict")
		}
	}
	if !eligible || conflict || !desired.Valid && !affected {
		return nil
	}
	var settledOrQueued bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_app_config_commands WHERE intent_id=$1)
 OR EXISTS(SELECT 1 FROM mdm_app_config_targets WHERE intent_id=$1 AND acknowledged_intent_id=$1)`, intent).Scan(&settledOrQueued); err != nil || settledOrQueued {
		return err
	}
	command, commandUUID, queue := uuid.New(), uuid.New(), uuid.New()
	if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("assigned app configuration"), command, commandUUID.String(), "Settings", []byte(Placeholder), expires); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
 SELECT $1,$2,$3,COALESCE(max(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, queue, enrolment, command); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_app_config_commands(queue_id,enrolment_id,authentication_generation,bundle_identifier,intent_id,revision)
 VALUES($1,$2,$3,$4,$5,$6)`, queue, enrolment, generation, bundle, intent, desired); err != nil {
		return err
	}
	return recordDeliveryEvent(ctx, tx, intent, &queue, "queued")
}

func recordDeliveryEvent(ctx context.Context, tx pgx.Tx, intent uuid.UUID, queue *uuid.UUID, outcome string) error {
	_, err := tx.Exec(ctx, `WITH event AS (
 INSERT INTO audit_events(event_type,subject_id,occurred_at,data)
 SELECT 'mdm.app-configuration.delivery',enrolment_id,clock_timestamp(),jsonb_build_object(
 'schemaVersion',1,'bundleIdentifier',bundle_identifier,'revision',desired_revision,'authenticationGeneration',authentication_generation,
 'intentId',intent_id,'outcome',$3::text) || CASE WHEN $2::uuid IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('queueId',$2::uuid) END
 FROM mdm_app_config_targets WHERE intent_id=$1 RETURNING id,occurred_at
 ) INSERT INTO outbox_events(topic,payload,created_at,available_at)
 SELECT 'audit.event-recorded',jsonb_build_object('auditEventId',id),occurred_at,occurred_at FROM event`, intent, queue, outcome)
	return err
}

// Materialise rechecks the exact queued intent against current coverage,
// eligibility and DDM ownership before opening any sealed material.
func Materialise(ctx context.Context, tx pgx.Tx, envelope *brewcrypto.InstanceDEKManager, enrolment, queue uuid.UUID, commandUUID string) ([]byte, error) {
	return MaterialiseWithServer(ctx, tx, envelope, nil, enrolment, queue, commandUUID)
}

// MaterialiseWithServer is Materialise for a deployment that builds the
// management app's server keys: an iPhone or iPad's configuration for that app
// always carries them, including after an admin's own configuration is
// withdrawn, and the server's keys win a clash with the admin's.
func MaterialiseWithServer(ctx context.Context, tx pgx.Tx, envelope *brewcrypto.InstanceDEKManager, source ServerSource, enrolment, queue uuid.UUID, commandUUID string) ([]byte, error) {
	var bundle string
	var intent uuid.UUID
	var revision pgtype.Int8
	var generation pgtype.UUID
	err := tx.QueryRow(ctx, `SELECT c.bundle_identifier,c.intent_id,c.revision,c.authentication_generation
FROM mdm_app_config_commands c JOIN mdm_app_config_targets t USING(enrolment_id,authentication_generation,bundle_identifier,intent_id)
WHERE c.queue_id=$1 AND c.enrolment_id=$2 AND NOT t.ddm_conflict AND t.desired_revision IS NOT DISTINCT FROM c.revision`, queue, enrolment).Scan(&bundle, &intent, &revision, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUndeliverable
	}
	if err != nil {
		return nil, err
	}
	current, eligible, err := eligibleTarget(ctx, tx, enrolment)
	if err != nil {
		return nil, err
	}
	if !eligible || generation != current {
		return nil, ErrUndeliverable
	}
	conflict, err := declarativeConflict(ctx, tx, enrolment, bundle)
	if err != nil {
		return nil, err
	}
	if conflict {
		return nil, ErrUndeliverable
	}
	server, serverApplies, err := serverOverlay(ctx, tx, source, enrolment, bundle)
	if err != nil {
		return nil, err
	}
	if !revision.Valid {
		allowed, err := clearAllowed(ctx, tx, enrolment, bundle, generation)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, ErrUndeliverable
		}
		if serverApplies {
			// Withdrawing the admin's configuration never takes the server's keys away.
			only, err := withServerKeys(nil, server)
			if err != nil {
				return nil, err
			}
			return settingsBody(commandUUID, bundle, only)
		}
		return settingsBody(commandUUID, bundle, nil)
	}
	currentRevision, err := readDesired(ctx, tx, enrolment, bundle)
	if err != nil {
		return nil, err
	}
	if currentRevision != revision || envelope == nil {
		return nil, ErrUndeliverable
	}
	var sealed brewcrypto.SealedFileVaultSecret
	err = tx.QueryRow(ctx, `SELECT dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_app_config_material($1)`, intent).
		Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUndeliverable
	}
	if err != nil {
		return nil, err
	}
	plain, err := envelope.OpenMDMAppConfigurationInTx(ctx, tx, bundle, revision.Int64, sealed)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	if serverApplies {
		merged, err := withServerKeys(plain, server)
		if err != nil {
			return nil, err
		}
		defer clear(merged)
		return settingsBody(commandUUID, bundle, merged)
	}
	return settingsBody(commandUUID, bundle, plain)
}

func settingsBody(commandUUID, bundle string, raw []byte) ([]byte, error) {
	// The only interpolated values are a generated UUID and a validated bundle.
	if !canonicalid.Valid(commandUUID) || !validBundle(bundle) {
		return nil, ErrUndeliverable
	}
	body := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>` + commandUUID + `</string><key>Command</key><dict><key>RequestType</key><string>Settings</string><key>Settings</key><array><dict><key>Item</key><string>ApplicationConfiguration</string><key>Identifier</key><string>` + bundle + `</string>`)
	if raw != nil {
		dict, ok := bytes.CutPrefix(raw, []byte(`<plist version="1.0">`))
		dict, closed := bytes.CutSuffix(dict, []byte(`</plist>`))
		if !ok || !closed {
			return nil, ErrUndeliverable
		}
		body = append(body, `<key>Configuration</key>`...)
		body = append(body, dict...)
	}
	return append(body, `</dict></array></dict></dict></plist>`...), nil
}

type settingResult struct {
	Item       string
	Status     string
	Identifier *string
}

// acknowledgedItem returns the reply's ApplicationConfiguration item when the
// device applied it, and nil otherwise. A command sends exactly one application
// setting, so an ambiguous reply or a failed item counts as not applied.
func acknowledgedItem(raw []byte) *settingResult {
	var reply struct{ Settings []settingResult }
	if plist.Unmarshal(raw, &reply) != nil {
		return nil
	}
	var matched *settingResult
	for i := range reply.Settings {
		item := &reply.Settings[i]
		if item.Item != "ApplicationConfiguration" {
			continue
		}
		if matched != nil || item.Status != "Acknowledged" {
			return nil
		}
		matched = item
	}
	return matched
}

// ItemAcknowledged reports whether the device applied the configuration item of
// an acknowledged Settings command.
func ItemAcknowledged(raw []byte) bool { return acknowledgedItem(raw) != nil }

// RecordAcknowledgement keeps the last authenticated result separate from desired
// state. An acknowledgement of a superseded command records what was applied,
// not that the new desired intent has been satisfied.
func RecordAcknowledgement(ctx context.Context, tx pgx.Tx, queueID uuid.UUID, raw []byte, at time.Time) error {
	matched := acknowledgedItem(raw)
	if matched == nil {
		return nil
	}
	// The authenticated command identifies the app if the device omits
	// Identifier. When the device supplies it, an exact match is required.
	_, err := tx.Exec(ctx, `UPDATE mdm_app_config_targets t
 SET acknowledged_intent_id=c.intent_id,acknowledged_revision=c.revision,acknowledged_at=$2
 FROM mdm_app_config_commands c JOIN mdm_enrolments e ON e.id=c.enrolment_id AND e.enabled AND NOT e.checked_out
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=c.authentication_generation
 WHERE c.queue_id=$1 AND ($3::text IS NULL OR c.bundle_identifier=$3)
 AND (t.enrolment_id,t.authentication_generation,t.bundle_identifier)=(c.enrolment_id,c.authentication_generation,c.bundle_identifier)`, queueID, at, matched.Identifier)
	return err
}

// AutomaticUpdatesTarget is true for a published app (revision r) on a device
// (row d) that can carry the automatic update choice: iOS, iPadOS, macOS and
// visionOS 26 or later, with no pinned version. It only narrows a read. The
// publisher checks each target against Apple's schema.
const AutomaticUpdatesTarget = `COALESCE(substring(d.os_version from '^[0-9]{1,4}')::int,0)>=26 AND r.payload#>'{InstallBehavior,Version}' IS NULL`

// automaticUpdatesPending finds a device whose apps may need their automatic
// update choice revised: a value other than the usual one is published or saved.
const automaticUpdatesPending = `EXISTS (SELECT FROM mdm_apps_books_installs i JOIN mdm_declarations cfg ON cfg.id=i.declaration_id
 JOIN mdm_declaration_revisions r ON r.id=cfg.current_revision_id
 WHERE i.enrolment_id=e.id AND i.retired_at IS NULL AND ` + AutomaticUpdatesTarget + `
 AND (r.payload#>>'{UpdateBehavior,AutomaticAppUpdates}' IS DISTINCT FROM 'AlwaysOn'
 OR EXISTS (SELECT FROM mdm_apps_books_group_assignments g WHERE g.adam_id=i.adam_id AND g.removed_at IS NULL AND g.automatic_updates<>'always-on')
 OR EXISTS (SELECT FROM mdm_apps_books_enrolment_assignments a WHERE a.adam_id=i.adam_id AND a.enrolment_id=e.id AND a.removed_at IS NULL AND a.automatic_updates<>'always-on')))`

// SweepPage gives assignments, new members and new authentications a push even
// when the device has not yet polled. It re-reads each target under its lifecycle
// scope, without holding a fleet-wide transaction or an unbounded result set.
func SweepPage(ctx context.Context, pool *pgxpool.Pool, after uuid.UUID, limit int, expires time.Time, delivery *DeclarativeDelivery, server ServerSource, retries *mdmboundary.EnrolmentRetries) (uuid.UUID, error) {
	// The server-built app configuration reaches every device that has the app,
	// with or without an admin assignment, so its devices join the sweep.
	var serverBundle string
	if server != nil {
		values, err := server(ctx, nil)
		if err != nil {
			return after, err
		}
		if values.Active() {
			serverBundle = values.Bundle
		}
	}
	rows, err := pool.Query(ctx, `SELECT e.id FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 WHERE e.id>$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 AND (e.enrolment_type='device' OR e.enrolment_type='user-enrollment-device' AND d.platform='ios')
 AND d.authentication_generation IS NOT NULL AND (EXISTS (SELECT 1 FROM mdm_app_config_targets t
 WHERE t.enrolment_id=e.id AND t.authentication_generation=d.authentication_generation)
 OR EXISTS (SELECT 1 FROM mdm_app_config_assignments a WHERE a.removed_at IS NULL
 AND (a.enrolment_id=e.id OR (a.group_id IS NOT NULL AND app_config_still_covered(e.id,a.bundle_identifier))))
 OR EXISTS (SELECT FROM mdm_apps_books_installs i JOIN mdm_declarations cfg ON cfg.id=i.declaration_id
 JOIN mdm_declaration_revisions r ON r.id=cfg.current_revision_id
 WHERE i.enrolment_id=e.id AND i.retired_at IS NULL AND (r.payload ? 'AppConfig' OR EXISTS (
 SELECT FROM mdm_apps_books_group_assignments g WHERE (g.unit_id,g.adam_id,g.pricing_param)=(i.unit_id,i.adam_id,i.pricing_param)
 AND g.removed_at IS NULL AND g.credential_refs<>'{}'::jsonb)))
 OR `+automaticUpdatesPending+`
 OR $3::text<>'' AND EXISTS (SELECT FROM mdm_apps_books_installs s JOIN mdm_apps_books_asset_bundles sb USING(adam_id)
 WHERE s.enrolment_id=e.id AND s.retired_at IS NULL AND lower(sb.bundle_identifier)=lower($3)))
 ORDER BY e.id LIMIT $2`, after, limit, serverBundle)
	if err != nil {
		return after, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return after, err
	}
	retries.Advance(after == uuid.Nil)
	var deferred error
	for _, id := range ids {
		if ctx.Err() != nil {
			return after, ctx.Err()
		}
		after = id
		if !retries.Ready(id) {
			continue
		}
		err = customattribute.DecideWithPublication(ctx, "declarative app configuration", func(publication *customattribute.PublicationRead) error {
			return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
				if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
					return nil
				}
				if err != nil {
					return err
				}
				if err := ReconcileTx(ctx, tx, scope, id, expires); err != nil {
					return err
				}
				if err := ReconcileServerTx(ctx, tx, scope, id, server, expires); err != nil {
					return err
				}
				if err := delivery.reconcile(ctx, tx, scope, id, publication, server); err != nil {
					return err
				}
				return publication.Confirm(ctx, tx)
			})
		})
		retries.Record(id, err != nil)
		if err != nil {
			deferred = mdmboundary.ErrTargetDeferred
		}
	}
	if len(ids) < limit {
		return uuid.Nil, deferred
	}
	return after, deferred
}
