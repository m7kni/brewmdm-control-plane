package observation

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ConfirmSelfServiceTx records which self-service fulfilments a device-channel
// InstalledApplicationList answer confirms. The MDM command queue calls it in
// the transaction that settles the answer, so each answer is read once and the
// confirmation outlives the evidence a later Authenticate removes. Only an
// item's latest fulfilment on the enrolment can be confirmed, only after the
// Mac acknowledged its install, only in the authentication generation it was
// issued to, and only by the expected version in the item's own version field.
// Like enterprise verification, a query queued before the acknowledgement or
// answered after the verification window cannot prove installation. Inside the
// window a later answer confirms even when the delivery's own check has already
// accepted the version in the other field and the request reads not-verified.
func ConfirmSelfServiceTx(ctx context.Context, tx pgx.Tx, enrolment, commandID uuid.UUID, answer []byte, at time.Time) error {
	rows, err := tx.Query(ctx, `SELECT latest.request_id, latest.target_version, latest.target_bundle_identifier, latest.target_version_field FROM (
 SELECT DISTINCT ON (r.item_id) f.request_id, f.confirmed_at, f.authentication_generation, d.acknowledged_at,
  d.verification_state, d.verification_deadline, d.verification_command_id, r.target_version, i.target_bundle_identifier, i.target_version_field
 FROM mdm_enterprise_application_deliveries d
 JOIN mdm_self_service_fulfilments f ON f.delivery_id = d.id
 JOIN mdm_self_service_requests r ON r.id = f.request_id
 JOIN mdm_package_catalogue_items i ON i.id = r.item_id
 WHERE d.enrolment_id = $1
 ORDER BY r.item_id, f.queued_at DESC, f.request_id DESC) latest
 JOIN mdm_enrolments e ON e.id = $1
 JOIN mdm_devices device ON device.device_channel_id = e.device_channel_id AND device.authentication_generation = latest.authentication_generation
 WHERE latest.confirmed_at IS NULL AND latest.verification_state IN ('acknowledged', 'installed')
  AND latest.acknowledged_at <= $2 AND latest.verification_deadline > $2
  AND (latest.verification_command_id = $3 OR latest.acknowledged_at <= (SELECT created_at FROM mdm_commands WHERE id = $3))`, enrolment, at, commandID)
	if err != nil {
		return err
	}
	type awaiting struct {
		request                uuid.UUID
		version, bundle, field string
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (awaiting, error) {
		var out awaiting
		return out, row.Scan(&out.request, &out.version, &out.bundle, &out.field)
	})
	if err != nil || len(found) == 0 {
		return err
	}
	limits, err := LimitsV1()
	if err != nil {
		return err
	}
	for _, entry := range found {
		known, err := ReleasesTx(ctx, tx, entry.bundle, entry.version)
		if err != nil {
			return err
		}
		state, version := ObserveApplication(answer, entry.bundle, entry.field, limits.ObservedVersionBytes, Proven(known, entry.version)...)
		if state != "reported" || CompareVersions(version, entry.version, limits) != 0 {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_self_service_fulfilments SET confirmed_at = $2 WHERE request_id = $1 AND confirmed_at IS NULL`, entry.request, at); err != nil {
			return err
		}
	}
	return nil
}

// ConfirmStoreRequestsTx records which licensed Self Service requests a
// device-channel InstalledApplicationList answer confirms, beside
// ConfirmSelfServiceTx. The app alone proves nothing: the Mac must have
// acknowledged the install command made for that request, in the request's own
// authentication generation, before this inventory was asked for. A request
// delivered by declaration is confirmed from the managed app report instead.
func ConfirmStoreRequestsTx(ctx context.Context, tx pgx.Tx, enrolment, commandID uuid.UUID, answer []byte, at time.Time) error {
	rows, err := tx.Query(ctx, `SELECT f.request_id, b.bundle_identifier
 FROM mdm_licensed_self_service_requests r
 JOIN mdm_licensed_self_service_fulfilments f ON f.request_id = r.id AND f.confirmed_at IS NULL
 JOIN mdm_enrolments e ON e.id = r.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id = e.device_channel_id AND d.authentication_generation = r.authentication_generation
 JOIN mdm_apps_books_installs i ON i.id = f.install_id AND i.retired_at IS NULL AND i.queued_authentication_generation = r.authentication_generation
 JOIN mdm_apps_books_asset_bundles b ON b.adam_id = i.adam_id
 JOIN mdm_enrolment_queue q ON q.id = i.queue_id AND q.enrolment_id = r.enrolment_id AND q.state = 'acknowledged'
 WHERE r.enrolment_id = $1 AND r.closed_at IS NULL
  AND q.updated_at <= (SELECT created_at FROM mdm_commands WHERE id = $2)
 ORDER BY f.request_id`, enrolment, commandID)
	if err != nil {
		return err
	}
	type awaiting struct {
		Request uuid.UUID
		Bundle  string
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[awaiting])
	if err != nil || len(found) == 0 {
		return err
	}
	installed := SettledInstalledBundles(answer)
	for _, entry := range found {
		if !installed[entry.Bundle] {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_licensed_self_service_fulfilments SET confirmed_at = $2, evidence_source = 'inventory', evidence_id = $3
 WHERE request_id = $1 AND confirmed_at IS NULL`, entry.Request, at, commandID); err != nil {
			return err
		}
	}
	return nil
}
