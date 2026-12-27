package devicemessage

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/catalogue"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

// Notices serves the device behind the session the messages it was sent and what
// is about to change on it. Messages not yet acknowledged by the local user
// come first. Delivery means the server built a valid response, not client receipt.
func (s *Service) Notices(ctx context.Context, token endpoint.SessionTokenDigest, localUID int64) ([]byte, error) {
	if len(token) == 0 || !validLocalUID(localUID) {
		return nil, ErrInvalid
	}
	out := Notices{Messages: []DeviceMessage{}, PendingChanges: PendingChanges{OSUpdates: []OSUpdate{}, Operations: []Operation{}}}
	var raw []byte
	// Session, enrolment correlation, enforcement and current-generation facts must
	// share one snapshot. A concurrent movement can retry the existing poll.
	err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		deviceID, now, err := resolveDevice(ctx, tx, token)
		if err != nil {
			return err
		}
		grace, err := s.activeGraceNotices(ctx, tx, deviceID, now, nil)
		if err != nil {
			return err
		}
		ids, err := deviceMessages(ctx, tx, deviceID, localUID, now, grace, &out)
		if err != nil {
			return err
		}
		if err := osUpdates(ctx, tx, deviceID, &out.PendingChanges); err != nil {
			return err
		}
		if err := operations(ctx, tx, deviceID, now, &out.PendingChanges); err != nil {
			return err
		}
		raw, err = encodeQuerySuccess(out)
		if err != nil || len(ids) == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE device_message_recipients SET delivered_at=$2 WHERE device_id=$1 AND message_id=ANY($3::uuid[]) AND delivered_at IS NULL`, deviceID, now, ids)
		return err
	})
	if err != nil {
		return nil, classify(err)
	}
	return raw, nil
}

func validLocalUID(uid int64) bool {
	return uid >= int64(catalogue.CatalogueV1LocalUserUIDMinimum) && uid <= int64(catalogue.CatalogueV1LocalUserUIDMaximum)
}

func deviceMessages(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, localUID int64, now time.Time, grace []uuid.UUID, out *Notices) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT m.id,m.title,m.body,m.deadline_text,m.created_at,m.expires_at,receipt.displayed_at IS NOT NULL,receipt.acknowledged_at IS NOT NULL
 FROM device_message_recipients recipient JOIN device_messages m ON m.id=recipient.message_id
 LEFT JOIN device_message_receipts receipt ON receipt.message_id=recipient.message_id AND receipt.device_id=recipient.device_id AND receipt.local_uid=$2
 WHERE recipient.device_id=$1 AND m.withdrawn_at IS NULL AND m.expires_at>$3
   AND ((m.author_kind='account' AND recipient.grace_episode_id IS NULL) OR m.id=ANY($5::uuid[]))
 ORDER BY receipt.acknowledged_at IS NOT NULL,m.created_at DESC,m.id DESC LIMIT $4`, deviceID, localUID, now, wire.CompanionNoticesV1DeviceMessages+1, grace)
	if err != nil {
		return nil, err
	}
	ids := []uuid.UUID{}
	messages, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (DeviceMessage, error) {
		var message DeviceMessage
		var id uuid.UUID
		if err := row.Scan(&id, &message.Title, &message.Body, &message.DeadlineText, &message.SentAt, &message.ExpiresAt, &message.Displayed, &message.Acknowledged); err != nil {
			return DeviceMessage{}, err
		}
		message.ID, message.SentAt, message.ExpiresAt = id.String(), message.SentAt.UTC(), message.ExpiresAt.UTC()
		ids = append(ids, id)
		return message, nil
	})
	if err != nil {
		return nil, err
	}
	if len(messages) > wire.CompanionNoticesV1DeviceMessages {
		messages, ids, out.MessagesTruncated = messages[:wire.CompanionNoticesV1DeviceMessages], ids[:wire.CompanionNoticesV1DeviceMessages], true
	}
	out.Messages = append(out.Messages, messages...)
	return ids, nil
}

// osUpdates reads the software update enforcements the device's MDM enrolment is
// held to, and keeps those it does not report as installed.
func osUpdates(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, out *PendingChanges) error {
	// The Mac's one verified correlation, as self-service delivery resolves it.
	rows, err := tx.Query(ctx, `SELECT enrolment.id FROM mdm_agent_device_correlations correlation
 JOIN mdm_enrolments enrolment ON enrolment.device_channel_id=correlation.device_channel_id
  AND enrolment.user_channel_id IS NULL AND enrolment.enabled AND NOT enrolment.checked_out
 WHERE correlation.agent_device_id=$1 AND correlation.status='verified'
  AND (SELECT count(*) FROM mdm_agent_device_correlations other WHERE other.agent_device_id=$1 AND other.status IN ('verified','high'))=1
 ORDER BY enrolment.id LIMIT 2`, deviceID)
	if err != nil {
		return err
	}
	enrolments, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	if len(enrolments) != 1 {
		out.OSUpdateState = OSUpdatesNotEnrolled
		return nil
	}
	state, err := updateenforcement.Read(ctx, tx, enrolments)
	if errors.Is(err, updateenforcement.ErrContinuityUnreadable) {
		out.OSUpdateState = OSUpdatesUnknown
		return nil
	}
	if err != nil {
		return err
	}
	// The inventory scalar can outlive authentication. Only current-generation
	// reports can show completion; without a reported version the update stays pending.
	version, build, err := reportedOS(ctx, tx, enrolments[0])
	if err != nil {
		return err
	}
	payloads := make([]json.RawMessage, len(state.Policies))
	for i, policy := range state.Policies {
		payloads[i] = policy.Payload
	}
	out.OSUpdateState, out.OSUpdates = pendingUpdates(payloads, version, build)
	return nil
}

// reportedOS is the OS version and build of the enrolment's status reports since
// it last authenticated; either is empty when it reported none.
func reportedOS(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (version, build string, err error) {
	rows, err := tx.Query(ctx, `SELECT fact.path,fact.value FROM mdm_declaration_status_facts fact
 WHERE fact.enrolment_id=$1 AND fact.path IN ('device.operating-system.version','device.operating-system.build-version')
 AND `+statusfacts.CurrentGenerationFactPredicate("fact"), enrolment)
	if err != nil {
		return "", "", err
	}
	defer rows.Close()
	for rows.Next() {
		var path string
		var raw []byte
		if err := rows.Scan(&path, &raw); err != nil {
			return "", "", err
		}
		var value string
		if json.Unmarshal(raw, &value) != nil {
			continue
		}
		if path == "device.operating-system.version" {
			version = value
		} else {
			build = value
		}
	}
	return version, build, rows.Err()
}

// pendingUpdates keeps each enforcement the reported OS does not satisfy, soonest
// deadline first and once per target. An enforcement that cannot be read makes
// the list unknown, never shorter in silence.
func pendingUpdates(payloads []json.RawMessage, version, build string) (string, []OSUpdate) {
	state, updates := OSUpdatesKnown, []OSUpdate{}
	soonest := map[string]int{}
	for _, payload := range payloads {
		enforcement, err := updateenforcement.Parse(payload)
		if err != nil {
			state = OSUpdatesUnknown
			continue
		}
		if satisfied(enforcement, version, build) {
			continue
		}
		key, _ := updateenforcement.TargetKey(payload)
		update := OSUpdate{TargetOSVersion: enforcement.TargetOSVersion, TargetBuildVersion: enforcement.TargetBuildVersion, DeadlineLocal: enforcement.TargetLocalDateTime}
		if at, ok := soonest[key]; ok {
			if update.DeadlineLocal < updates[at].DeadlineLocal {
				updates[at] = update
			}
			continue
		}
		soonest[key] = len(updates)
		updates = append(updates, update)
	}
	slices.SortStableFunc(updates, func(a, b OSUpdate) int {
		return cmp.Or(cmp.Compare(a.DeadlineLocal, b.DeadlineLocal), cmp.Compare(a.TargetOSVersion, b.TargetOSVersion))
	})
	return state, updates
}

// satisfied reports whether the device is at or past the enforced target. Builds
// of one version have no order to compare, so an enforced build is satisfied only
// by that build or a later version.
func satisfied(enforcement updateenforcement.Enforcement, version, build string) bool {
	order, err := updateenforcement.CompareVersions(version, enforcement.TargetOSVersion)
	if err != nil || order < 0 {
		return false
	}
	return order > 0 || enforcement.TargetBuildVersion == nil || *enforcement.TargetBuildVersion == build
}

// operations reads the Homebrew operations the device has yet to finish: those
// queued for it and those whose schedule names it. A campaign stage that has not
// been promoted has no operation yet, so it is not shown.
func operations(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, now time.Time, out *PendingChanges) error {
	rows, err := tx.Query(ctx, `SELECT pending.id,pending.command_kind,pending.package_kind,pending.package_identity,pending.state,pending.not_before,pending.expires_at FROM (
  SELECT operation.id,operation.command_kind,operation.package_kind,operation.package_identity,
   CASE target.state WHEN 'running' THEN 'running' ELSE 'queued' END AS state,NULL::timestamptz AS not_before,operation.expires_at,operation.created_at
  FROM operation_targets target JOIN operations operation ON operation.id=target.operation_id
  WHERE target.endpoint_id=$1 AND (target.state='running' OR target.state IN ('queued','offered','acknowledged') AND operation.expires_at>$2)
  UNION ALL
  SELECT schedule.id,schedule.command_kind,schedule.package_kind,schedule.package_identity,'scheduled',schedule.not_before,schedule.not_after,schedule.created_at
  FROM operation_schedule_targets target JOIN operation_schedules schedule ON schedule.id=target.schedule_id
  WHERE target.endpoint_id=$1 AND schedule.state='pending' AND schedule.not_after>$2) pending
 ORDER BY CASE pending.state WHEN 'running' THEN 0 WHEN 'queued' THEN 1 ELSE 2 END,COALESCE(pending.not_before,pending.created_at),pending.id LIMIT $3`, deviceID, now, wire.CompanionNoticesV1DeviceChanges+1)
	if err != nil {
		return err
	}
	operations, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Operation, error) {
		var operation Operation
		var id uuid.UUID
		var command string
		if err := row.Scan(&id, &command, &operation.PackageKind, &operation.PackageIdentity, &operation.State, &operation.NotBefore, &operation.ExpiresAt); err != nil {
			return Operation{}, err
		}
		action, ok := operationActions[command]
		if !ok {
			return Operation{}, errors.New("unknown Homebrew operation kind")
		}
		operation.ID, operation.Action = id.String(), action
		operation.NotBefore, operation.ExpiresAt = utc(operation.NotBefore), operation.ExpiresAt.UTC()
		return operation, nil
	})
	if err != nil {
		return err
	}
	if len(operations) > wire.CompanionNoticesV1DeviceChanges {
		operations, out.OperationsTruncated = operations[:wire.CompanionNoticesV1DeviceChanges], true
	}
	out.Operations = append(out.Operations, operations...)
	return nil
}

// operationActions are the closed Homebrew operation kinds, in the words the
// companion shows.
var operationActions = map[string]string{
	"homebrew-install":   "install",
	"homebrew-upgrade":   "upgrade",
	"homebrew-uninstall": "uninstall",
}

// Report records that a local user of the device behind the session was shown a
// message or acknowledged it. The first report of each stands; a repeat returns
// it. An ordinary notice still takes late reports; a grace notice requires its
// episode and authority to remain live.
func (s *Service) Report(ctx context.Context, token endpoint.SessionTokenDigest, input ReceiptInput) ([]byte, error) {
	if len(token) == 0 || !validLocalUID(input.LocalUID) || !canonicalid.Valid(input.MessageID) || input.Event != EventDisplayed && input.Event != EventAcknowledged {
		return nil, ErrInvalid
	}
	id := uuid.MustParse(input.MessageID)
	var raw []byte
	err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		// The session lock holds the device row, so one device's reports are serial.
		// Check a grace receipt under the same snapshot as delivery.
		deviceID, now, err := resolveDevice(ctx, tx, token)
		if err != nil {
			return err
		}
		var scoped bool
		err = tx.QueryRow(ctx, `SELECT message.author_kind='posture-grace' AND recipient.grace_episode_id IS NOT NULL
 FROM device_message_recipients recipient JOIN device_messages message ON message.id=recipient.message_id
 WHERE recipient.message_id=$1 AND recipient.device_id=$2 AND recipient.delivered_at IS NOT NULL
   AND (message.author_kind='posture-grace')=(recipient.grace_episode_id IS NOT NULL)`, id, deviceID).Scan(&scoped)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if scoped {
			if current, err := s.activeGraceNotices(ctx, tx, deviceID, now, &id); err != nil {
				return err
			} else if len(current) == 0 {
				return ErrNotFound
			}
		}
		var others int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_message_receipts WHERE message_id=$1 AND device_id=$2 AND local_uid<>$3`, id, deviceID, input.LocalUID).Scan(&others); err != nil {
			return err
		}
		if others >= wire.CompanionNoticesV1LocalUsersPerDevice {
			return ErrQuota
		}
		var acknowledged *time.Time
		if input.Event == EventAcknowledged {
			acknowledged = &now
		}
		out := Receipt{MessageID: input.MessageID}
		// GREATEST ignores a NULL, so a repeated display must not reach it.
		if err := tx.QueryRow(ctx, `INSERT INTO device_message_receipts(message_id,device_id,local_uid,displayed_at,acknowledged_at) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT (message_id,device_id,local_uid) DO UPDATE SET acknowledged_at=CASE
  WHEN device_message_receipts.acknowledged_at IS NOT NULL OR EXCLUDED.acknowledged_at IS NULL THEN device_message_receipts.acknowledged_at
  ELSE GREATEST(EXCLUDED.acknowledged_at,device_message_receipts.displayed_at) END
 RETURNING displayed_at,acknowledged_at`, id, deviceID, input.LocalUID, now, acknowledged).Scan(&out.DisplayedAt, &out.AcknowledgedAt); err != nil {
			return err
		}
		out.DisplayedAt, out.AcknowledgedAt = out.DisplayedAt.UTC(), utc(out.AcknowledgedAt)
		raw, err = encodeReceiptSuccess(out)
		return err
	})
	if err != nil {
		return nil, classify(err)
	}
	return raw, nil
}

func resolveDevice(ctx context.Context, tx pgx.Tx, token endpoint.SessionTokenDigest) (uuid.UUID, time.Time, error) {
	session, err := device.ResolveActiveSession(ctx, tx, token)
	if errors.Is(err, device.ErrSessionRetriable) {
		return uuid.Nil, time.Time{}, ErrRetry
	}
	if err != nil || !canonicalid.Valid(session.DeviceID) {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	// A local-macos-user packet does not establish the platform. Check the
	// endpoint already locked by session resolution before any notice access.
	id := uuid.MustParse(session.DeviceID)
	var mac bool
	if err := tx.QueryRow(ctx, `SELECT platform IS NOT DISTINCT FROM 'macos' FROM managed_endpoints WHERE id=$1`, id).Scan(&mac); err != nil {
		return uuid.Nil, time.Time{}, err
	}
	if !mac {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	return id, now, err
}
