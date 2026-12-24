package appinstall

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applist"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
)

// Deliveries is one enrolment's enterprise package deliveries, newest first.
// Truncated says older deliveries exist beyond the published pageItems bound.
type Deliveries struct {
	EnrolmentID string           `json:"enrolmentId"`
	Items       []DeliveryStatus `json:"items"`
	Truncated   bool             `json:"truncated"`
}

// DeliveryStatus keeps the three facts of a delivery apart: the server queued
// the command, the Mac acknowledged it, and a fresh inventory answer after
// that acknowledgement verified the expected bundle and version. Only
// Verification.State "installed" means installed; an acknowledgement alone
// never does. The package download URL is not part of the status read.
type DeliveryStatus struct {
	ID                string          `json:"id"`
	Purpose           string          `json:"purpose"`
	BundleIdentifier  string          `json:"bundleIdentifier"`
	ExpectedVersion   string          `json:"expectedVersion"`
	PackageSHA256     string          `json:"packageSha256"`
	PackageSize       int64           `json:"packageSize"`
	RequestedByUserID *string         `json:"requestedByUserId"`
	Queued            QueuedFact      `json:"queued"`
	Acknowledgement   AcknowledgeFact `json:"acknowledgement"`
	Verification      VerifyFact      `json:"verification"`
}

// QueuedFact is the server's own record. Command is the queue entry's state:
// queued, sent, answered, failed, parked, cancelled, requester-ended or unknown once the entry is
// gone (a later MDM Authenticate clears it).
type QueuedFact struct {
	At      time.Time `json:"at"`
	Command string    `json:"command"`
	// LastDispatchedAt is the queue's latest server dispatch clock, not a
	// receipt. It is internal evidence and absent while the command is queued.
	LastDispatchedAt *time.Time `json:"-"`
}

// AcknowledgeFact is what the Mac answered to InstallEnterpriseApplication:
// awaiting (no answer yet, or NotNow), acknowledged, or refused (Error, or the
// command failed). DeviceStatus is the raw status the Mac last returned.
type AcknowledgeFact struct {
	State        string     `json:"state"`
	At           *time.Time `json:"at"`
	DeviceStatus *string    `json:"deviceStatus"`
}

// VerifyFact is the inventory verification after acknowledgement:
// not-started (no acknowledgement), checking, installed, or not-verified.
// ObservedVersion is what the latest fresh InstalledApplicationList answer
// reported for the bundle; ObservedAt set with no version means that answer
// did not report one.
type VerifyFact struct {
	State           string     `json:"state"`
	At              *time.Time `json:"at"`
	Deadline        *time.Time `json:"deadline"`
	Attempts        int        `json:"attempts"`
	ObservedVersion *string    `json:"observedVersion"`
	ObservedAt      *time.Time `json:"observedAt"`
}

var queueStates = map[string]string{"queued": "queued", "in_flight": "sent", "acknowledged": "answered", "failed": "failed", "parked": "parked", "cancelled": "cancelled", "requester-ended": "requester-ended"}
var verificationStates = map[string]string{"pending": "not-started", "acknowledged": "checking", "installed": "installed", "not-installed": "not-verified"}

// ReadDeliveries needs fleet.read on a browser session or an admitted agent
// grant, checked in the repeatable-read snapshot that serves the read. An
// unknown enrolment is ErrNotFound.
func (service *Service) ReadDeliveries(ctx context.Context, session auth.Session, enrolment uuid.UUID) (Deliveries, error) {
	if service == nil || service.pool == nil || enrolment == uuid.Nil {
		return Deliveries{}, ErrInvalidDelivery
	}
	who := requesterOf(session)
	if who.user == nil || (session.AgentGrant == nil && (who.session == nil || session.Scope != authz.GeneralSession)) {
		return Deliveries{}, ErrForbidden
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return Deliveries{}, err
	}
	out := Deliveries{EnrolmentID: enrolment.String(), Items: []DeliveryStatus{}}
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1)`, enrolment).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		items, err := readDeliveryStatuses(ctx, tx, `d.enrolment_id=$1 ORDER BY d.requested_at DESC, d.id DESC LIMIT $2`, enrolment, limits.PageItems+1)
		if err != nil {
			return err
		}
		out.Items = append(out.Items, items...)
		return nil
	})
	if err != nil {
		return Deliveries{}, err
	}
	if uint64(len(out.Items)) > limits.PageItems {
		out.Items, out.Truncated = out.Items[:limits.PageItems], true
	}
	return out, nil
}

// readDeliveryStatuses reads deliveries matching where (a predicate over d,
// with its ORDER BY and LIMIT) with the one status mapping every delivery read
// shares: queued, acknowledged and verified stay separate facts. Files-only
// definition attempts have no app status and are not projected here.
func readDeliveryStatuses(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]DeliveryStatus, error) {
	rows, err := tx.Query(ctx, `SELECT d.id, EXISTS(SELECT 1 FROM mdm_agent_package_deliveries a WHERE a.enterprise_delivery_id=d.id),
 d.bundle_identifier, d.expected_version, d.package_sha256, d.package_size, d.requested_by_user_id, d.requested_at,
 coalesce(q.closed_reason,q.state), q.sent_at, result.status, d.acknowledged_at, d.verification_state, d.verified_at, d.verification_deadline, d.verification_attempts,
 d.observed_version, d.observed_at
 FROM mdm_enterprise_application_deliveries d
 LEFT JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 LEFT JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 LEFT JOIN mdm_command_results result ON result.queue_id=q.id AND result.command_id=q.command_id AND result.enrolment_id=q.enrolment_id
 WHERE d.definition_delivery_id IS NULL AND `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []DeliveryStatus{}
	for rows.Next() {
		var (
			id                                           uuid.UUID
			agent                                        bool
			item                                         DeliveryStatus
			digest                                       []byte
			user                                         pgtype.UUID
			queue, status, observed                      pgtype.Text
			sent, acknowledged, verified, deadline, seen pgtype.Timestamptz
			state                                        string
		)
		if err := rows.Scan(&id, &agent, &item.BundleIdentifier, &item.ExpectedVersion, &digest, &item.PackageSize, &user, &item.Queued.At,
			&queue, &sent, &status, &acknowledged, &state, &verified, &deadline, &item.Verification.Attempts, &observed, &seen); err != nil {
			return nil, err
		}
		item.ID, item.PackageSHA256, item.Purpose = id.String(), hex.EncodeToString(digest), "application"
		if agent {
			item.Purpose = "agent"
		}
		if user.Valid {
			value := uuid.UUID(user.Bytes).String()
			item.RequestedByUserID = &value
		}
		item.Queued.At = item.Queued.At.UTC()
		item.Queued.Command = "unknown"
		if mapped, ok := queueStates[queue.String]; queue.Valid && ok {
			item.Queued.Command = mapped
			if mapped != "queued" {
				item.Queued.LastDispatchedAt = timeOrNil(sent)
			}
		}
		item.Acknowledgement = acknowledgement(acknowledged, status, item.Queued.Command)
		mapped, ok := verificationStates[state]
		if !ok {
			return nil, ErrInvalidDelivery
		}
		item.Verification.State = mapped
		item.Verification.At, item.Verification.Deadline, item.Verification.ObservedAt = timeOrNil(verified), timeOrNil(deadline), timeOrNil(seen)
		if observed.Valid {
			value := observed.String
			item.Verification.ObservedVersion = &value
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ReadDeliveryStatusesTx reads the named deliveries in the caller's
// transaction with the same status mapping as ReadDeliveries. The caller owns
// authority; this reads no package URL.
func ReadDeliveryStatusesTx(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]DeliveryStatus, error) {
	out := make(map[uuid.UUID]DeliveryStatus, len(ids))
	if tx == nil || len(ids) == 0 {
		return out, nil
	}
	items, err := readDeliveryStatuses(ctx, tx, `d.id = ANY($1::uuid[]) ORDER BY d.id`, ids)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		out[uuid.MustParse(item.ID)] = item
	}
	return out, nil
}

func acknowledgement(at pgtype.Timestamptz, status pgtype.Text, command string) AcknowledgeFact {
	fact := AcknowledgeFact{State: "awaiting"}
	if status.Valid {
		value := status.String
		fact.DeviceStatus = &value
	}
	switch {
	case at.Valid:
		fact.State, fact.At = "acknowledged", timeOrNil(at)
	case status.Valid && (status.String == "Error" || status.String == "CommandFormatError"), command == "failed":
		fact.State = "refused"
	}
	return fact
}

func timeOrNil(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	t := value.Time.UTC()
	return &t
}

// ObservedApplicationVersion reads what one InstalledApplicationList answer
// reports for bundle. An entry still installing, or with a malformed
// Installing value, is not an observation, as for installation itself. An entry
// carrying the expected version wins over any other entry for the bundle.
// listed is false when no settled entry names the bundle; ok is false when the
// answer is not a readable plist.
func ObservedApplicationVersion(raw []byte, bundle, expected string) (version string, listed, ok bool) {
	var root map[string]any
	if plist.Unmarshal(raw, &root) != nil {
		return "", false, false
	}
	items, _ := root["InstalledApplicationList"].([]any)
	for _, item := range applist.WithoutPlaceholders(items) {
		application, _ := item.(map[string]any)
		if identifier, _ := application["Identifier"].(string); identifier != bundle {
			continue
		}
		if !applist.Settled(application) {
			continue
		}
		short, _ := application["ShortVersion"].(string)
		full, _ := application["Version"].(string)
		if expected != "" && (short == expected || full == expected) {
			return expected, true, true
		}
		if !listed {
			listed, version = true, short
			if version == "" {
				version = full
			}
		}
	}
	return version, listed, true
}

// RecordVerificationObservation stores what a fresh verification answer
// reported for the delivery's bundle. It records evidence only: it never
// changes verification_state, and a delivery the Mac has not acknowledged
// records nothing.
func RecordVerificationObservation(ctx context.Context, tx pgx.Tx, delivery uuid.UUID, raw []byte, bundle, expected string, now time.Time) error {
	version, listed, ok := ObservedApplicationVersion(raw, bundle, expected)
	if !ok {
		return nil
	}
	var stored *string
	if listed && version != "" {
		if len(version) > 255 {
			version = strings.ToValidUTF8(version[:255], "")
		}
		if utf8.ValidString(version) && version != "" {
			stored = &version
		}
	}
	_, err := tx.Exec(ctx, `UPDATE mdm_enterprise_application_deliveries SET observed_at=$2, observed_version=$3 WHERE id=$1 AND acknowledged_at IS NOT NULL`, delivery, now, stored)
	return err
}
