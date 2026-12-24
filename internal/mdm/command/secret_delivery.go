package command

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// SecretParkReason is the queue park_reason and alarm_kind for a queued command
// whose secret body could not be materialised at delivery. Such a command is
// never sent as its secret-free placeholder and never retried; the operator
// queues a new one.
const SecretParkReason = "secret-unavailable"

// ScopedServiceCertificateRemoval marks an existing RemoveProfile command
// whose group scope must still permit delivery at check-in.
const ScopedServiceCertificateRemoval = "BREWMDM-SEALED:RemoveProfile"

// ErrSecretUnavailable is a materialiser's permanent refusal: the secret the
// queued command needs is absent, stale or ineligible. Any other error is an
// infrastructure failure that rolls the delivery back for the device to retry.
var ErrSecretUnavailable = errors.New("queued command secret is unavailable")

// SecretDelivery identifies one selected queue entry whose body is built only
// at delivery time.
type SecretDelivery struct {
	profileSigner [32]byte
	EnrolmentID   uuid.UUID
	QueueID       uuid.UUID
	CommandID     uuid.UUID
	CommandUUID   string
	RequestType   string
}

// ProfileReturnSigner identifies the authenticated predecessor on profile offers.
func (d SecretDelivery) ProfileReturnSigner() []byte {
	if d.profileSigner == [32]byte{} {
		return nil
	}
	return d.profileSigner[:]
}

// SecretMaterialiser builds a secret-bearing command body inside the selecting
// transaction. The returned body goes only into the authenticated response; it
// is never stored, logged or returned through Reply.Command.
type SecretMaterialiser interface {
	Materialise(context.Context, pgx.Tx, SecretDelivery) ([]byte, error)
}

// SecretMaterialiserRoute sends each delivery to the materialiser that owns
// its request type, and every other request type to Default (the destructive
// materialiser, which owned every type before). A route with no materialiser
// for the request is unavailable and the entry parks.
type SecretMaterialiserRoute struct {
	Default   SecretMaterialiser
	ByRequest map[string]SecretMaterialiser
}

// Materialise implements SecretMaterialiser.
func (route SecretMaterialiserRoute) Materialise(ctx context.Context, tx pgx.Tx, delivery SecretDelivery) ([]byte, error) {
	materialiser, ok := route.ByRequest[delivery.RequestType]
	if !ok {
		materialiser = route.Default
	}
	if materialiser == nil {
		return nil, ErrSecretUnavailable
	}
	return materialiser.Materialise(ctx, tx, delivery)
}

// SecretResult is the authenticated answer to one secret-bearing command: the
// queue has locked the exact in-flight device-channel entry the signer may
// report for. Reply is the bounded, canonical in-memory reply; it is never
// logged, audited or persisted, and the queue clears it after the observer
// returns.
type SecretResult struct {
	DeviceChannelID string
	EnrolmentID     uuid.UUID
	QueueID         uuid.UUID
	CommandID       uuid.UUID
	CommandUUID     string
	RequestType     string
	Status          string
	Reply           []byte
	ReceivedAt      time.Time
}

// SecretResultObserver is implemented by a materialiser that owns custody
// state for the commands it builds. It runs inside the authenticated result
// transaction, before the queue entry leaves in_flight. NotNow is never
// observed: the entry is requeued and delivered again.
type SecretResultObserver interface {
	ObserveSecretResult(context.Context, pgx.Tx, SecretResult) error
}

// ObserveSecretResult routes a result to the request type's materialiser when
// it observes results; a result no materialiser observes changes nothing.
func (route SecretMaterialiserRoute) ObserveSecretResult(ctx context.Context, tx pgx.Tx, result SecretResult) error {
	materialiser, ok := route.ByRequest[result.RequestType]
	if !ok {
		materialiser = route.Default
	}
	if observer, ok := materialiser.(SecretResultObserver); ok {
		return observer.ObserveSecretResult(ctx, tx, result)
	}
	return nil
}

// observedSecretResult is the closed set of request types whose results a
// custody owner observes: the two Recovery Lock commands it builds, the two
// managed local administrator commands it builds, and the FileVault rotation,
// whose refusal or unconsumed acknowledgement settles its rotation row after
// ingestion has run.
func observedSecretResult(requestType string) bool {
	switch requestType {
	case "SetRecoveryLock", "VerifyRecoveryLock", "RotateFileVaultKey", "AccountConfiguration", "SetAutoAdminPassword":
		return true
	default:
		return false
	}
}

// WithSecretMaterialiser installs the delivery-time materialiser. Without one,
// every command that needs a secret is parked rather than sent.
func (queue *PostgresQueue) WithSecretMaterialiser(materialiser SecretMaterialiser) *PostgresQueue {
	queue.secrets = materialiser
	return queue
}

// maximumSecretParks bounds how many unmaterialisable commands one connect
// may park before it answers Idle.
const maximumSecretParks = 16

// needsSecret reports whether the selected command's queued payload is a
// secret-free placeholder: every ClearPasscode, and every DeviceLock except an
// iPhone or iPad one without a sealed body. A Mac Lock is always delivered
// from its sealed body (its PIN), so a Mac Lock, or a Lock on a device whose
// platform is unknown, with no sealed body is unmaterialisable and parks; it is
// never sent as its PIN-free placeholder. Closed lock/account commands also
// park; their placeholder must never reach a device. The existing secret-free
// Activation Lock fetch remains deliverable without a materialiser. A hosted
// catalogue InstallEnterpriseApplication needs its signed manifest URL.
func needsSecret(ctx context.Context, tx pgx.Tx, queueID pgtype.UUID, requestType string, rawPayload []byte) (bool, error) {
	switch requestType {
	case "ClearPasscode", "SetRecoveryLock", "VerifyRecoveryLock", "AccountConfiguration", "SetAutoAdminPassword":
		return true, nil
	case "RotateFileVaultKey":
		// Only the FileVault rotation producer stores this exact placeholder
		// (fragment 1089); its body, which carries the current recovery key,
		// exists only at delivery.
		var placeholder bool
		err := tx.QueryRow(ctx, `SELECT c.raw_payload=$2 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.id=$1`, queueID, sealedPlaceholder(requestType)).Scan(&placeholder)
		return placeholder, err
	case "InstallProfile":
		// The service-certificate and automatic agent rollout producers store
		// this exact placeholder (fragment 1081 refuses any other sealed
		// InstallProfile body); every
		// other InstallProfile carries its whole profile and needs no secret.
		var placeholder bool
		err := tx.QueryRow(ctx, `SELECT c.raw_payload=$2 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.id=$1`, queueID, sealedPlaceholder(requestType)).Scan(&placeholder)
		return placeholder, err
	case "RemoveProfile":
		return bytes.Equal(rawPayload, []byte(ScopedServiceCertificateRemoval)), nil
	case "InstallEnterpriseApplication":
		// The selected command already carries the stored body. Only the exact
		// hosted placeholder needs materialisation; vendor installs are unchanged.
		return bytes.Equal(rawPayload, sealedPlaceholder(requestType)), nil
	case "ActivationLockBypassCode":
		var placeholder bool
		err := tx.QueryRow(ctx, `SELECT c.raw_payload=$2 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.id=$1`, queueID, sealedPlaceholder(requestType)).Scan(&placeholder)
		return placeholder, err
	case "DeviceLock":
	default:
		return false, nil
	}
	var secret bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_sealed_command_bodies WHERE queue_id=$1)
 OR NOT EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_enrolments e ON e.id=q.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE q.id=$1 AND d.platform='ios')`, queueID).Scan(&secret)
	return secret, err
}

func parkSecretUnavailable(ctx context.Context, tx pgx.Tx, queueID pgtype.UUID, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_enrolment_queue SET state='parked',parked_at=$2,park_reason=$3,updated_at=$2 WHERE id=$1 AND state IN ('queued','in_flight')`, queueID, now, SecretParkReason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("secret-unavailable park did not apply")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_command_queue_alarms(queue_id,alarm_kind) VALUES($1,$2) ON CONFLICT (queue_id,alarm_kind) DO NOTHING`, queueID, SecretParkReason); err != nil {
		return err
	}
	return recordCatalogueDeliveryFailureByQueueID(ctx, tx, fromPGUUID(queueID))
}

// A sealed body is dropped by the mdm_sealed_command_bodies_drop_undeliverable
// trigger (fragment 000000001040) as soon as its entry leaves queued or
// in_flight: acknowledged, failed, cancelled or parked, including by expiry. NotNow
// requeues and keeps it; Authenticate deletes the entry and cascades.
