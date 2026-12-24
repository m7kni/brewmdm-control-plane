package command

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

// recordCommandOutcome records the notification event for one MDM command that
// has just become terminal on one enrolment, in the result transaction:
// mdm.command.completed when the device acknowledged it, mdm.command.failed
// when it answered Error or CommandFormatError, or refused an item of a Settings
// command it acknowledged. The queue entry is the source
// record, so each command on each enrolment yields at most one event. The
// subject is the command, by its CommandUUID, and the enrolment it ran on is
// related; a CommandUUID that is not a UUID leaves the enrolment as the
// subject. Nothing is written when no sink subscribes to the event. The outbox
// consumer admits the event and fans it out: the result transaction stays open
// through the observers and the next command's selection, and must not hold a
// lock another device's result needs.
func recordCommandOutcome(ctx context.Context, tx pgx.Tx, queueID, enrolmentID uuid.UUID, commandUUID, status string) error {
	event := notification.MDMCommandFailed
	if status == "Acknowledged" {
		event = notification.MDMCommandCompleted
	}
	enrolment := &notification.Ref{Kind: notification.SubjectEnrolment, ID: enrolmentID.String()}
	subject, related := enrolment, (*notification.Ref)(nil)
	if command, err := canonicalid.Read(commandUUID); err == nil {
		subject, related = &notification.Ref{Kind: notification.SubjectOperation, ID: command.String()}, enrolment
	}
	return notification.RecordSubjectInTx(ctx, tx, event, queueID.String(), subject, related)
}

func recordCatalogueDeliveryFailureByQueueID(ctx context.Context, tx pgx.Tx, queueID uuid.UUID) error {
	if queueID == uuid.Nil {
		return nil
	}
	var deliveryID, enrolmentID uuid.UUID
	err := tx.QueryRow(ctx, `
		SELECT d.id, d.enrolment_id
		FROM mdm_enrolment_queue q
		JOIN mdm_commands c ON c.id = q.command_id
		JOIN mdm_enterprise_application_deliveries d ON d.command_uuid = c.command_uuid AND d.enrolment_id = q.enrolment_id
		JOIN mdm_package_catalogue_delivery_attempts a ON a.delivery_id = d.id
		WHERE q.id = $1
		LIMIT 1`, queueID).Scan(&deliveryID, &enrolmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return notification.RecordSubjectInTx(ctx, tx, notification.CatalogueDeliveryFailed, deliveryID.String(), &notification.Ref{Kind: notification.SubjectEnrolment, ID: enrolmentID.String()}, nil)
}

func recordCatalogueDeliveryFailureByDeliveryID(ctx context.Context, tx pgx.Tx, deliveryID uuid.UUID) error {
	if deliveryID == uuid.Nil {
		return nil
	}
	var enrolmentID uuid.UUID
	err := tx.QueryRow(ctx, `
		SELECT d.enrolment_id
		FROM mdm_enterprise_application_deliveries d
		JOIN mdm_package_catalogue_delivery_attempts a ON a.delivery_id = d.id
		WHERE d.id = $1
		LIMIT 1`, deliveryID).Scan(&enrolmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return notification.RecordSubjectInTx(ctx, tx, notification.CatalogueDeliveryFailed, deliveryID.String(), &notification.Ref{Kind: notification.SubjectEnrolment, ID: enrolmentID.String()}, nil)
}
