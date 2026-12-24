package notification

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Dispatcher reconstructs a safe notification projection from durable IDs.
// Sink values remain sealed until the one outbound request that consumes them.
type Dispatcher struct {
	pool         *pgxpool.Pool
	cipher       endpointsecret.Cipher
	limits       WebhookLimits
	sender       webhookDelivery
	emailSender  email.Sender
	emailFrom    email.Address
	publicOrigin string
}

type webhookDelivery interface {
	Send(context.Context, Webhook, []byte) error
}

func NewDispatcher(pool *pgxpool.Pool, cipher endpointsecret.Cipher, limits WebhookLimits, emailSender email.Sender, emailFrom email.Address, publicOrigin string) (*Dispatcher, error) {
	if pool == nil || cipher == nil || limits.MaximumBodyBytes < 1 || limits.Timeout <= 0 || emailSender == nil || publicOrigin == "" {
		return nil, ErrUnavailable
	}
	return &Dispatcher{pool: pool, cipher: cipher, limits: limits, emailSender: emailSender, emailFrom: emailFrom, publicOrigin: publicOrigin}, nil
}

func (dispatcher *Dispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	if dispatcher == nil || ctx == nil {
		return ErrInvalid
	}
	if delivery.Topic == outbox.TopicNotificationFanOutRequested {
		return dispatcher.fanOut(ctx, delivery)
	}
	if delivery.Topic != outbox.TopicNotificationDeliveryRequested {
		return ErrInvalid
	}
	subscriptionID, err := canonicalid.Read(delivery.NotificationSubscriptionID)
	if err != nil {
		return ErrInvalid
	}
	recordID, err := canonicalid.Read(delivery.NotificationEventRecordID)
	if err != nil {
		return ErrInvalid
	}
	// The receipt commits before the outbox acknowledgement. A new lease
	// after a restart must honour both a successful send and a paused drop,
	// even when the sink has since resumed.
	if delivery.Attempts > 1 {
		var settled bool
		err := dispatcher.pool.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2 AND delivered_at IS NOT NULL
) OR EXISTS (
 SELECT 1 FROM notification_subscriptions s JOIN notification_paused_drops d ON d.sink_id=s.sink_id
 WHERE s.id=$1 AND d.event_record_id=$2
)`, subscriptionID, recordID).Scan(&settled)
		if err != nil {
			return ErrUnavailable
		}
		if settled {
			return nil
		}
	}
	err = dispatcher.dispatch(ctx, delivery, subscriptionID, recordID)
	if errors.Is(err, errSinkPaused) {
		// The sink is paused, so this event is dropped on purpose. Once the
		// drop receipt is written the delivery is finished: it must not be
		// retried, or it could be sent after a resume. Only a failure to write
		// the receipt stays retryable.
		stampCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if dropErr := recordPausedDrop(stampCtx, dispatcher.pool, subscriptionID, recordID); dropErr != nil {
			return errors.Join(err, dropErr)
		}
		return nil
	}
	if err != nil {
		dispatcher.markFailed(ctx, subscriptionID, recordID)
		// Only a delivery that has used its last attempt counts as a failed
		// delivery; a retry that may still succeed does not.
		limits, limitsErr := outbox.NotificationLimitsV1()
		if limitsErr != nil {
			return errors.Join(err, limitsErr)
		}
		if delivery.Attempts >= limits.MaximumAttempts {
			return errors.Join(err, dispatcher.recordFailedDelivery(ctx, subscriptionID, limits))
		}
	}
	return err
}

// fanOut publishes one recorded event to its subscriptions in a transaction
// that does nothing else. Publishing coalesces on the record and subscription,
// so a repeated or concurrent fan-out admits and queues nothing twice.
func (dispatcher *Dispatcher) fanOut(ctx context.Context, delivery outbox.Delivery) error {
	recordID, err := canonicalid.Read(delivery.NotificationEventRecordID)
	if err != nil {
		return ErrInvalid
	}
	return store.WithTx(ctx, dispatcher.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		record, err := loadEventRecord(ctx, tx, recordID)
		if err != nil {
			return err
		}
		return (&Service{}).PublishInTx(ctx, tx, record.EventType, record.ID)
	})
}

func (dispatcher *Dispatcher) markFailed(ctx context.Context, subscriptionID, recordID uuid.UUID) {
	stampCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, _ = dispatcher.pool.Exec(stampCtx, `UPDATE notification_deliveries SET failed_at=clock_timestamp() WHERE subscription_id=$1 AND event_record_id=$2 AND delivered_at IS NULL`, subscriptionID, recordID)
}

func (dispatcher *Dispatcher) dispatch(ctx context.Context, delivery outbox.Delivery, subscriptionID, recordID uuid.UUID) error {
	var kind, destinationSource, eventType, host string
	var paused bool
	var urlRevision, keyRevision uuid.UUID
	var sealedURL, sealedKey, sealedRecipient endpointsecret.SealedValue
	err := store.WithTx(ctx, dispatcher.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var keyRevisionNullable *uuid.UUID
		var keyGeneration *int32
		var keyAAD *int16
		var keyNonce, keyCiphertext, keyTag []byte
		var recipientRevision *uuid.UUID
		var recipientGeneration *int32
		var recipientAAD *int16
		var recipientNonce, recipientCiphertext, recipientTag []byte
		if err := tx.QueryRow(ctx, `SELECT sink.kind, sink.destination_source, subscription.event_type, COALESCE(sink.host,''), sink.paused_at IS NOT NULL,
			COALESCE(sink.endpoint_url_revision_id,'00000000-0000-0000-0000-000000000000'),COALESCE(sink.endpoint_url_dek_generation,0),COALESCE(sink.endpoint_url_aad_version,0),COALESCE(sink.endpoint_url_nonce,''::bytea),COALESCE(sink.endpoint_url_ciphertext,''::bytea),COALESCE(sink.endpoint_url_tag,''::bytea),
			sink.signing_key_revision_id,sink.signing_key_dek_generation,sink.signing_key_aad_version,sink.signing_key_nonce,sink.signing_key_ciphertext,sink.signing_key_tag,
			sink.email_recipient_revision_id,sink.email_recipient_dek_generation,sink.email_recipient_aad_version,sink.email_recipient_nonce,sink.email_recipient_ciphertext,sink.email_recipient_tag
			FROM notification_subscriptions subscription JOIN notification_sinks sink ON sink.id=subscription.sink_id WHERE subscription.id=$1`, subscriptionID).Scan(
			&kind, &destinationSource, &eventType, &host, &paused, &urlRevision, &sealedURL.DEKGeneration, &sealedURL.AADVersion, &sealedURL.Nonce, &sealedURL.Ciphertext, &sealedURL.Tag,
			&keyRevisionNullable, &keyGeneration, &keyAAD, &keyNonce, &keyCiphertext, &keyTag, &recipientRevision, &recipientGeneration, &recipientAAD, &recipientNonce, &recipientCiphertext, &recipientTag); err != nil {
			return err
		}
		if recipientRevision != nil && recipientGeneration != nil && recipientAAD != nil {
			if *recipientGeneration < 1 || *recipientAAD < 1 {
				return ErrUnavailable
			}
			sealedRecipient = endpointsecret.SealedValue{DEKGeneration: uint32(*recipientGeneration), AADVersion: uint16(*recipientAAD), Nonce: recipientNonce, Ciphertext: recipientCiphertext, Tag: recipientTag} // #nosec G115 -- positive schema-bounded custody versions checked above.
			urlRevision = *recipientRevision
		}
		if keyRevisionNullable != nil && keyGeneration != nil && keyAAD != nil {
			if *keyGeneration < 1 || *keyAAD < 1 {
				return ErrUnavailable
			}
			keyRevision = *keyRevisionNullable
			sealedKey = endpointsecret.SealedValue{DEKGeneration: uint32(*keyGeneration), AADVersion: uint16(*keyAAD), Nonce: keyNonce, Ciphertext: keyCiphertext, Tag: keyTag} // #nosec G115 -- positive schema-bounded custody versions checked above.
		}
		return nil
	})
	if err != nil || !KnownEvent(EventType(eventType)) || !knownSinkKind(kind) || destinationSource != "sealed" {
		return ErrUnavailable
	}
	if paused {
		return errSinkPaused
	}
	if kind == "email" {
		return dispatcher.sendEmail(ctx, delivery, recordID, eventType, urlRevision, sealedRecipient)
	}
	endpoint, err := dispatcher.cipher.Open(ctx, urlRevision.String(), sealedURL)
	if err != nil {
		return ErrUnavailable
	}
	defer clear(endpoint)
	var key []byte
	if kind == "webhook" {
		key, err = dispatcher.cipher.Open(ctx, keyRevision.String(), sealedKey)
		if err != nil {
			return ErrUnavailable
		}
		defer clear(key)
	}
	body, err := dispatcher.deliveryPayload(ctx, kind, eventType, recordID)
	if err != nil {
		return ErrUnavailable
	}
	sender := dispatcher.sender
	if sender == nil {
		sender, err = NewWebhookSender(dispatcher.limits, []string{host}, nil, nil)
		if err != nil {
			return ErrUnavailable
		}
	}
	if err := sender.Send(ctx, Webhook{URL: string(endpoint), Key: key, AllowQuery: kind == "teams"}, body); err != nil {
		return err
	}
	return dispatcher.markDelivered(ctx, delivery, recordID)
}

// deliveryPayload builds the body for a sink kind. The signed webhook body is
// the version 2 document and reads the event record; an event published
// without a record falls back to the delivery's creation time and no subject.
func (dispatcher *Dispatcher) deliveryPayload(ctx context.Context, kind, eventType string, recordID uuid.UUID) ([]byte, error) {
	var facts []emailtmpl.Fact
	switch EventType(eventType) {
	case CatalogueRequestAwaitingApproval, CatalogueDeliveryFailed, CatalogueRetryExhausted, MigrationWaveDevicesFailed, MigrationWaveFinished:
		details, err := dispatcher.notificationSourceDetails(ctx, EventType(eventType), recordID)
		if err != nil {
			return nil, err
		}
		facts = details.Facts
	}
	if kind != "webhook" {
		return notificationPayloadWithFacts(kind, eventType, recordID.String(), dispatcher.publicOrigin, facts)
	}
	var occurredAt time.Time
	var record *EventRecordView
	loaded, err := loadEventRecord(ctx, dispatcher.pool, recordID)
	switch {
	case err == nil:
		record = &loaded
	case errors.Is(err, ErrInvalid):
		if err := dispatcher.pool.QueryRow(ctx, `SELECT COALESCE(MIN(created_at),clock_timestamp()) FROM notification_deliveries WHERE event_record_id=$1`, recordID).Scan(&occurredAt); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	return webhookPayload(eventType, recordID.String(), dispatcher.publicOrigin, record, occurredAt, facts...)
}

func (dispatcher *Dispatcher) sendEmail(ctx context.Context, delivery outbox.Delivery, recordID uuid.UUID, eventType string, revision uuid.UUID, sealed endpointsecret.SealedValue) error {
	recipient, err := dispatcher.cipher.Open(ctx, revision.String(), sealed)
	if err != nil {
		return ErrUnavailable
	}
	defer clear(recipient)
	to, err := openEmailRecipients(recipient)
	if err != nil {
		return ErrUnavailable
	}
	return dispatcher.sendEmailTo(ctx, delivery, recordID, eventType, to)
}

func (dispatcher *Dispatcher) sendEmailTo(ctx context.Context, delivery outbox.Delivery, recordID uuid.UUID, eventType string, to []string) error {
	subscriptionID, err := canonicalid.Read(delivery.NotificationSubscriptionID)
	if err != nil {
		return ErrInvalid
	}
	presentation, data, err := dispatcher.subscriptionMessageData(ctx, EventType(eventType), recordID, subscriptionID)
	if err != nil {
		return ErrUnavailable
	}
	htmlBody, textBody, err := emailtmpl.Render(presentation.Template, data)
	if err != nil {
		return ErrUnavailable
	}
	message := email.Message{To: to, From: dispatcher.emailFrom, Subject: presentation.Subject, Text: textBody, HTML: htmlBody}
	receipt, err := dispatcher.emailSender.Send(ctx, message)
	if err != nil {
		return err
	}
	for _, recipient := range to {
		if !receipt.Accepted(recipient) {
			return email.ErrUnavailable
		}
	}
	return dispatcher.markDelivered(ctx, delivery, recordID)
}

func (dispatcher *Dispatcher) markDelivered(ctx context.Context, delivery outbox.Delivery, recordID uuid.UUID) error {
	subscriptionID, err := canonicalid.Read(delivery.NotificationSubscriptionID)
	if err != nil {
		return ErrInvalid
	}
	// The sink has already accepted the message. Give the receipt the
	// same bounded opportunity to commit as a paused drop, even on shutdown.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return store.WithTx(ctx, dispatcher.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE notification_deliveries SET delivered_at=$3,failed_at=NULL WHERE subscription_id=$1 AND event_record_id=$2 AND delivered_at IS NULL`, subscriptionID, recordID, now); err != nil {
			return err
		}
		return recordSinkSuccess(ctx, tx, subscriptionID)
	})
}

func notificationPayload(kind, eventType, recordID, publicOrigin string) ([]byte, error) {
	return notificationPayloadWithFacts(kind, eventType, recordID, publicOrigin, nil)
}

func notificationPayloadWithFacts(kind, eventType, recordID, publicOrigin string, extra []emailtmpl.Fact) ([]byte, error) {
	var payload map[string]any
	if kind == "webhook" {
		return webhookPayload(eventType, recordID, publicOrigin, nil, time.Now())
	}
	link := consoleLink(publicOrigin, routeNotifications) + "?recordId=" + url.QueryEscape(recordID)
	switch kind {
	case "teams":
		payload = teamsPayload(eventType, recordID, link, extra)
	case "slack":
		text := "BrewMDM notification: " + eventType + "\nRecord: " + recordID
		for _, fact := range extra {
			text += "\n" + fact.Label + ": " + fact.Value
		}
		text += "\nView: " + link
		payload = map[string]any{"text": text}
	}
	return json.Marshal(payload)
}

// knownSinkKind is the closed set of sink kinds the egress boundary accepts.
func knownSinkKind(kind string) bool {
	return kind == "email" || kind == "slack" || kind == "webhook" || kind == "teams"
}

// teamsPayload is the message envelope a Microsoft Teams Workflows webhook
// ("When a Teams webhook request is received") accepts: one Adaptive Card
// attachment. The card carries the event type, the record identity and a
// console link, and never a secret value.
func teamsPayload(eventType, recordID, link string, extra []emailtmpl.Fact) map[string]any {
	facts := []any{
		map[string]any{"title": "Event", "value": eventType},
		map[string]any{"title": "Record", "value": recordID},
	}
	for _, fact := range extra {
		facts = append(facts, map[string]any{"title": fact.Label, "value": fact.Value})
	}
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.4",
				"body": []any{
					map[string]any{"type": "TextBlock", "text": "BrewMDM notification", "weight": "Bolder", "size": "Medium", "wrap": true},
					map[string]any{"type": "FactSet", "facts": facts},
				},
				"actions": []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in BrewMDM", "url": link}},
			},
		}},
	}
}

var _ outbox.Dispatcher = (*Dispatcher)(nil)
