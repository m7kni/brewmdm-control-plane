package notification

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/url"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const testEventType = "notification.test"

// TestSink performs one synchronous delivery through the shipping adapters so
// the console result describes the destination that was actually contacted.
func (dispatcher *Dispatcher) TestSink(ctx context.Context, sinkID uuid.UUID) error {
	if dispatcher == nil || ctx == nil || sinkID == uuid.Nil {
		return ErrInvalid
	}
	var kind, source, host string
	var urlRevision uuid.UUID
	var sealedURL, sealedKey, sealedRecipient endpointsecret.SealedValue
	var keyRevision, recipientRevision *uuid.UUID
	err := store.WithTx(ctx, dispatcher.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var keyGeneration *int32
		var keyAAD *int16
		var keyNonce, keyCiphertext, keyTag []byte
		var recipientGeneration *int32
		var recipientAAD *int16
		var recipientNonce, recipientCiphertext, recipientTag []byte
		if err := tx.QueryRow(ctx, `SELECT kind,destination_source,COALESCE(host,''),
			COALESCE(endpoint_url_revision_id,'00000000-0000-0000-0000-000000000000'),COALESCE(endpoint_url_dek_generation,0),COALESCE(endpoint_url_aad_version,0),COALESCE(endpoint_url_nonce,''::bytea),COALESCE(endpoint_url_ciphertext,''::bytea),COALESCE(endpoint_url_tag,''::bytea),
			signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,
			email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag
			FROM notification_sinks WHERE id=$1`, sinkID).Scan(
			&kind, &source, &host, &urlRevision, &sealedURL.DEKGeneration, &sealedURL.AADVersion, &sealedURL.Nonce, &sealedURL.Ciphertext, &sealedURL.Tag,
			&keyRevision, &keyGeneration, &keyAAD, &keyNonce, &keyCiphertext, &keyTag,
			&recipientRevision, &recipientGeneration, &recipientAAD, &recipientNonce, &recipientCiphertext, &recipientTag); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalid
			}
			return err
		}
		if keyRevision != nil && keyGeneration != nil && keyAAD != nil {
			if *keyGeneration < 1 || *keyAAD < 1 {
				return ErrUnavailable
			}
			sealedKey = endpointsecret.SealedValue{DEKGeneration: uint32(*keyGeneration), AADVersion: uint16(*keyAAD), Nonce: keyNonce, Ciphertext: keyCiphertext, Tag: keyTag} // #nosec G115 -- positive schema-bounded custody versions checked above.
		}
		if recipientRevision != nil && recipientGeneration != nil && recipientAAD != nil {
			if *recipientGeneration < 1 || *recipientAAD < 1 {
				return ErrUnavailable
			}
			sealedRecipient = endpointsecret.SealedValue{DEKGeneration: uint32(*recipientGeneration), AADVersion: uint16(*recipientAAD), Nonce: recipientNonce, Ciphertext: recipientCiphertext, Tag: recipientTag} // #nosec G115 -- positive schema-bounded custody versions checked above.
		}
		return nil
	})
	if err != nil {
		return err
	}
	if source != "sealed" {
		return ErrUnavailable
	}
	recordID := uuid.NewString()
	if kind == "email" {
		if recipientRevision == nil {
			return ErrUnavailable
		}
		recipient, err := dispatcher.cipher.Open(ctx, recipientRevision.String(), sealedRecipient)
		if err != nil {
			return ErrUnavailable
		}
		defer clear(recipient)
		to, err := openEmailRecipients(recipient)
		if err != nil {
			return ErrUnavailable
		}
		receipt, err := email.SendTest(ctx, dispatcher.emailSender, testEmailMessage(to, dispatcher.emailFrom, dispatcher.publicOrigin, recordID))
		if err != nil {
			return err
		}
		for _, address := range to {
			if !receipt.Accepted(address) {
				return email.ErrUnavailable
			}
		}
		return nil
	}
	endpoint, err := dispatcher.cipher.Open(ctx, urlRevision.String(), sealedURL)
	if err != nil {
		return ErrUnavailable
	}
	defer clear(endpoint)
	var key []byte
	if kind == "webhook" {
		if keyRevision == nil {
			return ErrUnavailable
		}
		key, err = dispatcher.cipher.Open(ctx, keyRevision.String(), sealedKey)
		if err != nil {
			return ErrUnavailable
		}
		defer clear(key)
	}
	body, err := notificationPayload(kind, testEventType, recordID, dispatcher.publicOrigin)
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
	return sender.Send(ctx, Webhook{URL: string(endpoint), Key: key, AllowQuery: kind == "teams"}, body)
}

func deliveryConsoleLink(publicOrigin, eventType, recordID string) string {
	// A test ID is generated for the message only, not stored as an event.
	if eventType == testEventType {
		return consoleLink(publicOrigin, routeNotifications) + "?testId=" + url.QueryEscape(recordID)
	}
	return recordConsoleLink(publicOrigin, recordID)
}

func testEmailMessage(to []string, from email.Address, publicOrigin, recordID string) email.Message {
	link := deliveryConsoleLink(publicOrigin, testEventType, recordID)
	text := fmt.Sprintf("BrewMDM test notification\nTest: %s\nView: %s", recordID, link)
	return email.Message{
		To: to, From: from, Subject: "BrewMDM test notification", Text: text,
		HTML: "<p><strong>BrewMDM test notification</strong></p><p>Test: " + html.EscapeString(recordID) + "</p><p><a href=\"" + html.EscapeString(link) + "\">View notification settings</a></p>",
	}
}

var _ SinkTester = (*Dispatcher)(nil)
