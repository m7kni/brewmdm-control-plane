package notification

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// SinkTester is the closed attachment point for notification delivery. A
// future MDM event producer subscribes through the same catalogue and sink
// contract; it does not acquire a second destination or egress path.
type SinkTester interface {
	TestSink(context.Context, uuid.UUID) error
}

type TestResult struct {
	Outcome  string    `json:"outcome"`
	TestedAt time.Time `json:"testedAt"`
}

func (s *Service) ListSinks(ctx context.Context, session auth.Session) ([]SinkView, error) {
	result := make([]SinkView, 0)
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := s.authorize(ctx, tx, session, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT sink.id,sink.kind,sink.destination_source,COALESCE(sink.host,''),sink.created_at,
			sink.email_recipient_revision_id,sink.email_recipient_dek_generation,sink.email_recipient_aad_version,
			sink.email_recipient_nonce,sink.email_recipient_ciphertext,sink.email_recipient_tag,
			MAX(delivery.delivered_at),MAX(delivery.failed_at),sink.paused_at,sink.consecutive_failures,
			(SELECT count(*) FROM notification_paused_drops drop WHERE drop.sink_id=sink.id AND sink.paused_at IS NOT NULL AND drop.dropped_at>=sink.paused_at)
			FROM notification_sinks sink
			LEFT JOIN notification_subscriptions subscription ON subscription.sink_id=sink.id
			LEFT JOIN notification_deliveries delivery ON delivery.subscription_id=subscription.id
			GROUP BY sink.id ORDER BY sink.created_at,sink.id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var view SinkView
			var id uuid.UUID
			var revision *uuid.UUID
			var generation *int32
			var aad *int16
			var nonce, ciphertext, tag []byte
			if err := rows.Scan(&id, &view.Kind, &view.DestinationSource, &view.Host, &view.CreatedAt,
				&revision, &generation, &aad, &nonce, &ciphertext, &tag, &view.LastSuccessAt, &view.LastFailureAt, &view.PausedAt, &view.ConsecutiveFailures, &view.DroppedWhilePaused); err != nil {
				return err
			}
			view.ID = id.String()
			view.Destination = view.Host
			if view.DestinationSource == "process-configuration" {
				view.Destination = "Re-enter destination"
			} else if view.Kind == "email" && revision != nil && generation != nil && aad != nil {
				if *generation < 1 || *aad < 1 {
					return ErrUnavailable
				}
				opened, err := s.cipher.Open(ctx, revision.String(), endpointsecret.SealedValue{
					DEKGeneration: uint32(*generation), AADVersion: uint16(*aad), Nonce: nonce, Ciphertext: ciphertext, Tag: tag, // #nosec G115 -- positive schema-bounded custody versions checked above.
				})
				if err != nil {
					return ErrUnavailable
				}
				recipients, recErr := openEmailRecipients(opened)
				clear(opened)
				if recErr != nil {
					return ErrUnavailable
				}
				view.Destination = maskRecipients(recipients)
			}
			result = append(result, view)
		}
		return rows.Err()
	})
	return result, err
}

func (s *Service) ListSubscriptions(ctx context.Context, session auth.Session) ([]SubscriptionView, error) {
	result := make([]SubscriptionView, 0)
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := s.authorize(ctx, tx, session, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT s.id,s.sink_id,s.event_type,s.group_scoped,
			COALESCE(array_agg(g.group_id::text ORDER BY g.group_id) FILTER (WHERE g.group_id IS NOT NULL),'{}'),
			s.created_at
			FROM notification_subscriptions s
			LEFT JOIN notification_subscription_groups g ON g.subscription_id=s.id
			GROUP BY s.id ORDER BY s.created_at,s.id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var view SubscriptionView
			var id, sinkID uuid.UUID
			var groupIDs []string
			if err := rows.Scan(&id, &sinkID, &view.EventType, &view.GroupScoped, &groupIDs, &view.CreatedAt); err != nil {
				return err
			}
			if !KnownEvent(view.EventType) {
				return ErrUnavailable
			}
			if groupIDs == nil {
				groupIDs = []string{}
			}
			view.ID, view.SinkID, view.GroupIDs = id.String(), sinkID.String(), groupIDs
			result = append(result, view)
		}
		return rows.Err()
	})
	return result, err
}

func (s *Service) UpdateSink(ctx context.Context, session auth.Session, sinkID string, in SinkInput) (SinkView, error) {
	id, err := canonicalid.Read(sinkID)
	if err != nil {
		return SinkView{}, ErrInvalid
	}
	material, err := s.prepareReplacement(ctx, in)
	if err != nil {
		return SinkView{}, err
	}
	defer material.clear()
	var view SinkView
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// A replacement URL or signing key is a secret write (#1550).
		if err := s.authorizeWrite(ctx, tx, session, material.urlRevision != nil || material.keyRevision != nil); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, _ := canonicalid.Read(session.UserID)
		if material.host != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, material.host, actor, now); err != nil {
				return err
			}
		}
		var createdAt time.Time
		err = tx.QueryRow(ctx, `UPDATE notification_sinks SET kind=$2,host=NULLIF($3,''),destination_source=$4,
			endpoint_url_revision_id=$5,endpoint_url_dek_generation=NULLIF($6,0),endpoint_url_aad_version=NULLIF($7,0),endpoint_url_nonce=NULLIF($8,''::bytea),endpoint_url_ciphertext=NULLIF($9,''::bytea),endpoint_url_tag=NULLIF($10,''::bytea),
			signing_key_revision_id=$11,signing_key_dek_generation=NULLIF($12,0),signing_key_aad_version=NULLIF($13,0),signing_key_nonce=NULLIF($14,''::bytea),signing_key_ciphertext=NULLIF($15,''::bytea),signing_key_tag=NULLIF($16,''::bytea),paused_at=NULL,consecutive_failures=0,failure_run_started_at=NULL,
			email_recipient_revision_id=$17,email_recipient_dek_generation=NULLIF($18,0),email_recipient_aad_version=NULLIF($19,0),email_recipient_nonce=NULLIF($20,''::bytea),email_recipient_ciphertext=NULLIF($21,''::bytea),email_recipient_tag=NULLIF($22,''::bytea)
			WHERE id=$1 RETURNING created_at`, id, in.Kind, material.host, material.source,
			material.urlRevision, material.url.DEKGeneration, material.url.AADVersion, material.url.Nonce, material.url.Ciphertext, material.url.Tag,
			material.keyRevision, material.key.DEKGeneration, material.key.AADVersion, material.key.Nonce, material.key.Ciphertext, material.key.Tag,
			material.recipientRevision, material.recipient.DEKGeneration, material.recipient.AADVersion, material.recipient.Nonce, material.recipient.Ciphertext, material.recipient.Tag).Scan(&createdAt)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalid
			}
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO notification_audit_events(action,actor_user_id,sink_id,occurred_at) VALUES('sink-updated',$1,$2,$3)`, actor, id, now); err != nil {
			return err
		}
		if err := linkAgentEffect(ctx, tx, nil, id); err != nil {
			return err
		}
		view = SinkView{ID: id.String(), Kind: in.Kind, DestinationSource: material.source, Destination: material.destination, Host: material.host, CreatedAt: createdAt}
		return nil
	})
	return view, err
}

func (s *Service) DeleteSink(ctx context.Context, session auth.Session, sinkID string) error {
	return s.deleteConfiguration(ctx, session, sinkID, true)
}

func (s *Service) DeleteSubscription(ctx context.Context, session auth.Session, subscriptionID string) error {
	return s.deleteConfiguration(ctx, session, subscriptionID, false)
}

func (s *Service) deleteConfiguration(ctx context.Context, session auth.Session, value string, sink bool) error {
	id, err := canonicalid.Read(value)
	if err != nil {
		return ErrInvalid
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.authorize(ctx, tx, session, true); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, _ := canonicalid.Read(session.UserID)
		table, action, targetColumn := "notification_subscriptions", "subscription-deleted", "subscription_id"
		if sink {
			if _, err := tx.Exec(ctx, `DELETE FROM outbox_events WHERE topic='notification.delivery-requested' AND id IN (
				SELECT delivery.outbox_event_id FROM notification_deliveries delivery
				JOIN notification_subscriptions subscription ON subscription.id=delivery.subscription_id
				WHERE subscription.sink_id=$1 AND delivery.outbox_event_id IS NOT NULL
			)`, id); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `DELETE FROM outbox_events WHERE topic='notification.delivery-requested' AND id IN (
			SELECT outbox_event_id FROM notification_deliveries WHERE subscription_id=$1 AND outbox_event_id IS NOT NULL
		)`, id); err != nil {
			return err
		}
		if sink {
			table, action, targetColumn = "notification_sinks", "sink-deleted", "sink_id"
		}
		tag, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE id=$1`, id) // #nosec G202 -- table is selected only by the boolean branch above.
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvalid
		}
		if _, err = tx.Exec(ctx, `INSERT INTO notification_audit_events(action,actor_user_id,`+targetColumn+`,occurred_at) VALUES($1,$2,$3,$4)`, action, actor, id, now); err != nil { // #nosec G202 -- column is selected only by the boolean branch above.
			return err
		}
		return auth.RecordAgentResource(ctx, tx, id.String())
	})
}

func (s *Service) TestSink(ctx context.Context, session auth.Session, sinkID string) (TestResult, error) {
	id, err := canonicalid.Read(sinkID)
	if err != nil || s.tester == nil {
		return TestResult{}, ErrInvalid
	}
	if err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return s.authorize(ctx, tx, session, true)
	}); err != nil {
		return TestResult{}, err
	}
	outcome := "succeeded"
	if err := s.tester.TestSink(ctx, id); err != nil {
		outcome = "failed"
	}
	result := TestResult{Outcome: outcome}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// The test send happens between the two transactions. An agent grant
		// revoked meanwhile records no audit row or use link; its admission
		// row in the credential ledger still names the attempt.
		if session.AgentGrant != nil {
			if err := s.authorize(ctx, tx, session, true); err != nil {
				return err
			}
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, _ := canonicalid.Read(session.UserID)
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM notification_sinks WHERE id=$1)`, id).Scan(&exists); err != nil || !exists {
			if err != nil {
				return err
			}
			return ErrInvalid
		}
		if _, err := tx.Exec(ctx, `INSERT INTO notification_audit_events(action,actor_user_id,sink_id,occurred_at) VALUES('sink-test-fired',$1,$2,$3)`, actor, id, now); err != nil {
			return err
		}
		if err := linkAgentEffect(ctx, tx, nil, id); err != nil {
			return err
		}
		result.TestedAt = now
		return nil
	})
	return result, err
}

type replacementMaterial struct {
	source, host, destination                   string
	urlRevision, keyRevision, recipientRevision *uuid.UUID
	url, key, recipient                         endpointsecret.SealedValue
}

func (material *replacementMaterial) clear() {
	clear(material.url.Ciphertext)
	clear(material.key.Ciphertext)
	clear(material.recipient.Ciphertext)
}

func (s *Service) prepareReplacement(ctx context.Context, in SinkInput) (replacementMaterial, error) {
	material := replacementMaterial{source: in.DestinationSource}
	if material.source == "" {
		material.source = "sealed"
	}
	if material.source != "sealed" {
		return material, ErrInvalid
	}
	if in.Kind == "email" {
		if in.Host != "" || in.URL != "" || in.SigningKey != "" {
			return material, ErrInvalid
		}
		recipients, err := parseEmailRecipients(in)
		if err != nil {
			return material, ErrInvalid
		}
		revision := uuid.New()
		sealed, err := s.cipher.Seal(ctx, revision.String(), []byte(encodeEmailRecipients(recipients)))
		if err != nil {
			return material, ErrUnavailable
		}
		material.recipientRevision, material.recipient = &revision, sealed
		material.destination = maskRecipients(recipients)
		return material, nil
	}
	if in.Kind != "slack" && in.Kind != "webhook" && in.Kind != "teams" {
		return material, ErrInvalid
	}
	if in.Recipient != "" || len(in.Recipients) > 0 {
		return material, ErrInvalid
	}
	if in.Host != "" {
		return material, ErrInvalid
	}
	target, err := parseNotificationURL(in.URL, in.Kind == "teams")
	if err != nil || (in.Kind == "webhook" && in.SigningKey == "") || (in.Kind == "teams" && in.SigningKey != "") {
		return material, ErrInvalid
	}
	urlRevision := uuid.New()
	sealedURL, err := s.cipher.Seal(ctx, urlRevision.String(), []byte(in.URL))
	if err != nil {
		return material, ErrUnavailable
	}
	material.urlRevision, material.url = &urlRevision, sealedURL
	material.host, material.destination = strings.ToLower(target.Hostname()), strings.ToLower(target.Hostname())
	if in.Kind == "webhook" {
		keyRevision := uuid.New()
		sealedKey, err := s.cipher.Seal(ctx, keyRevision.String(), []byte(in.SigningKey))
		if err != nil {
			material.clear()
			return material, ErrUnavailable
		}
		material.keyRevision, material.key = &keyRevision, sealedKey
	}
	return material, nil
}

// parseNotificationURL admits a query string only when allowQuery is set, which
// is the Teams kind: its Workflows URL carries a secret signature there.
func parseNotificationURL(value string, allowQuery bool) (*url.URL, error) {
	target, err := url.Parse(value)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || (target.RawQuery != "" && !allowQuery) || target.Fragment != "" {
		return nil, ErrInvalid
	}
	return target, nil
}

func maskRecipients(recipients []string) string {
	masked := make([]string, 0, len(recipients))
	for _, recipient := range recipients {
		masked = append(masked, maskRecipient(recipient))
	}
	return strings.Join(masked, ", ")
}

func maskRecipient(value string) string {
	_, domain, ok := strings.Cut(value, "@")
	if !ok || domain == "" {
		return "Stored recipient"
	}
	return "••••@" + domain
}
