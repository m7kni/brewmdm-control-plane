package outbox

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/outboxdb"
)

const AuditWakeupChannel = "brewmdm_audit_event_recorded_v1"

var ErrAuditWakeupUnavailable = errors.New("audit outbox wakeup is unavailable")

// PostgresAuditWakeupSink publishes fixed audit wake-ups. PostgreSQL NOTIFY is
// only a latency hint: the referenced audit row remains the durable source of
// truth. A receipt keyed by Delivery.ID suppresses exact replay notifications.
type PostgresAuditWakeupSink struct {
	pool *pgxpool.Pool
}

func NewPostgresAuditWakeupSink(pool *pgxpool.Pool) (*PostgresAuditWakeupSink, error) {
	if pool == nil {
		return nil, ErrAuditWakeupUnavailable
	}
	return &PostgresAuditWakeupSink{pool: pool}, nil
}

// Dispatch commits the durable idempotency receipt and notification in one
// transaction. PostgreSQL publishes NOTIFY only if that transaction commits.
func (sink *PostgresAuditWakeupSink) Dispatch(ctx context.Context, delivery Delivery) error {
	if sink == nil || sink.pool == nil || ctx == nil {
		return ErrAuditWakeupUnavailable
	}
	return storepkg.WithTx(ctx, sink.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return sink.Publish(ctx, tx, delivery)
	})
}

// Publish joins a wake-up to a caller-owned transaction. It exists so callers
// can atomically compose or deliberately roll back publication; it never
// commits or rolls back tx itself.
func (sink *PostgresAuditWakeupSink) Publish(ctx context.Context, tx pgx.Tx, delivery Delivery) error {
	if sink == nil || tx == nil || ctx == nil || delivery.Topic != TopicAuditEventRecorded {
		return ErrAuditWakeupUnavailable
	}
	deliveryID, deliveryOK := canonicalAuditWakeupID(delivery.ID)
	auditEventID, auditOK := canonicalAuditWakeupID(delivery.AuditEventID)
	if !deliveryOK || !auditOK {
		return ErrAuditWakeupUnavailable
	}
	queries := outboxdb.New(tx)
	identity := outboxdb.LockAuditOutboxDeliveryParams{
		DeliveryID: pgAuditWakeupUUID(deliveryID), AuditEventID: pgAuditWakeupUUID(auditEventID),
	}
	if _, err := queries.LockAuditOutboxDelivery(ctx, identity); err != nil {
		return fmt.Errorf("%w: validate durable source", ErrAuditWakeupUnavailable)
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return fmt.Errorf("%w: read database time", ErrAuditWakeupUnavailable)
	}
	_, err = queries.InsertOutboxDeliveryReceipt(ctx, outboxdb.InsertOutboxDeliveryReceiptParams{
		DeliveryID: identity.DeliveryID, AuditEventID: identity.AuditEventID, NotifiedAt: pgTimestamp(now),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		receipt, readErr := queries.GetOutboxDeliveryReceipt(ctx, identity.DeliveryID)
		if readErr != nil || receipt.Topic != string(TopicAuditEventRecorded) || !receipt.AuditEventID.Valid || uuid.UUID(receipt.AuditEventID.Bytes) != auditEventID {
			return ErrAuditWakeupUnavailable
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: insert receipt", ErrAuditWakeupUnavailable)
	}
	if err := queries.NotifyAuditOutboxDelivery(ctx, outboxdb.NotifyAuditOutboxDeliveryParams(identity)); err != nil {
		return fmt.Errorf("%w: publish notification", ErrAuditWakeupUnavailable)
	}
	return nil
}

func canonicalAuditWakeupID(value string) (uuid.UUID, bool) {
	if _, err := brewcrypto.ParseRecordIdentity(value); err != nil {
		return uuid.Nil, false
	}
	parsed, err := canonicalid.Read(value)
	return parsed, err == nil
}

func pgAuditWakeupUUID(value uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: value, Valid: true}
}
