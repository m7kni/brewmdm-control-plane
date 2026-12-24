package notification

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
)

// The posture producer tests live in package notification_test: posture imports
// groups, which imports notification, so an in-package test importing posture
// is an import cycle. These constructors give that external test the two
// unexported shapes it builds; they are compiled into the test binary only.

// NotificationMessageDataErrorForTest returns the error of the private message
// renderer, so an external test can assert it refuses a mismatched event type.
func (dispatcher *Dispatcher) NotificationMessageDataErrorForTest(ctx context.Context, eventType EventType, recordID uuid.UUID) error {
	_, _, err := dispatcher.notificationMessageData(ctx, eventType, recordID)
	return err
}

// NewServiceForTest returns a Service holding only the pool.
func NewServiceForTest(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

// NewDispatcherForTest returns a Dispatcher for the posture fixtures.
func NewDispatcherForTest(pool *pgxpool.Pool, cipher endpointsecret.Cipher, sender email.Sender, from email.Address, publicOrigin string) *Dispatcher {
	return &Dispatcher{pool: pool, cipher: cipher, emailSender: sender, emailFrom: from, publicOrigin: publicOrigin}
}
