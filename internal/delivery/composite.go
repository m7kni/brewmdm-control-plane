// Package delivery composes the closed transactional-outbox delivery branches.
package delivery

import (
	"context"
	"errors"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

var (
	ErrInvalidConfiguration = errors.New("delivery dispatcher configuration is invalid")
	ErrInvalidDelivery      = errors.New("outbox delivery is invalid")
)

// CompositeDispatcher routes each closed outbox delivery topic to exactly one
// domain dispatcher. It validates the complete union shape before either
// branch can observe the delivery.
type CompositeDispatcher struct {
	auditWakeup  outbox.Dispatcher
	reportDigest outbox.Dispatcher
	notification outbox.Dispatcher
}

func NewCompositeDispatcher(auditWakeup, reportDigest, notification outbox.Dispatcher) (*CompositeDispatcher, error) {
	if auditWakeup == nil || reportDigest == nil || notification == nil {
		return nil, ErrInvalidConfiguration
	}
	return &CompositeDispatcher{auditWakeup: auditWakeup, reportDigest: reportDigest, notification: notification}, nil
}

func (dispatcher *CompositeDispatcher) Dispatch(ctx context.Context, candidate outbox.Delivery) error {
	if dispatcher == nil || dispatcher.auditWakeup == nil || dispatcher.reportDigest == nil || dispatcher.notification == nil {
		return ErrInvalidConfiguration
	}
	if ctx == nil || !canonicalIdentity(candidate.ID) {
		return ErrInvalidDelivery
	}

	switch candidate.Topic {
	case outbox.TopicAuditEventRecorded:
		if !canonicalIdentity(candidate.AuditEventID) || candidate.ReportDigestID != "" {
			return ErrInvalidDelivery
		}
		return dispatcher.auditWakeup.Dispatch(ctx, candidate)
	case outbox.TopicReportDigestReady:
		if candidate.AuditEventID != "" || !canonicalIdentity(candidate.ReportDigestID) || candidate.NotificationSubscriptionID != "" || candidate.NotificationEventRecordID != "" {
			return ErrInvalidDelivery
		}
		return dispatcher.reportDigest.Dispatch(ctx, candidate)
	case outbox.TopicNotificationDeliveryRequested:
		if candidate.AuditEventID != "" || candidate.ReportDigestID != "" || !canonicalIdentity(candidate.NotificationSubscriptionID) || !canonicalIdentity(candidate.NotificationEventRecordID) {
			return ErrInvalidDelivery
		}
		return dispatcher.notification.Dispatch(ctx, candidate)
	case outbox.TopicNotificationFanOutRequested:
		if candidate.AuditEventID != "" || candidate.ReportDigestID != "" || candidate.NotificationSubscriptionID != "" || !canonicalIdentity(candidate.NotificationEventRecordID) {
			return ErrInvalidDelivery
		}
		return dispatcher.notification.Dispatch(ctx, candidate)
	default:
		return ErrInvalidDelivery
	}
}

func canonicalIdentity(value string) bool {
	_, err := brewcrypto.ParseRecordIdentity(value)
	return err == nil
}

var _ outbox.Dispatcher = (*CompositeDispatcher)(nil)
