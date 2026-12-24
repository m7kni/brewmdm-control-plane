package delivery

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

const (
	deliveryID = "2de90e2e-093d-4a1b-8219-0172d869162a"
	auditID    = "123e4567-e89b-42d3-a456-426614174000"
	reportID   = "76ed11f7-dd90-45a7-86e8-3c60a226ba0f"
)

func TestNewCompositeDispatcherRequiresAllClosedBranches(t *testing.T) {
	branch := &recordingDispatcher{}
	for name, test := range map[string]struct {
		auditWakeup  outbox.Dispatcher
		reportDigest outbox.Dispatcher
		notification outbox.Dispatcher
	}{
		"audit wakeup":  {reportDigest: branch, notification: branch},
		"report digest": {auditWakeup: branch, notification: branch},
		"notification":  {auditWakeup: branch, reportDigest: branch},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewCompositeDispatcher(test.auditWakeup, test.reportDigest, test.notification); !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("NewCompositeDispatcher() error = %v, want invalid configuration", err)
			}
		})
	}
}

func TestCompositeDispatcherRoutesEachTopicToExactlyOneBranch(t *testing.T) {
	tests := map[string]struct {
		delivery          outbox.Delivery
		wantAudit         int
		wantReports       int
		wantNotifications int
	}{
		"audit wakeup": {
			delivery:  outbox.Delivery{ID: deliveryID, Topic: outbox.TopicAuditEventRecorded, AuditEventID: auditID},
			wantAudit: 1,
		},
		"report digest": {
			delivery:    outbox.Delivery{ID: deliveryID, Topic: outbox.TopicReportDigestReady, ReportDigestID: reportID},
			wantReports: 1,
		},
		"notification": {delivery: outbox.Delivery{ID: deliveryID, Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: auditID, NotificationEventRecordID: reportID}, wantNotifications: 1},
		"notification fan-out": {
			delivery:          outbox.Delivery{ID: deliveryID, Topic: outbox.TopicNotificationFanOutRequested, NotificationEventRecordID: reportID},
			wantNotifications: 1,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			auditWakeup := &recordingDispatcher{}
			reportDigest := &recordingDispatcher{}
			notifications := &recordingDispatcher{}
			dispatcher, err := NewCompositeDispatcher(auditWakeup, reportDigest, notifications)
			if err != nil {
				t.Fatalf("NewCompositeDispatcher() error = %v", err)
			}
			if err := dispatcher.Dispatch(context.Background(), test.delivery); err != nil {
				t.Fatalf("Dispatch() error = %v", err)
			}
			if len(auditWakeup.deliveries) != test.wantAudit || len(reportDigest.deliveries) != test.wantReports || len(notifications.deliveries) != test.wantNotifications {
				t.Fatalf("branch calls = audit %d, report %d; want audit %d, report %d", len(auditWakeup.deliveries), len(reportDigest.deliveries), test.wantAudit, test.wantReports)
			}
			selected := auditWakeup
			if test.wantReports == 1 {
				selected = reportDigest
			}
			if test.wantNotifications == 1 {
				selected = notifications
			}
			if !reflect.DeepEqual(selected.deliveries[0], test.delivery) {
				t.Fatalf("routed delivery = %#v, want %#v", selected.deliveries[0], test.delivery)
			}
		})
	}
}

func TestCompositeDispatcherRejectsInvalidClosedDeliveriesBeforeRouting(t *testing.T) {
	tests := map[string]outbox.Delivery{
		"missing delivery identity": {Topic: outbox.TopicAuditEventRecorded, AuditEventID: auditID},
		"unknown topic":             {ID: deliveryID, Topic: outbox.Topic("caller-controlled"), AuditEventID: auditID},
		"audit missing identity":    {ID: deliveryID, Topic: outbox.TopicAuditEventRecorded},
		"audit with report field":   {ID: deliveryID, Topic: outbox.TopicAuditEventRecorded, AuditEventID: auditID, ReportDigestID: reportID},
		"report missing identity":   {ID: deliveryID, Topic: outbox.TopicReportDigestReady},
		"fan-out missing record":    {ID: deliveryID, Topic: outbox.TopicNotificationFanOutRequested},
		"fan-out with subscription": {ID: deliveryID, Topic: outbox.TopicNotificationFanOutRequested, NotificationSubscriptionID: auditID, NotificationEventRecordID: reportID},
		"report with audit field":   {ID: deliveryID, Topic: outbox.TopicReportDigestReady, AuditEventID: auditID, ReportDigestID: reportID},
	}
	for name, candidate := range tests {
		t.Run(name, func(t *testing.T) {
			auditWakeup := &recordingDispatcher{}
			reportDigest := &recordingDispatcher{}
			notifications := &recordingDispatcher{}
			dispatcher, err := NewCompositeDispatcher(auditWakeup, reportDigest, notifications)
			if err != nil {
				t.Fatalf("NewCompositeDispatcher() error = %v", err)
			}
			if err := dispatcher.Dispatch(context.Background(), candidate); !errors.Is(err, ErrInvalidDelivery) {
				t.Fatalf("Dispatch() error = %v, want invalid delivery", err)
			}
			if len(notifications.deliveries) != 0 {
				t.Fatalf("invalid delivery reached the notification branch %d times", len(notifications.deliveries))
			}
			if len(auditWakeup.deliveries) != 0 || len(reportDigest.deliveries) != 0 {
				t.Fatalf("invalid delivery reached a branch: audit %d, report %d", len(auditWakeup.deliveries), len(reportDigest.deliveries))
			}
		})
	}
}

func TestCompositeDispatcherPreservesSelectedBranchError(t *testing.T) {
	want := errors.New("report delivery failed")
	auditWakeup := &recordingDispatcher{}
	reportDigest := &recordingDispatcher{err: want}
	dispatcher, err := NewCompositeDispatcher(auditWakeup, reportDigest, &recordingDispatcher{})
	if err != nil {
		t.Fatalf("NewCompositeDispatcher() error = %v", err)
	}
	candidate := outbox.Delivery{ID: deliveryID, Topic: outbox.TopicReportDigestReady, ReportDigestID: reportID}
	if err := dispatcher.Dispatch(context.Background(), candidate); !errors.Is(err, want) {
		t.Fatalf("Dispatch() error = %v, want selected branch error", err)
	}
	if len(auditWakeup.deliveries) != 0 || len(reportDigest.deliveries) != 1 {
		t.Fatalf("branch calls = audit %d, report %d; want audit 0, report 1", len(auditWakeup.deliveries), len(reportDigest.deliveries))
	}
}

type recordingDispatcher struct {
	deliveries []outbox.Delivery
	err        error
}

func (dispatcher *recordingDispatcher) Dispatch(_ context.Context, delivery outbox.Delivery) error {
	dispatcher.deliveries = append(dispatcher.deliveries, delivery)
	return dispatcher.err
}
