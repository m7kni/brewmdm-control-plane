package devicemeta

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestPurchasingExpirySweeperRecordsOncePerDateRearmsOnChangeAndHonorsSetting(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	owner := seedDeviceMetadataSession(ctx, t, harness, "owner")

	// Seed webhook subscriptions for both purchasing expiry events so RecordSubjectInTx writes event records.
	if _, err := pool.Exec(ctx, `INSERT INTO notification_allowed_hosts(host, created_by_user_id, created_at) VALUES('hooks.example.test', $1, clock_timestamp())`, owner.UserID); err != nil {
		t.Fatalf("seed allowed host: %v", err)
	}
	sinkID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id, kind, host, endpoint_url_revision_id, endpoint_url_dek_generation, endpoint_url_aad_version, endpoint_url_nonce, endpoint_url_ciphertext, endpoint_url_tag, signing_key_revision_id, signing_key_dek_generation, signing_key_aad_version, signing_key_nonce, signing_key_ciphertext, signing_key_tag, created_by_user_id, created_at)
VALUES($1, 'webhook', 'hooks.example.test', $2, 1, 1, decode('000000000000000000000000', 'hex'), decode('01', 'hex'), decode('00000000000000000000000000000000', 'hex'), $3, 1, 1, decode('000000000000000000000000', 'hex'), decode('02', 'hex'), decode('00000000000000000000000000000000', 'hex'), $4, clock_timestamp())`,
		sinkID, uuid.New(), uuid.New(), owner.UserID); err != nil {
		t.Fatalf("seed sink: %v", err)
	}
	for _, eventType := range []notification.EventType{notification.DeviceWarrantyEnding, notification.DeviceLeaseEnding} {
		if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id, sink_id, event_type, created_by_user_id, created_at) VALUES($1, $2, $3, $4, clock_timestamp())`,
			uuid.New(), sinkID, string(eventType), owner.UserID); err != nil {
			t.Fatalf("seed subscription %s: %v", eventType, err)
		}
	}

	dueSoon := seedDetailsDevice(ctx, t, harness, owner.UserID)
	outsideDefault := seedDetailsDevice(ctx, t, harness, owner.UserID)
	pastExpired := seedDetailsDevice(ctx, t, harness, owner.UserID)
	revokedSoon := seedDetailsDevice(ctx, t, harness, owner.UserID)
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked', revoked_at=clock_timestamp() WHERE id=$1`, revokedSoon); err != nil {
		t.Fatalf("revoke endpoint: %v", err)
	}

	var dbToday time.Time
	if err := pool.QueryRow(ctx, `SELECT (clock_timestamp() AT TIME ZONE 'UTC')::date`).Scan(&dbToday); err != nil {
		t.Fatalf("read db utc date: %v", err)
	}
	day := func(offset int) string { return dbToday.AddDate(0, 0, offset).Format("2006-01-02") }

	insertDetails := func(deviceID string, warranty, lease *string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO device_details(device_id, warranty_end, lease_end, updated_by_user_id, updated_at) VALUES($1::uuid, $2::text::date, $3::text::date, $4::uuid, clock_timestamp())`,
			deviceID, warranty, lease, owner.UserID); err != nil {
			t.Fatalf("seed device_details for %s: %v", deviceID, err)
		}
	}
	strPtr := func(v string) *string { return &v }
	insertDetails(dueSoon, strPtr(day(5)), strPtr(day(10)))
	insertDetails(outsideDefault, strPtr(day(45)), nil)
	insertDetails(pastExpired, strPtr(day(-2)), nil)
	insertDetails(revokedSoon, strPtr(day(3)), strPtr(day(4)))

	// Default shipped setting is 30 days: only dueSoon matches both warranty and lease.
	sweeper := NewPurchasingExpirySweeper(pool, runtimesettings.Static{})
	recorded, err := sweeper.Run(ctx)
	if err != nil {
		t.Fatalf("first Run() = %v", err)
	}
	if recorded != 2 {
		t.Fatalf("first Run() recorded = %d, want 2", recorded)
	}

	// Running again on unchanged dates does not duplicate alarms or notifications.
	recordedAgain, err := sweeper.Run(ctx)
	if err != nil {
		t.Fatalf("second Run() = %v", err)
	}
	if recordedAgain != 0 {
		t.Fatalf("second Run() recorded = %d, want 0", recordedAgain)
	}

	// Updating warranty_end to a new date re-arms that device, and raising the
	// setting window to 60 days picks up outsideDefault.
	if _, err := pool.Exec(ctx, `UPDATE device_details SET warranty_end=$2::text::date WHERE device_id=$1::uuid`, dueSoon, day(12)); err != nil {
		t.Fatalf("update warranty_end: %v", err)
	}
	widerSweeper := NewPurchasingExpirySweeper(pool, runtimesettings.Static{
		runtimesettings.PurchasingExpiryAlarmDays.Key(): int64(60),
	})
	recordedWide, err := widerSweeper.Run(ctx)
	if err != nil {
		t.Fatalf("wider Run() = %v", err)
	}
	if recordedWide != 2 {
		t.Fatalf("wider Run() recorded = %d, want 2", recordedWide)
	}

	type eventRow struct {
		EventType   string
		SubjectKind string
		SubjectID   string
	}
	rows, err := pool.Query(ctx, `SELECT event_type, subject_kind, subject_id::text
FROM notification_event_records
WHERE event_type IN ('device.warranty.ending', 'device.lease.ending')
ORDER BY occurred_at, event_type, subject_id`)
	if err != nil {
		t.Fatalf("query notification_event_records: %v", err)
	}
	defer rows.Close()
	var got []eventRow
	for rows.Next() {
		var row eventRow
		if err := rows.Scan(&row.EventType, &row.SubjectKind, &row.SubjectID); err != nil {
			t.Fatalf("scan event record: %v", err)
		}
		got = append(got, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows event records: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("notification event records = %d, want 4: %#v", len(got), got)
	}
	for _, ev := range got {
		if ev.SubjectKind != notification.SubjectDevice {
			t.Fatalf("unexpected subject kind %q", ev.SubjectKind)
		}
		if ev.SubjectID == pastExpired || ev.SubjectID == revokedSoon {
			t.Fatalf("unexpected notification for ineligible device %s (%s)", ev.SubjectID, ev.EventType)
		}
	}
}
