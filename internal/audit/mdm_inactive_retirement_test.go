package audit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestMDMInactiveRetirementSettingsAuditConstructors(t *testing.T) {
	actor := uuid.New()
	at := time.Date(2026, time.October, 30, 9, 0, 0, 0, time.UTC)
	for name, make := range map[string]func(uuid.UUID, int64, time.Time) (audit.Entry, error){
		"threshold":  audit.NewMDMInactiveRetirementThresholdChanged,
		"exclusions": audit.NewMDMInactiveRetirementExclusionsChanged,
	} {
		if entry, err := make(actor, 3, at); err != nil || entry == nil {
			t.Fatalf("%s: entry=%v err=%v", name, entry, err)
		}
		for label, bad := range map[string]func() (audit.Entry, error){
			"no actor":      func() (audit.Entry, error) { return make(uuid.Nil, 3, at) },
			"revision zero": func() (audit.Entry, error) { return make(actor, 0, at) },
			"negative":      func() (audit.Entry, error) { return make(actor, -1, at) },
			"no time":       func() (audit.Entry, error) { return make(actor, 3, time.Time{}) },
			"local time":    func() (audit.Entry, error) { return make(actor, 3, at.In(time.FixedZone("x", 3600))) },
		} {
			if _, err := bad(); err == nil {
				t.Fatalf("%s/%s accepted", name, label)
			}
		}
	}
}

func TestMDMInactiveRetirementSettingsAuditAdmissionIsClosedAndValueFree(t *testing.T) {
	t.Parallel()
	harness := startPreauthorizedAuditSchema(t)
	ctx := context.Background()
	actor := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, time.October, 30, 9, 0, 0, 0, time.UTC)
	appender := audit.NewPostgresAppender()
	for _, make := range []func(uuid.UUID, int64, time.Time) (audit.Entry, error){audit.NewMDMInactiveRetirementThresholdChanged, audit.NewMDMInactiveRetirementExclusionsChanged} {
		entry, err := make(actor, 7, at)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = appender.Append(ctx, tx, entry); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var stored int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type LIKE 'mdm.inactive-retirement.%' AND subject_id IS NULL AND actor_device_id IS NULL AND data = '{"schemaVersion":1,"revision":7}'::jsonb`).Scan(&stored); err != nil || stored != 2 {
		t.Fatalf("stored=%d err=%v", stored, err)
	}
	// The database refuses anything else under these names: a subject, a device
	// actor, a missing or extra key, a value, a zero or non-numeric revision.
	device := uuid.New()
	for _, item := range []struct {
		name, data string
		actor      any
		subject    any
		device     any
	}{
		{"subject", `{"schemaVersion":1,"revision":1}`, actor, uuid.New(), nil},
		{"no actor", `{"schemaVersion":1,"revision":1}`, nil, nil, nil},
		{"device actor", `{"schemaVersion":1,"revision":1}`, actor, nil, device},
		{"threshold value", `{"schemaVersion":1,"revision":1,"thresholdDays":30}`, actor, nil, nil},
		{"group ids", `{"schemaVersion":1,"revision":1,"excludedGroupIds":[]}`, actor, nil, nil},
		{"missing revision", `{"schemaVersion":1}`, actor, nil, nil},
		{"revision zero", `{"schemaVersion":1,"revision":0}`, actor, nil, nil},
		{"revision text", `{"schemaVersion":1,"revision":"1"}`, actor, nil, nil},
		{"schema version", `{"schemaVersion":2,"revision":1}`, actor, nil, nil},
		{"empty", `{}`, actor, nil, nil},
	} {
		_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, actor_device_id, subject_id, data, occurred_at) VALUES ('mdm.inactive-retirement.threshold-changed', $1, $2, $3, $4::jsonb, clock_timestamp())`, item.actor, item.device, item.subject, item.data)
		var constraint *pgconn.PgError
		if !errors.As(err, &constraint) || constraint.Code != "23514" {
			t.Fatalf("%s accepted or failed unexpectedly: %v", item.name, err)
		}
	}
	// The wrapped prior constraints still bind the older vocabulary.
	_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at) VALUES ('mdm.enrolment.retired', $1, $2, '{"schemaVersion":1}'::jsonb, clock_timestamp())`, actor, uuid.New())
	var constraint *pgconn.PgError
	if !errors.As(err, &constraint) || constraint.Code != "23514" {
		t.Fatalf("a malformed older event was accepted: %v", err)
	}
	if _, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, data, occurred_at) VALUES ('mdm.inactive-retirement.unknown', $1, '{}'::jsonb, clock_timestamp())`, actor); err == nil {
		t.Fatal("an unknown event type was accepted")
	}
}
