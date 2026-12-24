package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

type refusingPublisher struct{ refusals int }

func (p *refusingPublisher) PublishInTx(context.Context, pgx.Tx, notification.EventType, string) error {
	p.refusals++
	return errors.New("publish refused for library-secret")
}

// The composed maintenance runtime alarms an Apps and Books location token once
// per (expiry, window) with no ADE custody and no public origin configured. A
// failed tick never ends the runner: it logs one fixed warning with the closed
// cause class, and the next sweep alarms.
func TestMDMMaintenanceSweepAlarmsAppsBooksTokens(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	var logs bytes.Buffer
	publisher := &countingPublisher{}
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, publisher, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	if runner.appsBooksPublisher != publisher {
		t.Fatal("maintenance runtime did not compose the Apps and Books token alarm")
	}
	sweep := func() {
		t.Helper()
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	sweep()
	if len(publisher.events) != 0 {
		t.Fatalf("published with no location registered: %v", publisher.events)
	}

	expiry := time.Now().UTC().Add(6 * 24 * time.Hour).Truncate(time.Microsecond)
	user, unit, candidate, active := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{user}},
		{`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'library-secret','{}')`, []any{unit}},
		{`INSERT INTO mdm_apps_books_custody_records(id,unit_id,instance_id,kind,library_uid,mdm_info,expected_revision,supported_expiry,expires_at,sealed,imported_by) SELECT $1,$2,instance_id,'import-candidate','library-secret','{}',0,$3,$3,decode('01','hex'),$4 FROM brewmdm_instance_identity`, []any{candidate, unit, expiry, user}},
		{`INSERT INTO mdm_apps_books_custody_records(id,unit_id,instance_id,kind,library_uid,mdm_info,expected_revision,source_candidate,supported_expiry,expires_at,provider_expiry,verified_at,sealed,imported_by) SELECT $1,$2,instance_id,'runtime-token','library-secret','{}',0,$5,$3,$3,$3,clock_timestamp(),decode('01','hex'),$4 FROM brewmdm_instance_identity`, []any{active, unit, expiry, user, candidate}},
		{`INSERT INTO mdm_apps_books_custody_heads(unit_id,revision,credential_version) VALUES($1,1,$2)`, []any{unit, active}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}

	refusing := &refusingPublisher{}
	runner.appsBooksPublisher = refusing
	sweep()
	if refusing.refusals != 1 || bytes.Count(logs.Bytes(), []byte("MDM Apps and Books token expiry alarm tick skipped")) != 1 || !bytes.Contains(logs.Bytes(), []byte(`"error.type":"other"`)) || bytes.Contains(logs.Bytes(), []byte("library-secret")) {
		t.Fatalf("refusals=%d logs=%s", refusing.refusals, logs.String())
	}
	runner.appsBooksPublisher = publisher
	for range 3 {
		sweep()
	}
	if len(publisher.events) != 1 || !strings.HasPrefix(publisher.events[0], "mdm.credential.expiring:") {
		t.Fatalf("notifications=%v, want exactly one credential alarm", publisher.events)
	}
	var claims int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_credential_expiry_alarms WHERE credential_kind='apps-and-books-token' AND expires_at=$1 AND alarm_window='7d'`, expiry).Scan(&claims); err != nil || claims != 1 {
		t.Fatalf("claims=%d err=%v, want 1", claims, err)
	}

	// Without a notification publisher the alarm is not composed.
	service, err = newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil || service.(*periodicMDMMaintenanceRunner).appsBooksPublisher != nil {
		t.Fatalf("Apps and Books alarm composed without a publisher (err=%v)", err)
	}
}
