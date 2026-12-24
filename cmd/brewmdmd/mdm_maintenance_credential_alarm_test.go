package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

type maintenanceADESource struct{ alarm *ade.TokenExpiryAlarm }

func (s *maintenanceADESource) ExpiryAlarm(context.Context) (*ade.TokenExpiryAlarm, error) {
	if s.alarm == nil {
		return nil, nil
	}
	copied := *s.alarm
	return &copied, nil
}

type countingPublisher struct{ events []string }

func (p *countingPublisher) PublishInTx(_ context.Context, _ pgx.Tx, event notification.EventType, record string) error {
	p.events = append(p.events, string(event)+":"+record)
	return nil
}

// The composed maintenance runtime builds prepared ADE custody from the
// server's credential preparation, treats an instance without ADE custody as
// no alarm, and on each sweep reports the ADE token once per (expiry, window)
// through the MDMCredentialExpiring catalogue entry.
func TestMDMMaintenanceSweepAlarmsADETokenOncePerWindow(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(uuid.NewString(), keys)
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := ade.NewCredentialPreparation(pool, factory, factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), preparation, nil, nil); err == nil {
		t.Fatal("ADE custody composed without a notification publisher")
	}
	publisher := &countingPublisher{}
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), preparation, publisher, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	if _, composed := runner.adeExpiry.(*ade.PostgresTokenCustody); !composed || runner.adePublisher == nil {
		t.Fatal("maintenance runtime did not compose prepared ADE custody")
	}
	// Real prepared custody with no ADE token configured is not an alarm and
	// not a sweep failure.
	if err := runner.sweep(ctx); err != nil {
		t.Fatalf("sweep without ADE custody: %v", err)
	}
	if len(publisher.events) != 0 {
		t.Fatalf("published without ADE custody: %v", publisher.events)
	}

	expiresAt := time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)
	fake := &maintenanceADESource{alarm: &ade.TokenExpiryAlarm{Version: uuid.NewString(), ExpiresAt: expiresAt, WindowDays: 14}}
	runner.adeExpiry = fake
	for range 3 {
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	fake.alarm.WindowDays = 7
	for range 2 {
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(publisher.events) != 2 {
		t.Fatalf("ADE notifications=%v, want one per window", publisher.events)
	}
	for _, event := range publisher.events {
		if !bytes.HasPrefix([]byte(event), []byte("mdm.credential.expiring:")) {
			t.Fatalf("ADE alarm published %q", event)
		}
	}
	var claims int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_credential_expiry_alarms WHERE credential_kind='ade-token' AND expires_at=$1 AND alarm_window IN ('14d','7d')`, expiresAt).Scan(&claims); err != nil || claims != 2 {
		t.Fatalf("ADE claims=%d err=%v, want 2", claims, err)
	}
}

type failingThenAlarmingSource struct {
	failures []error
	alarm    *ade.TokenExpiryAlarm
	reads    int
}

func (s *failingThenAlarmingSource) ExpiryAlarm(context.Context) (*ade.TokenExpiryAlarm, error) {
	s.reads++
	if len(s.failures) > 0 {
		err := s.failures[0]
		s.failures = s.failures[1:]
		return nil, err
	}
	copied := *s.alarm
	return &copied, nil
}

// An ADE alarm failure never ends the maintenance runner: a stale import
// (custody changed between prepare and compare) skips the tick, any other
// ADE alarm error is logged and skipped, and the next tick still alarms.
// The push certificate and every other maintenance duty keep running.
func TestMDMMaintenanceSweepSurvivesADEAlarmFailures(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	var logs bytes.Buffer
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	publisher := &countingPublisher{}
	fake := &failingThenAlarmingSource{
		failures: []error{ade.ErrStaleImport, errors.New("constructed ADE alarm failure")},
		alarm:    &ade.TokenExpiryAlarm{Version: uuid.NewString(), ExpiresAt: time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC), WindowDays: 30},
	}
	runner.adeExpiry, runner.adePublisher = fake, publisher
	for tick := range 3 {
		if err := runner.sweep(ctx); err != nil {
			t.Fatalf("tick %d: sweep returned %v, want nil", tick, err)
		}
	}
	if fake.reads != 3 || len(publisher.events) != 1 {
		t.Fatalf("reads=%d published=%v, want 3 reads and one alarm after recovery", fake.reads, publisher.events)
	}
	// Only the generic failure is logged, once, with a fixed message and no
	// cause text; the stale import is a silent skip.
	if got := bytes.Count(logs.Bytes(), []byte("MDM ADE token expiry alarm tick skipped")); got != 1 || bytes.Contains(logs.Bytes(), []byte("constructed ADE alarm failure")) || bytes.Contains(logs.Bytes(), []byte("import base")) {
		t.Fatalf("ADE alarm logs=%q, want one fixed warning without cause", logs.String())
	}
	// The one logged failure carries the closed cause class: an unknown error
	// is "other".
	if !bytes.Contains(logs.Bytes(), []byte(`"error.type":"other"`)) {
		t.Fatalf("ADE alarm log=%q, want error.type=other", logs.String())
	}
}

// Every non-skipped ADE alarm failure logs one fixed warning carrying only the
// closed cause class. The error text, which can hold SQL, row values, the
// account hint or token coordinates, never reaches the log.
func TestMDMMaintenanceADEAlarmFailureLogsClosedCauseOnly(t *testing.T) {
	const secret = "alice@example.test token=SECRET-VALUE"
	pg := func(code string) error {
		return fmt.Errorf("report: %w", &pgconn.PgError{Code: code, Message: secret, Detail: secret})
	}
	cases := []struct {
		name string
		err  error
		want credentialalarm.FailureCause
	}{
		{"server changed", fmt.Errorf("%s: %w", secret, ade.ErrServerChanged), credentialalarm.FailureCauseServerChanged},
		{"account hint changed", fmt.Errorf("%s: %w", secret, ade.ErrAccountHintChanged), credentialalarm.FailureCauseAccountHintChanged},
		{"invalid", fmt.Errorf("%s: %w", secret, credentialalarm.ErrInvalid), credentialalarm.FailureCauseInvalid},
		{"deadline", fmt.Errorf("%s: %w", secret, context.DeadlineExceeded), credentialalarm.FailureCauseDeadline},
		{"lock timeout", pg("55P03"), credentialalarm.FailureCauseLockTimeout},
		{"serialization", pg("40001"), credentialalarm.FailureCauseSerialization},
		{"connection", pg("08006"), credentialalarm.FailureCauseConnection},
		{"database", pg("23505"), credentialalarm.FailureCauseDatabase},
		{"unknown", errors.New(secret), credentialalarm.FailureCauseOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			runner := &periodicMDMMaintenanceRunner{logger: slog.New(slog.NewJSONHandler(&logs, nil))}
			runner.logADETokenExpiryFailure(t.Context(), tc.err)
			var record map[string]any
			if err := json.Unmarshal(logs.Bytes(), &record); err != nil {
				t.Fatalf("log %q is not one JSON record: %v", logs.String(), err)
			}
			if record["msg"] != "MDM ADE token expiry alarm tick skipped" || record["level"] != "WARN" || record["error.type"] != string(tc.want) {
				t.Fatalf("record=%v, want fixed warning with error.type=%q", record, tc.want)
			}
			for _, leaked := range []string{"alice", "SECRET", "example.test", "report:", "deadline exceeded"} {
				if strings.Contains(logs.String(), leaked) {
					t.Fatalf("log %q leaks %q", logs.String(), leaked)
				}
			}
		})
	}
}
