package adesync

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func database(t *testing.T) (*testdb.Harness, *PostgresStore) {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	store, err := NewPostgresStore(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	return h, store
}
func TestPostgresSyncDedupeLatestWinsAndPrecision(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	calls := 0
	s, err := New(wireClient(t, func(*http.Request) (*http.Response, error) {
		calls++
		switch calls {
		case 1:
			return reply(200, page("FULL", false, `{"serial_number":"A","model":"full"},{"serial_number":"B"}`)), nil
		case 2:
			return reply(200, page("PAGE2", true, `{"serial_number":"A","model":"first","op_type":"modified","op_date":"2030-01-01T00:00:01.123456789Z"}`)), nil
		case 3:
			// The older operation arrives LAST, so an arrival-only upsert cannot
			// accidentally satisfy the chronological latest-wins assertion.
			return reply(200, page("SAVED", false, `{"serial_number":"A","model":"last","op_type":"modified","op_date":"2030-01-01T00:00:01.123456789Z"},{"serial_number":"A","model":"older","op_type":"modified","op_date":"2030-01-01T00:00:01.123456788Z"},{"serial_number":"B","op_type":"deleted","op_date":"2030-01-01T00:00:02Z"}`)), nil
		default:
			t.Fatal("unexpected wire exchange")
			return nil, nil
		}
	}), store, Binding{"server", "v1"}, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return fixtureNow }
	full, err := s.SyncWithSummary(ctx)
	if err != nil || full.Mode != "full" || full.Pages != 1 || full.DevicesSeen != 2 || full.ReadbackRowsWritten != 2 {
		t.Fatal("full sync summary did not count real writes", err)
	}
	incremental, err := s.SyncWithSummary(ctx)
	if err != nil || incremental.Mode != "incremental" || incremental.Pages != 2 || incremental.DevicesSeen != 4 || incremental.ReadbackRowsWritten != 3 {
		t.Fatal("incremental summary counted an older rejected projection as a readback write", err)
	}
	var count int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_device_operations WHERE serial_number='A'`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("operation identity collapsed distinct nanoseconds or repeated duplicate: count=%d err=%v", count, err)
	}
	var model string
	var nanos int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT document->>'model',effective_nanosecond FROM mdm_ade_devices WHERE server_id='server' AND serial_number='A'`).Scan(&model, &nanos); err != nil || model != "last" || nanos != 123456789 {
		t.Fatalf("latest projection lost chronology or duplicate correction: model=%s nanos=%d err=%v", model, nanos, err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT document->>'model' FROM mdm_ade_device_operations WHERE serial_number='A' AND op_date='2030-01-01T00:00:01.123456789Z'`).Scan(&model); err != nil || model != "last" {
		t.Fatal("operation duplicate did not retain last appearance")
	}
	var deleted bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT deleted FROM mdm_ade_devices WHERE serial_number='B'`).Scan(&deleted); err != nil || !deleted {
		t.Fatal("deleted operation not projected")
	}
	var saved string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT cursor_value FROM mdm_ade_sync_state WHERE server_id='server'`).Scan(&saved); err != nil || saved != "SAVED" {
		t.Fatal("database checkpoint missing")
	}
}
func TestPostgresFullRefetchIsAtomicAndServerScoped(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := Binding{"server", "v1"}
	tx, err := store.BeginSync(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Apply(ctx, []ade.Device{{SerialNumber: "KEEP"}}, fixtureNow); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx, Cursor{"OLD", fixtureNow}); err != nil {
		t.Fatal(err)
	}
	tx.Close(ctx)
	calls := 0
	s, err := New(wireClient(t, func(_ *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return reply(200, page("TEMP", true, `{"serial_number":"TEMP","op_type":"added","op_date":"2030-01-01T00:00:01Z"}`)), nil
		}
		if calls == 2 {
			return reply(400, `{"error":"INVALID_CURSOR"}`), nil
		}
		return reply(200, page("FRESH", false, `{"serial_number":"NEW"}`)), nil
	}), store, b, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return fixtureNow }
	summary, err := s.SyncWithSummary(ctx)
	if err != nil || summary.Mode != "full" || !summary.CursorResetRetry || summary.Pages != 1 || summary.DevicesSeen != 1 || summary.ReadbackRowsWritten != 1 {
		t.Fatal("reset summary included rolled-back pages or writes", err)
	}
	var count int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_devices WHERE server_id='server' AND serial_number IN ('KEEP','TEMP')`).Scan(&count); err != nil || count != 0 {
		t.Fatal("expired run or absent full-refetch device retained")
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_device_operations WHERE serial_number='TEMP'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed incremental run left durable operation")
	}
	// An abandoned full refetch must leave the previously committed dataset and
	// cursor untouched. Credential generation changes must start from full fetch.
	tx, err = store.BeginSync(ctx, Binding{"server", "v2"})
	if err != nil {
		t.Fatal(err)
	}
	if tx.Cursor().Value != "" {
		t.Fatal("new credential generation reused predecessor cursor")
	}
	if tx.Reset(ctx) != nil {
		t.Fatal("reset failed")
	}
	tx.Close(ctx)
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_devices WHERE server_id='server' AND serial_number='NEW'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("abandoned refetch removed committed projection")
	}
	other, err := store.BeginSync(ctx, Binding{"other-server", "v1"})
	if err != nil {
		t.Fatal(err)
	}
	if other.Cursor().Value != "" {
		t.Fatal("cross-server checkpoint reused")
	}
	other.Close(ctx)
	if _, err = h.DeliveryPool().Exec(ctx, `SELECT * FROM mdm_ade_devices`); err == nil {
		t.Fatal("delivery role read ADE serial inventory")
	}
}
func TestPostgresProfileAndAssignmentPersistence(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := Binding{"server", "v1"}
	tx, err := store.BeginSync(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Apply(ctx, []ade.Device{{SerialNumber: "A"}, {SerialNumber: "B"}, {SerialNumber: "C"}}, fixtureNow); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx, Cursor{"CURSOR", fixtureNow}); err != nil {
		t.Fatal(err)
	}
	tx.Close(ctx)
	calls := 0
	client := wireClient(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/profile" {
			return reply(200, `{"profile_uuid":"profile"}`), nil
		}
		calls++
		if calls == 1 {
			return reply(200, `{"profile_uuid":"profile","devices":{"A":"THROTTLED","B":"NOT_ACCESSIBLE","C":"FAILED"}}`), nil
		}
		var state string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_ade_profile_assignments WHERE serial_number='A'`).Scan(&state); err != nil || state != "THROTTLED" {
			t.Fatal("THROTTLED not committed before retry")
		}
		return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
	})
	s, err := New(client, store, b, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	s.wait = func(context.Context, time.Duration) error { return nil }
	id, err := s.Define(ctx, Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "Constructed profile", IsMDMRemovable: true, SkipSetupItems: []string{"LiquidGlass"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Assign(ctx, id, []string{"A", "B", "C"}); err != nil {
		t.Fatal(err)
	}
	for serial, want := range map[string]string{"A": "SUCCESS", "B": "NOT_ACCESSIBLE", "C": "FAILED"} {
		var state string
		if err = h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_ade_profile_assignments WHERE serial_number=$1`, serial).Scan(&state); err != nil || state != want {
			t.Fatal("documented assignment result not persisted")
		}
	}
	if err = store.CheckAssignment(ctx, Binding{"other-server", "v1"}, id, []string{"A"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("cross-server assignment permitted")
	}
	if err = store.CheckAssignment(ctx, b, id, []string{"ABSENT"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown device assignment permitted")
	}
	var raw []byte
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT definition FROM mdm_ade_profiles WHERE server_id='server' AND profile_uuid='profile'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var p ade.ProfileDefinition
	if json.Unmarshal(raw, &p) != nil || p.URL != "https://control.example.invalid/mdm/v1/ade/enroll" {
		t.Fatal("frozen enrollment URL not persisted")
	}
}
