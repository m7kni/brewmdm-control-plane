package schema_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The step is chosen by its own text, which names its task, so the proof
// follows the step when the landing order assigns its ID.
const settingsDeviceCommandsMarker = "-- BMC-0135.08: the Settings producer also admits DeviceName, TimeZone and"

func TestMDMSettingsDeviceCommandsMigrationWidensClosedReceiptsAndAudit(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte(settingsDeviceCommandsMarker)) {
			if index >= 0 {
				t.Fatalf("steps %s and %s both carry the marker", current.Steps[index].ID, step.ID)
			}
			index = i
		}
	}
	if index < 0 {
		t.Fatal("the Settings device-commands migration is missing")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := migration.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	capture := func(sql string) string {
		t.Helper()
		var data string
		if err := migration.QueryRow(ctx, sql).Scan(&data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	wantCode := func(err error, code string) {
		t.Helper()
		var dbErr *pgconn.PgError
		if !errors.As(err, &dbErr) || dbErr.Code != code {
			t.Fatalf("expected SQLSTATE %s, got %v", code, err)
		}
	}
	actor, enrolment := uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	created := time.Now().UTC().Truncate(time.Microsecond)
	receipt := func(command string, item any) []byte {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"enrolmentId": enrolment.String(), "commandUuid": uuid.NewString(), "command": command, "item": item, "state": "queued", "requestedAt": created.Format(time.RFC3339Nano)})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	insertReceipt := func(body []byte) error {
		digest := uuid.New()
		key := append(digest[:], digest[:]...)
		_, err := app.Exec(ctx, `INSERT INTO mdm_settings_command_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$1,$3,$4)`, key, actor, body, created)
		return err
	}
	audit := func(command string, item any) string {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"schemaVersion": 1, "commandUuid": uuid.NewString(), "command": command, "item": item})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	insertAudit := func(data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.settings-command.requested',$1,$2,clock_timestamp(),$3::jsonb)`, actor, enrolment, data)
		return err
	}
	// The predecessor admits only the two booleans; its rows must survive.
	if err := insertReceipt(receipt("Settings", "DataRoaming")); err != nil {
		t.Fatal(err)
	}
	if err := insertAudit(audit("Settings", "PersonalHotspot")); err != nil {
		t.Fatal(err)
	}
	wantCode(insertReceipt(receipt("Settings", "DeviceName")), "23514")
	wantCode(insertAudit(audit("RefreshCellularPlans", nil)), "23514")
	const custody = `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY idempotency_digest) FROM mdm_settings_command_receipts r),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM audit_events a WHERE event_type='mdm.settings-command.requested'))::text`
	const ledgerQuery = `SELECT jsonb_agg(to_jsonb(m) ORDER BY id)::text FROM brewmdm_schema_migrations m`
	before, previousLedger := capture(custody), capture(ledgerQuery)

	// Interrupt after the constraint swap but before bookkeeping commits: the
	// whole step rolls back, then the unmodified step applies.
	exec(`CREATE FUNCTION fixture_fail_settings_ledger() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname='mdm_settings_command_receipt_check' AND pg_get_constraintdef(oid) LIKE '%RefreshCellularPlans%') THEN
  RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='synthetic settings ledger refusal after DDL';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER fixture_fail_settings_ledger BEFORE INSERT ON brewmdm_schema_migrations
FOR EACH ROW EXECUTE FUNCTION fixture_fail_settings_ledger()`)
	var pgErr *pgconn.PgError
	if err := appschema.Apply(ctx, migration, target); !errors.As(err, &pgErr) || pgErr.Message != "synthetic settings ledger refusal after DDL" {
		t.Fatalf("apply did not reach the synthetic ledger refusal: %v", err)
	}
	assertStateDigest(ctx, t, h, predecessor.HexDigest())
	if capture(ledgerQuery) != previousLedger || capture(custody) != before {
		t.Fatal("failed migration changed the prior ledger or Settings custody")
	}
	wantCode(insertReceipt(receipt("Settings", "DeviceName")), "23514")
	exec(`DROP TRIGGER fixture_fail_settings_ledger ON brewmdm_schema_migrations; DROP FUNCTION fixture_fail_settings_ledger()`)

	fingerprinttest.Apply(ctx, t, h, target)
	appliedLedger := capture(ledgerQuery)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if capture(ledgerQuery) != appliedLedger || capture(custody) != before {
		t.Fatal("apply or repeat apply changed Settings custody or restamped the ledger")
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	for _, item := range []string{"DataRoaming", "PersonalHotspot", "DeviceName", "TimeZone", "Wallpaper"} {
		if err := insertReceipt(receipt("Settings", item)); err != nil {
			t.Fatalf("Settings %s receipt: %v", item, err)
		}
		if err := insertAudit(audit("Settings", item)); err != nil {
			t.Fatalf("Settings %s audit: %v", item, err)
		}
	}
	for _, command := range []string{"RefreshCellularPlans", "ClearRestrictionsPassword"} {
		if err := insertReceipt(receipt(command, nil)); err != nil {
			t.Fatalf("%s receipt: %v", command, err)
		}
		if err := insertAudit(audit(command, nil)); err != nil {
			t.Fatalf("%s audit: %v", command, err)
		}
	}
	refused := []struct {
		command string
		item    any
	}{
		{"Settings", nil}, {"Settings", "VoiceRoaming"}, {"Settings", "SoftwareUpdateSettings"}, {"Settings", 1},
		{"RefreshCellularPlans", "DataRoaming"}, {"ClearRestrictionsPassword", ""}, {"ClearPasscode", nil}, {"settings", "DataRoaming"},
	}
	for _, tc := range refused {
		wantCode(insertReceipt(receipt(tc.command, tc.item)), "23514")
		wantCode(insertAudit(audit(tc.command, tc.item)), "23514")
	}
	// A value never reaches the audit row or the receipt.
	withValue := fmt.Sprintf(`{"schemaVersion":1,"commandUuid":%q,"command":"Settings","item":"DeviceName","deviceName":"Lab"}`, uuid.NewString())
	wantCode(insertAudit(withValue), "23514")
	var withURL map[string]any
	if err := json.Unmarshal(receipt("RefreshCellularPlans", nil), &withURL); err != nil {
		t.Fatal(err)
	}
	withURL["esimServerUrl"] = "https://carrier.example.test/"
	raw, err := json.Marshal(withURL)
	if err != nil {
		t.Fatal(err)
	}
	wantCode(insertReceipt(raw), "23514")
}
