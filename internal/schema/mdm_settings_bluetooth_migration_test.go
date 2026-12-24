package schema_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The step is chosen by its own text, which names its task, so the proof
// follows the step when the landing order assigns its ID.
const settingsBluetoothMarker = "-- #2915 AC3: the Settings producer also admits the Bluetooth item."

func TestMDMSettingsBluetoothMigrationAdmitsTheItemInReceiptsAndAudit(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte(settingsBluetoothMarker)) {
			if index >= 0 {
				t.Fatalf("steps %s and %s both carry the marker", current.Steps[index].ID, step.ID)
			}
			index = i
		}
	}
	if index < 0 {
		t.Fatal("the Settings Bluetooth migration is missing")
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
	wantCode := func(err error, code string) {
		t.Helper()
		var dbErr *pgconn.PgError
		if !errors.As(err, &dbErr) || dbErr.Code != code {
			t.Fatalf("expected SQLSTATE %s, got %v", code, err)
		}
	}
	actor, enrolment := uuid.New(), uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	created := time.Now().UTC().Truncate(time.Microsecond)
	insertReceipt := func(item string) error {
		raw, err := json.Marshal(map[string]any{"enrolmentId": enrolment.String(), "commandUuid": uuid.NewString(), "command": "Settings", "item": item, "state": "queued", "requestedAt": created.Format(time.RFC3339Nano)})
		if err != nil {
			t.Fatal(err)
		}
		digest := uuid.New()
		key := append(digest[:], digest[:]...)
		_, err = app.Exec(ctx, `INSERT INTO mdm_settings_command_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$1,$3,$4)`, key, actor, raw, created)
		return err
	}
	insertAudit := func(item string) error {
		raw, err := json.Marshal(map[string]any{"schemaVersion": 1, "commandUuid": uuid.NewString(), "command": "Settings", "item": item})
		if err != nil {
			t.Fatal(err)
		}
		_, err = app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.settings-command.requested',$1,$2,clock_timestamp(),$3::jsonb)`, actor, enrolment, string(raw))
		return err
	}
	// The predecessor admits the earlier items and refuses Bluetooth.
	if err := insertReceipt("Wallpaper"); err != nil {
		t.Fatal(err)
	}
	if err := insertAudit("Wallpaper"); err != nil {
		t.Fatal(err)
	}
	wantCode(insertReceipt("Bluetooth"), "23514")
	wantCode(insertAudit("Bluetooth"), "23514")

	fingerprinttest.Apply(ctx, t, h, target)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	for _, item := range []string{"DataRoaming", "PersonalHotspot", "DeviceName", "TimeZone", "Wallpaper", "Bluetooth"} {
		if err := insertReceipt(item); err != nil {
			t.Fatalf("Settings %s receipt: %v", item, err)
		}
		if err := insertAudit(item); err != nil {
			t.Fatalf("Settings %s audit: %v", item, err)
		}
	}
	wantCode(insertReceipt("bluetooth"), "23514")
	wantCode(insertAudit("bluetooth"), "23514")
}
