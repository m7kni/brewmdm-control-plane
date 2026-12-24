package mdmcommandsuite

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	migrations "github.com/m7kni/brewmdm-control-plane/db/migrations"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMDMSettingsCommandsCanonicalAndActual057Upgrade(t *testing.T) {
	t.Parallel()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "058" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "057" || current.Steps[index].FromDigest != "5a8bf832cc88501ecd0709878b82caa9089a9123dc7ab8c2ba65581935376e81" {
		t.Fatal("expected assigned actual057 predecessor")
	}
	compressed, err := migrations.Files.ReadFile("snapshots/" + current.Steps[index].FromDigest + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = reader.Close(); err != nil {
		t.Fatal(err)
	}
	prior := appschema.Source{SQL: priorSQL, Digest: sha256.Sum256(priorSQL), Steps: current.Steps[:index]}
	if prior.HexDigest() != current.Steps[index].FromDigest {
		t.Fatal("snapshot content digest mismatch")
	}
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// The proof is about step 058's own schema: a later step may widen what
	// this producer admits, so apply the schema as of 058, not the latest one.
	schemaAt058 := current
	if index+1 < len(current.Steps) {
		schemaAt058 = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	for _, mode := range []string{"fresh", "actual057-forward058"} {
		t.Run(mode, func(t *testing.T) {
			h := testdb.StartEmpty(t)
			ctx := t.Context()
			if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
				t.Fatal(err)
			}
			actor, target, command := uuid.New(), uuid.New(), uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
			good := fmt.Sprintf(`{"schemaVersion":1,"commandUuid":%q,"command":"Settings","item":"DataRoaming"}`, command.String())
			insert := func(event string, user, device, subject any, data string, want string) {
				t.Helper()
				tx, err := h.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				_, err = tx.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`, event, user, device, subject, data)
				var pgerr *pgconn.PgError
				if want == "" {
					if err != nil {
						t.Fatalf("valid audit rejected: %v", err)
					}
				} else if !errors.As(err, &pgerr) || pgerr.Code != want {
					t.Fatalf("audit err=%v want SQLSTATE %s", err, want)
				}
			}
			oldEvents := func() {
				insert("foundation.started", nil, nil, nil, `{}`, "")
				insert("foundation.started", actor, nil, nil, `{}`, "23514")
				insert("foundation.started", nil, nil, nil, `{"enabled":false}`, "23514")
				insert("unknown.settings", actor, nil, target, `{}`, "23514")
			}
			oldEvents()
			insert("mdm.settings-command.requested", actor, nil, target, good, "23514")
			if _, err := h.ApplicationPool().Exec(ctx, `SELECT 1 FROM mdm_settings_command_receipts`); err == nil {
				t.Fatal("predecessor has new table")
			} else {
				var pgerr *pgconn.PgError
				if !errors.As(err, &pgerr) || pgerr.Code != "42P01" {
					t.Fatal(err)
				}
			}
			if mode == "fresh" {
				h.Reset(t)
			}
			if err := appschema.Apply(ctx, h.MigrationPool(), schemaAt058); err != nil {
				t.Fatal(err)
			}
			oldEvents()
			insert("mdm.settings-command.requested", actor, nil, target, good, "")
			for _, data := range []string{`{}`, `null`, `[]`, strings.Replace(good, `"DataRoaming"`, `"DeviceName"`, 1), strings.Replace(good, command.String(), uuid.Nil.String(), 1), strings.Replace(good, command.String(), strings.ToUpper(command.String()), 1), strings.TrimSuffix(good, "}") + `,"enabled":false}`, strings.TrimSuffix(good, "}") + `,"value":true}`, strings.Replace(good, `"schemaVersion":1`, `"schemaVersion":null`, 1), strings.Replace(good, `"command":"Settings"`, `"command":null`, 1)} {
				insert("mdm.settings-command.requested", actor, nil, target, data, "23514")
			}
			insert("mdm.settings-command.requested", nil, nil, target, good, "23514")
			insert("mdm.settings-command.requested", uuid.Nil, nil, target, good, "23514")
			insert("mdm.settings-command.requested", actor, uuid.New(), target, good, "23514")
			insert("mdm.settings-command.requested", actor, nil, nil, good, "23514")
			// The actual-parent event remains admitted and its closed facts remain intact.
			oldRemote := fmt.Sprintf(`{"schemaVersion":1,"commandUuid":%q,"command":"RestartDevice"}`, command.String())
			insert("mdm.remote-operation.requested", actor, nil, target, oldRemote, "")
			insert("mdm.remote-operation.requested", actor, nil, target, strings.TrimSuffix(oldRemote, "}")+`,"enabled":false}`, "23514")
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
				t.Fatal(err)
			}
			created := time.Now().UTC().Truncate(time.Microsecond)
			receipt := map[string]any{"enrolmentId": target.String(), "commandUuid": command.String(), "command": "Settings", "item": "PersonalHotspot", "state": "queued", "requestedAt": created.Format(time.RFC3339Nano)}
			raw, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			insertReceipt := func(body []byte, want string) {
				t.Helper()
				tx, err := h.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				digest := sha256.Sum256(body)
				_, err = tx.Exec(ctx, `INSERT INTO mdm_settings_command_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$1,$3,$4)`, digest[:], actor, body, created)
				var pgerr *pgconn.PgError
				if want == "" {
					if err != nil {
						t.Fatalf("receipt rejected: %v", err)
					}
				} else if !errors.As(err, &pgerr) || pgerr.Code != want {
					t.Fatalf("receipt err=%v want=%s", err, want)
				}
			}
			insertReceipt(raw, "")
			// JSON trailing whitespace preserves semantics while exercising the actual
			// materialized byte CHECK at the sole limit, not SQL-text matching.
			// #nosec G115 -- the strict limits reader proves n < MaxInt.
			padded := append(append([]byte{}, raw...), bytes.Repeat([]byte{' '}, int(limits.ReceiptBytes)-len(raw))...)
			insertReceipt(padded, "")
			insertReceipt(append(padded, ' '), "23514")
			receipt["enabled"] = false
			invalid, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			insertReceipt(invalid, "23514")
		})
	}
}
