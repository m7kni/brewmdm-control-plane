package schema_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestHistoryContractsMigration333(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	prior, index := auditSchemaAt(t, current, "333")
	if prior.HexDigest() != "92ff4b1b77c8c55527de9c2fbb9edcdd5d5b1552480f957a38ad8d7a0a2e785b" {
		t.Fatal("unexpected history predecessor")
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	owner, app := h.MigrationPool(), h.ApplicationPool()

	// Recreate the prior NOT VALID state around synthetic rows, with both
	// original definitions back in place before applying the immutable step.
	var restore []string
	for _, name := range []string{"mdm_commands_filevault_sealed_body_check", "mdm_commands_destructive_secret_free_check"} {
		definition := chainText(ctx, t, owner, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
 WHERE conrelid='mdm_commands'::regclass AND conname=$1 AND NOT convalidated`, name)
		quoted := pgx.Identifier{name}.Sanitize()
		mustExec(ctx, t, owner, `ALTER TABLE mdm_commands DROP CONSTRAINT `+quoted)
		restore = append(restore, `ALTER TABLE mdm_commands ADD CONSTRAINT `+quoted+` `+definition)
	}
	const empty = `<?xml version="1.0"?><plist version="1.0"><dict/></plist>`
	const marker = `BREWMDM-SEALED:RotateFileVaultKey`
	const sealed = `<?xml version="1.0"?><dict><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict></dict>`
	const lock = `<?xml version="1.0"?><dict><key>RequestType</key><string>DeviceLock</string></dict>`
	rows := []struct{ kind, before, after string }{
		{"DeviceLock", `<?xml version="1.0"?><dict><key>PIN</key><string>example</string></dict>`, empty},
		{"EraseDevice", `<?xml version="1.0"?><dict><key>ReturnToService</key><dict/></dict>`, empty},
		{"ClearPasscode", `legacy`, empty},
		{"RotateFileVaultKey", `<dict><key>FileVaultUnlock</key><string>example</string></dict>`, marker},
		{"DeviceInformation", `<dict><key>FileVaultUnlock</key><string>example</string></dict>`, empty},
		{"DeviceLock", lock, lock}, {"RotateFileVaultKey", marker, marker}, {"RotateFileVaultKey", sealed, sealed},
		{"DeviceInformation", `unchanged`, `unchanged`},
	}
	ids := make([]uuid.UUID, len(rows))
	for i, row := range rows {
		ids[i] = uuid.New()
		mustExec(ctx, t, app, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES($1,$2,$3,$4,now()-interval '1 day')`, ids[i], ids[i].String(), row.kind, []byte(row.before))
	}
	for _, statement := range restore {
		mustExec(ctx, t, owner, statement)
	}
	actor := uuid.New()
	seedMigrationOwner(t, h, actor)
	const preassign = `INSERT INTO audit_events(actor_user_id,subject_id,event_type,occurred_at,data)
 VALUES($1,$1,'user.preassigned',now(),$2)`
	mustExec(ctx, t, app, preassign, actor, `{"role":"legacy"}`)
	history := storedAuditEvents(ctx, t, h)
	fingerprinttest.Apply(ctx, t, h, auditSchemaAfter(t, current, index))
	if storedAuditEvents(ctx, t, h) != history {
		t.Error("prior audit rows changed")
	}
	for _, data := range []string{`{"role":"admin"}`, `{"role":"operator"}`, `{"role":"auditor"}`, `{"customRoleId":"00000009-0000-4000-8000-000000000009"}`} {
		mustExec(ctx, t, app, preassign, actor, data)
	}
	_, err := app.Exec(ctx, preassign, actor, `{"role":"legacy"}`)
	requireReaderSetError(t, "preassigned preset", err, "23514", "audit_events_user_preassigned_check", "")
	for i, row := range rows {
		if got := chainText(ctx, t, app, `SELECT convert_from(raw_payload,'UTF8') FROM mdm_commands
 WHERE id=$1 AND command_uuid=$2 AND request_type=$3 AND expires_at<now()`, ids[i], ids[i].String(), row.kind); got != row.after {
			t.Errorf("unexpected %s payload at row %d", row.kind, i)
		}
	}
}
