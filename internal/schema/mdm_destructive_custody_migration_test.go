package schema_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 072 starts at the exact 071 schema. It pins the sealed-body cleanup trigger
// function's search path and refuses a destructive command payload that is not
// an XML plist or names a PIN or UnlockToken key; other request types and
// secret-free destructive payloads are unaffected.
func TestDestructiveCustodyMigration072ExtendsExact071(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "072" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "071" {
		t.Fatal("072 requires immutable 071 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("072 predecessor is not the exact 071 schema")
	}
	marker := []byte("mdm_commands_destructive_secret_free_check")
	if bytes.Contains(prior.SQL, marker) || !bytes.Contains(target.SQL, marker) {
		t.Fatal("072 is not the destructive custody step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)

	app, owner := h.ApplicationPool(), h.MigrationPool()
	plist := func(command string) []byte {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<plist version="1.0"><dict><key>Command</key><dict>` + command + `</dict></dict></plist>`)
	}
	insert := func(requestType string, payload []byte) error {
		id := uuid.New()
		_, err := app.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 day')`, id, id.String(), requestType, payload)
		return err
	}
	pinLock := plist(`<key>RequestType</key><string>DeviceLock</string><key>PIN</key><string>000000</string>`)
	// 071 stored whatever the application wrote; this is the gap 072 closes.
	if err = insert("DeviceLock", pinLock); err != nil {
		t.Fatalf("071 refused a PIN-bearing Lock before 072: %v", err)
	}
	var config string
	if err = owner.QueryRow(ctx, `SELECT COALESCE(array_to_string(proconfig, ','), '') FROM pg_proc WHERE proname='mdm_sealed_command_bodies_drop_undeliverable'`).Scan(&config); err != nil || config != "" {
		t.Fatalf("071 trigger function config=%q err=%v", config, err)
	}

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 072 catalog differs from a fresh install")
	}
	if err = owner.QueryRow(ctx, `SELECT COALESCE(array_to_string(proconfig, ','), '') FROM pg_proc WHERE proname='mdm_sealed_command_bodies_drop_undeliverable'`).Scan(&config); err != nil || config != "search_path=pg_catalog" {
		t.Fatalf("072 trigger function config=%q err=%v", config, err)
	}
	var executable bool
	if err = owner.QueryRow(ctx, `SELECT has_function_privilege('public', 'public.mdm_sealed_command_bodies_drop_undeliverable()', 'EXECUTE')`).Scan(&executable); err != nil || executable {
		t.Fatalf("PUBLIC may execute the trigger function=%t err=%v", executable, err)
	}
	for name, payload := range map[string]struct {
		requestType string
		raw         []byte
	}{
		"Mac Lock PIN":            {"DeviceLock", pinLock},
		"Erase PIN":               {"EraseDevice", plist(`<key>RequestType</key><string>EraseDevice</string><key>PIN</key><string>000000</string>`)},
		"ClearPasscode token":     {"ClearPasscode", plist(`<key>RequestType</key><string>ClearPasscode</string><key>UnlockToken</key><data>AAAA</data>`)},
		"Lock with token key":     {"DeviceLock", plist(`<key>RequestType</key><string>DeviceLock</string><key>UnlockToken</key><data>AAAA</data>`)},
		"binary plist Lock":       {"DeviceLock", []byte("bplist00\xd1\x01\x02")},
		"bare text ClearPasscode": {"ClearPasscode", []byte("ClearPasscode")},
	} {
		if err := insert(payload.requestType, payload.raw); err == nil {
			t.Errorf("%s: secret-bearing destructive payload admitted", name)
		}
	}
	for name, payload := range map[string]struct {
		requestType string
		raw         []byte
	}{
		"secret-free Lock":          {"DeviceLock", plist(`<key>RequestType</key><string>DeviceLock</string><key>Message</key><string>Enter the PIN you were given</string>`)},
		"Erase":                     {"EraseDevice", plist(`<key>RequestType</key><string>EraseDevice</string><key>ObliterationBehavior</key><string>DoNotObliterate</string>`)},
		"ClearPasscode placeholder": {"ClearPasscode", plist(`<key>RequestType</key><string>ClearPasscode</string>`)},
		"unrelated binary":          {"DeviceInformation", []byte("x")},
	} {
		if err := insert(payload.requestType, payload.raw); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	var definition string
	if err = owner.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='mdm_commands_destructive_secret_free_check'`).Scan(&definition); err != nil || !strings.Contains(definition, "NOT VALID") {
		t.Fatalf("constraint=%s err=%v", definition, err)
	}
}
