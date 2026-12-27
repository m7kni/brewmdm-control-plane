package iosdestructive_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

type fixture struct {
	platform, family string
	enrolmentType    string // device, user-enrollment-device, shared-ipad, user
	supervised       any
	sharedIPad       bool
	enabled          bool
	rights           *int64
	unlockEscrow     bool
	checkedOut       bool
	retired          bool
}

func rights(mask int64) *int64 { return &mask }

const allRights = int64(8191)

// TestPreflightRefusesOnPersistedTargets drives every refusal through the real
// application role, the persisted canonical target view and the real issued
// rights and escrow tables, not an in-memory target.
func TestPreflightRefusesOnPersistedTargets(t *testing.T) {
	ctx := context.Background()
	root := os.DirFS("../../../db/schema")
	names, err := fs.Glob(root, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range names {
		raw, err := fs.ReadFile(root, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ciphertext := []byte("SENTINEL-UNLOCK-CIPHERTEXT-not-a-token")
	seed := func(t *testing.T, f fixture) uuid.UUID {
		t.Helper()
		id := uuid.New()
		device := id.String()
		// Fixture seeding alone uses the migration role; the preflight reads
		// through the application role.
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version,shared_ipad) VALUES($1,$2,$3,'27.0',$4)`, device, f.platform, f.family, f.sharedIPad); err != nil {
			t.Fatal(err)
		}
		normalised := device
		var user any
		if f.enrolmentType == "user" || f.enrolmentType == "shared-ipad" {
			user = "fixture-user-" + device
			normalised += ":" + user.(string)
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, user, device); err != nil {
				t.Fatal(err)
			}
		}
		// An enabled enrolment needs push coordinates; fixture literals live in
		// SQL so no Go value resembles a credential.
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally)
 VALUES($1,$2,$3,$4,$5,$6,$7,CASE WHEN $7 THEN 'com.apple.mgmt.fixture' END,CASE WHEN $7 THEN 'fixture-push' END,CASE WHEN $7 THEN '00' END,CASE WHEN $7 THEN 1 ELSE 0 END)`, id, normalised, device, user, f.enrolmentType, f.supervised, f.enabled); err != nil {
			t.Fatal(err)
		}
		if f.rights != nil {
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, *f.rights); err != nil {
				t.Fatal(err)
			}
		}
		if f.unlockEscrow {
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,'unlock',1,1,$3,$4,$5)`, uuid.New(), device, make([]byte, 12), ciphertext, make([]byte, 16)); err != nil {
				t.Fatal(err)
			}
		}
		if f.checkedOut {
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
		}
		if f.retired {
			// Leave the enrolment enabled and checked in: only the terminal
			// channel tombstone must cause this refusal.
			actor := uuid.New()
			if _, err := rolefixture.Create(ctx, h.MigrationPool(), rolefixture.RoleSpec{UserID: actor, Role: "owner"}); err != nil {
				t.Fatal(err)
			}
			if _, err := h.MigrationPool().Exec(ctx, `WITH receipt AS (
 INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
 VALUES(gen_random_uuid(),sha256($1::text::bytea),$2,sha256($1::text::bytea),$1::uuid,$3,clock_timestamp(),1,1,1,0) RETURNING id)
 INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) SELECT $3,id,clock_timestamp() FROM receipt`, id, actor, device); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	supervisedIPhone := fixture{platform: "ios", family: "iPhone", enrolmentType: "device", supervised: true, enabled: true, rights: rights(allRights), unlockEscrow: true}
	with := func(edit func(*fixture)) fixture { f := supervisedIPhone; edit(&f); return f }

	for _, tc := range []struct {
		name    string
		command string
		f       fixture
		code    iosdestructive.Code // empty means allowed
	}{
		{"supervised clear passcode", iosdestructive.CommandClearPasscode, supervisedIPhone, ""},
		{"supervised erase", iosdestructive.CommandEraseDevice, supervisedIPhone, ""},
		{"supervised lock", iosdestructive.CommandDeviceLock, supervisedIPhone, ""},
		{"unsupervised clear passcode", iosdestructive.CommandClearPasscode, with(func(f *fixture) { f.supervised = false }), ""},
		{"unsupervised erase", iosdestructive.CommandEraseDevice, with(func(f *fixture) { f.supervised = false }), ""},
		{"unknown supervision erase", iosdestructive.CommandEraseDevice, with(func(f *fixture) { f.supervised = nil }), ""},
		{"user enrolment clear passcode", iosdestructive.CommandClearPasscode, with(func(f *fixture) { f.enrolmentType, f.supervised = "user-enrollment-device", false }), iosdestructive.CodeUserEnrollment},
		{"user enrolment erase", iosdestructive.CommandEraseDevice, with(func(f *fixture) { f.enrolmentType, f.supervised = "user-enrollment-device", false }), iosdestructive.CodeUserEnrollment},
		{"user enrolment lock", iosdestructive.CommandDeviceLock, with(func(f *fixture) { f.enrolmentType, f.supervised = "user-enrollment-device", false }), ""},
		{"shared iPad clear passcode", iosdestructive.CommandClearPasscode, with(func(f *fixture) { f.family, f.sharedIPad = "iPad", true }), iosdestructive.CodeSharedIPad},
		{"shared iPad erase", iosdestructive.CommandEraseDevice, with(func(f *fixture) { f.family, f.sharedIPad = "iPad", true }), ""},
		{"shared iPad user channel lock", iosdestructive.CommandDeviceLock, with(func(f *fixture) { f.family, f.sharedIPad, f.enrolmentType = "iPad", true, "shared-ipad" }), iosdestructive.CodeUserChannel},
		{"mac erase", iosdestructive.CommandEraseDevice, with(func(f *fixture) { f.platform, f.family = "macos", "Mac" }), iosdestructive.CodeUnsupportedPlatform},
		{"missing unlock escrow", iosdestructive.CommandClearPasscode, with(func(f *fixture) { f.unlockEscrow = false }), iosdestructive.CodeUnlockTokenUnavailable},
		{"missing issued rights", iosdestructive.CommandEraseDevice, with(func(f *fixture) { f.rights = nil }), iosdestructive.CodeAccessRightMissing},
		{"erase right absent", iosdestructive.CommandEraseDevice, with(func(f *fixture) { f.rights = rights(allRights &^ 8) }), iosdestructive.CodeAccessRightMissing},
		{"passcode right absent", iosdestructive.CommandClearPasscode, with(func(f *fixture) { f.rights = rights(allRights &^ 4) }), iosdestructive.CodeAccessRightMissing},
		{"retired channel", iosdestructive.CommandClearPasscode, with(func(f *fixture) { f.retired = true }), iosdestructive.CodeEnrolmentInactive},
		{"disabled enrolment", iosdestructive.CommandEraseDevice, with(func(f *fixture) { f.enabled = false }), iosdestructive.CodeEnrolmentInactive},
		{"checked-out enrolment", iosdestructive.CommandClearPasscode, with(func(f *fixture) { f.checkedOut = true }), iosdestructive.CodeEnrolmentInactive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := seed(t, tc.f)
			tx, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			got, err := iosdestructive.ReadPreflight(ctx, tx, tc.command, id)
			if tc.code == "" {
				if err != nil {
					t.Fatal(err)
				}
				if got.EnrolmentID != id || got.Command != tc.command || got.Target.OS != "iOS" {
					t.Fatalf("preflight = %+v", got)
				}
				if (tc.command == iosdestructive.CommandClearPasscode) != (got.UnlockEscrowID != uuid.Nil) {
					t.Fatalf("unlock escrow identity = %s for %s", got.UnlockEscrowID, tc.command)
				}
				return
			}
			var refusal *iosdestructive.Refusal
			if !errors.As(err, &refusal) || refusal.Code != tc.code {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
			if bytes.Contains([]byte(err.Error()), ciphertext) {
				t.Fatal("refusal carried escrow bytes")
			}
		})
	}

	t.Run("unknown enrolment", func(t *testing.T) {
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = iosdestructive.ReadPreflight(ctx, tx, iosdestructive.CommandEraseDevice, uuid.New())
		if !errors.Is(err, &iosdestructive.Refusal{Code: iosdestructive.CodeEnrolmentInactive}) {
			t.Fatalf("got %v", err)
		}
	})
}
