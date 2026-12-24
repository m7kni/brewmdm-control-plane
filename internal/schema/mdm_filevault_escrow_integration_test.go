package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

func TestFileVaultEscrowDatabaseGuards(t *testing.T) {
	ctx := context.Background()
	harness := startEmptyParallel(t)
	source, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	pool := harness.MigrationPool()
	for _, test := range []struct {
		name, generation, version string
	}{
		{"bad DEK generation", "2", "1"},
		{"bad AAD version", "1", "2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, `INSERT INTO mdm_filevault_escrow_keys
                (id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag)
                VALUES (gen_random_uuid(),1,'active',$1,$2,`+test.generation+`,`+test.version+`,$3,$4,$5)`,
				[]byte{1}, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 12), []byte{4}, bytes.Repeat([]byte{5}, 16))
			requireCheckViolation(t, err)
		})
	}
	for _, table := range []string{"mdm_filevault_prk_escrow", "mdm_sealed_command_bodies"} {
		for _, test := range []struct {
			name, generation, version string
		}{
			{"bad DEK generation", "2", "1"},
			{"bad AAD version", "1", "2"},
		} {
			t.Run(table+"/"+test.name, func(t *testing.T) {
				var query string
				args := []any{bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 12), []byte{4}, bytes.Repeat([]byte{5}, 16)}
				if table == "mdm_filevault_prk_escrow" {
					query = `INSERT INTO mdm_filevault_prk_escrow
                    (id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,
                     dek_generation,aad_version,nonce,ciphertext,tag,state)
                    VALUES (gen_random_uuid(),'unbound-test',gen_random_uuid(),1,'security_info',gen_random_uuid(),gen_random_uuid(),$1,` +
						test.generation + `,` + test.version + `,$2,$3,$4,'current')`
				} else {
					args = args[1:]
					query = `INSERT INTO mdm_sealed_command_bodies
                    (queue_id,command_id,dek_generation,aad_version,nonce,ciphertext,tag)
                    VALUES (gen_random_uuid(),gen_random_uuid(),` +
						test.generation + `,` + test.version + `,$1,$2,$3)`
				}
				_, err := pool.Exec(ctx, query, args...)
				requireCheckViolation(t, err)
			})
		}
	}

	for _, test := range []struct {
		name, request string
		body          []byte
		refused       bool
	}{
		{"plain password", "SecurityInfo", []byte(`<?xml><key>FileVaultUnlock</key><dict><key>Password</key><string>SECRET</string></dict>`), true},
		{"split sealed marker", "RotateFileVaultKey", []byte(`<?xml><dict><key>FileVaultUnlock</key><string>SECRET</string><key>Unrelated</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict></dict>`), true},
		{"private export", "RotateFileVaultKey", []byte(`<?xml><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict><key>PrivateKeyExport</key>`), true},
		{"binary rotate", "RotateFileVaultKey", append([]byte{0xff}, []byte(`<key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict>`)...), true},
		{"non UTF8 without marker", "SecurityInfo", []byte{0xff, 0xfe}, false},
		{"non UTF8 with sealed marker", "RotateFileVaultKey", append([]byte(`<?xml><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict>`), 0xff), false},
		// Fragment 1089: the rotation producer's exact sealed placeholder, and
		// nothing that merely resembles it.
		{"rotation sealed placeholder", "RotateFileVaultKey", []byte("BREWMDM-SEALED:RotateFileVaultKey"), false},
		{"rotation placeholder with trailing byte", "RotateFileVaultKey", []byte("BREWMDM-SEALED:RotateFileVaultKey\n"), true},
		{"rotation placeholder with password", "RotateFileVaultKey", []byte("BREWMDM-SEALED:RotateFileVaultKey<key>FileVaultUnlock</key><dict><key>Password</key><string>SECRET</string></dict>"), true},
		{"another type's placeholder as rotation", "RotateFileVaultKey", []byte("BREWMDM-SEALED:SetRecoveryLock"), true},
		{"unsealed rotation", "RotateFileVaultKey", []byte(`<?xml version="1.0"?><dict><key>KeyType</key><string>personal</string></dict>`), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, `INSERT INTO mdm_commands
                (id,command_uuid,request_type,raw_payload,expires_at)
                VALUES (gen_random_uuid(),gen_random_uuid()::text,$1,$2,clock_timestamp()+interval '1 hour')`, test.request, test.body)
			if test.refused {
				requireCheckViolation(t, err)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
	var canUpdateState, canUpdateCiphertext bool
	if err := pool.QueryRow(ctx, `SELECT
        has_column_privilege('brewmdm_app','mdm_filevault_escrow_keys','state','UPDATE'),
        has_column_privilege('brewmdm_app','mdm_filevault_escrow_keys','key_ciphertext','UPDATE')`).Scan(&canUpdateState, &canUpdateCiphertext); err != nil {
		t.Fatal(err)
	}
	if !canUpdateState || canUpdateCiphertext {
		t.Fatalf("escrow-key update grants: state=%t ciphertext=%t", canUpdateState, canUpdateCiphertext)
	}
	var rotationDeleteAction, generationNullable string
	if err := pool.QueryRow(ctx, `SELECT confdeltype::text FROM pg_constraint
        WHERE conrelid='mdm_filevault_rotations'::regclass
          AND conname='mdm_filevault_rotations_from_escrow_id_fkey'`).Scan(&rotationDeleteAction); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT is_nullable FROM information_schema.columns
        WHERE table_name='mdm_filevault_rotations' AND column_name='from_prk_generation'`).Scan(&generationNullable); err != nil {
		t.Fatal(err)
	}
	if rotationDeleteAction != "n" || generationNullable != "NO" {
		t.Fatalf("rotation history blocks PRK shredding or loses generation: delete=%q nullable=%q", rotationDeleteAction, generationNullable)
	}

	t.Run("status cannot select another device's escrow", func(t *testing.T) {
		const enrolmentID = "11111111-1111-4111-8111-111111111112"
		const commandID = "11111111-1111-4111-8111-111111111113"
		const keyID = "11111111-1111-4111-8111-111111111114"
		const escrowID = "11111111-1111-4111-8111-111111111115"
		for _, query := range []string{
			`INSERT INTO mdm_devices (device_channel_id) VALUES ('fv-device-a'), ('fv-device-b')`,
			`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type)
			 VALUES ('` + enrolmentID + `','fv-device-a','fv-device-a','device')`,
			`INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at)
			 VALUES ('` + commandID + `','fv-command-a','SecurityInfo','<plist/>'::bytea,clock_timestamp()+interval '1 hour')`,
			`INSERT INTO mdm_filevault_escrow_keys
			 (id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag)
			 VALUES ('` + keyID + `',1,'active',decode('01','hex'),decode(repeat('02',32),'hex'),1,1,
			 decode(repeat('03',12),'hex'),decode('04','hex'),decode(repeat('05',16),'hex'))`,
			`INSERT INTO mdm_filevault_prk_escrow
			 (id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,
			 cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state)
			 VALUES ('` + escrowID + `','fv-device-a','` + enrolmentID + `',1,'security_info','` + commandID + `','` + keyID + `',
			 decode(repeat('06',32),'hex'),1,1,decode(repeat('07',12),'hex'),decode('08','hex'),decode(repeat('09',16),'hex'),'current')`,
		} {
			if _, err := pool.Exec(ctx, query); err != nil {
				t.Fatal(err)
			}
		}
		_, err := pool.Exec(ctx, `INSERT INTO mdm_filevault_status (device_channel_id,state,current_escrow_id)
		 VALUES ('fv-device-b','escrowed_verified',$1::uuid)`, escrowID)
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) || postgres.Code != "23503" {
			t.Fatalf("expected cross-device escrow FK refusal, got %v", err)
		}
	})

	const deviceSubject = "11111111-1111-4111-8111-111111111111"
	for _, test := range []struct {
		name, data string
		refused    bool
	}{
		{"closed shape", `{"schemaVersion":1,"reason":"decrypt_panic"}`, false},
		{"extra key", `{"schemaVersion":1,"reason":"decrypt_panic","data":"forbidden"}`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type,subject_id,occurred_at,data)
	                VALUES ('mdm.filevault.escrow-anomaly',$1::uuid,clock_timestamp(),$2::jsonb)`, deviceSubject, test.data)
			if test.refused {
				requireCheckViolation(t, err)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, test := range []struct {
		name, event, data string
		refused           bool
	}{
		{"numeric generation", "mdm.filevault.prk-escrowed", `{"schemaVersion":1,"prkGeneration":1,"source":"security_info","epoch":1}`, false},
		{"string generation", "mdm.filevault.prk-escrowed", `{"schemaVersion":1,"prkGeneration":"1","source":"security_info","epoch":1}`, true},
		{"overflow generation", "mdm.filevault.prk-escrowed", `{"schemaVersion":1,"prkGeneration":9223372036854775808,"source":"security_info","epoch":1}`, true},
		{"malformed rotation UUID", "mdm.filevault.rotation-completed", `{"schemaVersion":1,"rotationId":"------------------------------------","fromGeneration":1,"toGeneration":2}`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type,subject_id,occurred_at,data)
	                VALUES ($1,$2::uuid,clock_timestamp(),$3::jsonb)`, test.event, deviceSubject, test.data)
			if test.refused {
				requireCheckViolation(t, err)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, test := range []struct {
		name, event, data string
		subject           any
		refused           bool
	}{
		{"device event missing subject", "mdm.filevault.prk-escrowed", `{"schemaVersion":1,"prkGeneration":1,"source":"security_info","epoch":1}`, nil, true},
		{"global event with device subject", "mdm.filevault.reveal-burst", `{"schemaVersion":1,"reason":"reveal_burst"}`, deviceSubject, true},
		{"global event without subject", "mdm.filevault.reveal-burst", `{"schemaVersion":1,"reason":"reveal_burst"}`, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type,subject_id,occurred_at,data)
	                VALUES ($1,$2::uuid,clock_timestamp(),$3::jsonb)`, test.event, test.subject, test.data)
			if test.refused {
				requireCheckViolation(t, err)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func requireCheckViolation(t *testing.T, err error) {
	t.Helper()
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "23514" {
		t.Fatalf("expected PostgreSQL CHECK refusal, got %v", err)
	}
}
