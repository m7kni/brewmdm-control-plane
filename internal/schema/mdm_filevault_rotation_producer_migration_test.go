package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The FileVault rotation producer step (BMC-0441, fragment 1089) starts at
// the exact preceding schema, admits the RotateFileVaultKey sealed
// placeholder that fragment 916 refused, keeps every row it already held, and
// records who asked for a rotation: every existing rotation becomes an Owner
// request, and a requester exists exactly when the source is an Owner. The
// step is found by the constraint it adds, so composition renumbering keeps
// this proof.
func TestMDMFileVaultRotationProducerMigrationUpgradesToTheFreshSchema(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD CONSTRAINT mdm_filevault_rotations_requester_check")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the FileVault rotation producer step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the FileVault rotation producer step predecessor is not the exact preceding schema")
	}
	if bytes.Contains(prior.SQL, []byte("requested_source")) || !bytes.Contains(target.SQL, []byte("requested_source")) {
		t.Fatal("the step is not the FileVault rotation producer step")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)

	pool := h.MigrationPool()
	owner, device, enrolment, key, command, rotation := uuid.New(), "fv-rotation-migration", uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{owner}},
		{`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, []any{device}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, []any{enrolment, device}},
		{`INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',decode('01','hex'),decode(repeat('02',32),'hex'),1,1,decode(repeat('03',12),'hex'),decode('04','hex'),decode(repeat('05',16),'hex'))`, []any{key}},
		{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'RotateFileVaultKey',convert_to('<?xml version="1.0"?><dict><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict></dict>','UTF8'),clock_timestamp()+interval '1 hour')`, []any{command, command.String()}},
		{`INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,1,$4,$5,'failed',$6)`, []any{rotation, device, enrolment, key, command, owner}},
	} {
		if _, err = pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	placeholder := func() error {
		id := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'RotateFileVaultKey',convert_to('BREWMDM-SEALED:RotateFileVaultKey','UTF8'),clock_timestamp()+interval '1 hour')`, id, id.String())
		return err
	}
	if err = placeholder(); err == nil {
		t.Fatal("the predecessor already admits the rotation placeholder")
	}

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	var source string
	var requestedBy uuid.UUID
	if err = pool.QueryRow(ctx, `SELECT requested_source,requested_by FROM mdm_filevault_rotations WHERE id=$1`, rotation).Scan(&source, &requestedBy); err != nil || source != "owner" || requestedBy != owner {
		t.Fatalf("existing rotation source=%q requester=%s err=%v", source, requestedBy, err)
	}
	if err = placeholder(); err != nil {
		t.Fatalf("the rotation placeholder is refused after the step: %v", err)
	}
	// One rotation per test row; each needs its own command.
	insertRotation := func(source string, requester any) error {
		next := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'RotateFileVaultKey',convert_to('BREWMDM-SEALED:RotateFileVaultKey','UTF8'),clock_timestamp()+interval '1 hour')`, next, next.String()); err != nil {
			t.Fatal(err)
		}
		_, err := pool.Exec(ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_prk_generation,reply_key_id,command_id,state,requested_by,requested_source) VALUES($1,$2,$3,1,$4,$5,'failed',$6,$7)`, uuid.New(), device, enrolment, key, next, requester, source)
		return err
	}
	for name, refused := range map[string]error{
		"owner without requester":   insertRotation("owner", nil),
		"schedule with a requester": insertRotation("schedule", owner),
		"unknown source":            insertRotation("operator", owner),
	} {
		if refused == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, accepted := range map[string]error{
		"owner":    insertRotation("owner", owner),
		"schedule": insertRotation("schedule", nil),
	} {
		if accepted != nil {
			t.Errorf("%s refused: %v", name, accepted)
		}
	}
}
