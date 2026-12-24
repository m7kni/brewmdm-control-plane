package maintenance

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestHealthServiceProjectsConfiguredADESyncOutcome(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	user, session := seedMaintenanceHealthSession(ctx, t, h)
	if stored, err := ADETokenStored(ctx, h.ApplicationPool()); err != nil || stored {
		t.Fatalf("token stored before any import = %t, %v", stored, err)
	}
	if _, err := ADETokenStored(ctx, nil); err == nil {
		t.Fatal("an unreadable token state was reported as known")
	}
	// Synthetic metadata selects display evidence only. It is deliberately not
	// usable token custody and must never be used to authenticate provider work.
	custody, run := uuid.New(), uuid.New()
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,1,1,decode(repeat('00',12),'hex'),decode('01','hex'),decode(repeat('00',16),'hex'))`, []any{custody}},
		{`INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name) VALUES('ade-token','postgres:mdm-ade-token',$1,clock_timestamp()+interval '1 day','constructed hint','configured-server','constructed server')`, []any{custody.String()}},
	}
	for _, s := range statements {
		if _, err := h.MigrationPool().Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatal(err)
		}
	}
	if stored, err := ADETokenStored(ctx, h.ApplicationPool()); err != nil || !stored {
		t.Fatalf("token stored after the import = %t, %v", stored, err)
	}
	// A disabled scheduler is absent, not an unknown or incomplete schedule.
	disabled, err := NewHealthService(h.ApplicationPool()).Read(ctx, user.String(), session.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(disabled.Domains) != 4 {
		t.Fatalf("disabled ADE scheduler rendered in health: %#v", disabled.Domains)
	}
	for _, domain := range disabled.Domains {
		if domain.Domain == "ade_device_sync" {
			t.Fatalf("disabled ADE scheduler rendered in health: %#v", domain)
		}
	}
	read := func() HealthDomain {
		t.Helper()
		view, err := NewHealthService(h.ApplicationPool()).WithADESync(true).Read(ctx, user.String(), session.String())
		if err != nil {
			t.Fatal(err)
		}
		for _, domain := range view.Domains {
			if domain.Domain == "ade_device_sync" {
				return domain
			}
		}
		t.Fatal("configured ADE outcome missing from authorised console health")
		return HealthDomain{}
	}
	if got := read(); got.ReceiptState != "absent" || got.CursorState != "scheduled" || got.DueState != "due" || got.LastErrorClass != "none" {
		t.Fatalf("unstarted enabled scheduler not due: %#v", got)
	}
	// Never admitted past the grace (custody, conversion or metadata failure,
	// or a stopped tick): the stall is visible, not silent.
	grace, err := adminapi.ADESyncOverdueGraceV1()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_instance_credentials SET updated_at=clock_timestamp()-$1::interval WHERE credential_kind='ade-token'`, (grace + time.Minute).String()); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.DueState != "overdue" || got.ReceiptState != "absent" {
		t.Fatalf("unadmitted enabled scheduler not overdue: %#v", got)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_ade_scheduled_syncs(id,server_id,started_at,completed_at,succeeded) VALUES($1,'configured-server',clock_timestamp()-interval '1 minute',clock_timestamp(),false)`, run); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_ade_sync_schedule(server_id,next_due_at,run_id) VALUES('configured-server',clock_timestamp()+interval '1 day',$1)`, run); err != nil {
		t.Fatal(err)
	}
	got := read()
	if got.ReceiptState != "recorded" || got.LastCompletedAt == nil || got.LastErrorClass != "task-failed" || got.LastErrorAt == nil || got.DueState != "scheduled" {
		t.Fatalf("failure outcome not visible: %#v", got)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_ade_scheduled_syncs SET succeeded=true WHERE id=$1`, run); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.LastErrorClass != "none" || got.LastErrorAt != nil || got.ReceiptState != "recorded" {
		t.Fatalf("successful outcome not visible: %#v", got)
	}
	// A due time missed past the grace is overdue even after a success.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_ade_sync_schedule SET next_due_at=clock_timestamp()-$1::interval`, (grace + time.Minute).String()); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.DueState != "overdue" || got.LastErrorClass != "none" {
		t.Fatalf("missed due time not overdue: %#v", got)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_ade_sync_schedule SET next_due_at=clock_timestamp()-interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.DueState != "due" {
		t.Fatalf("due within grace reported %#v", got)
	}
}
