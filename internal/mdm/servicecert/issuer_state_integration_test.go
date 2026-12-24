package servicecert_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// An issuer state moves only forward, pending to active to retired. The check
// constraints alone would admit a retired issuer set active again (#2948).
func TestServiceCAIssuerStateOnlyMovesForward(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, pool := f.ctx, f.h.MigrationPool()
	id := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_service_ca_issuers(id,state,key_dek_generation,key_aad_version,key_nonce,key_ciphertext,key_tag,public_key_der,csr_der,requested_by_user_id,requested_at)
VALUES ($1,'pending',1,1,decode(repeat('00',12),'hex'),'\x01',decode(repeat('00',16),'hex'),'\x01','\x01',gen_random_uuid(),clock_timestamp())`, id); err != nil {
		t.Fatal(err)
	}
	refused := func(name, sql string) {
		t.Helper()
		_, err := pool.Exec(ctx, sql, id)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("%s: err=%v, want SQLSTATE 23514", name, err)
		}
	}
	allowed := func(name, sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, id); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refused("pending to retired", `UPDATE mdm_service_ca_issuers SET state='retired',issuer_der='\x01',root_der='\x01',activated_by_user_id=gen_random_uuid(),activated_at=clock_timestamp(),retired_at=clock_timestamp() WHERE id=$1`)
	allowed("pending to active", `UPDATE mdm_service_ca_issuers SET state='active',issuer_der='\x01',root_der='\x01',activated_by_user_id=gen_random_uuid(),activated_at=clock_timestamp() WHERE id=$1`)
	refused("active to pending", `UPDATE mdm_service_ca_issuers SET state='pending',issuer_der=NULL,root_der=NULL,activated_by_user_id=NULL,activated_at=NULL WHERE id=$1`)
	allowed("active to retired", `UPDATE mdm_service_ca_issuers SET state='retired',retired_at=clock_timestamp() WHERE id=$1`)
	refused("retired to active", `UPDATE mdm_service_ca_issuers SET state='active',retired_at=NULL WHERE id=$1`)
	refused("retired to pending", `UPDATE mdm_service_ca_issuers SET state='pending',issuer_der=NULL,root_der=NULL,activated_by_user_id=NULL,activated_at=NULL,retired_at=NULL WHERE id=$1`)
}
