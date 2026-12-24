package servicecert_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// The application role cannot delete a built-in CA issuer directly. Only the
// definer function discards, and only a pending request: an active or retired
// issuer keeps its key and the certificates it signed (#2948).
func TestOnlyAPendingServiceCAIssuerCanBeDeleted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := f.ctx
	pending, active, retired := uuid.New(), uuid.New(), uuid.New()
	const columns = `(id,state,key_dek_generation,key_aad_version,key_nonce,key_ciphertext,key_tag,public_key_der,csr_der,requested_by_user_id,requested_at`
	const key = `1,1,decode(repeat('00',12),'hex'),'\x01',decode(repeat('00',16),'hex'),'\x01','\x01',gen_random_uuid(),clock_timestamp()`
	for _, row := range []struct {
		sql string
		id  uuid.UUID
	}{
		{`INSERT INTO mdm_service_ca_issuers` + columns + `) VALUES ($1,'pending',` + key + `)`, pending},
		{`INSERT INTO mdm_service_ca_issuers` + columns + `,issuer_der,root_der,activated_by_user_id,activated_at) VALUES ($1,'active',` + key + `,'\x01','\x01',gen_random_uuid(),clock_timestamp())`, active},
		{`INSERT INTO mdm_service_ca_issuers` + columns + `,issuer_der,root_der,activated_by_user_id,activated_at,retired_at) VALUES ($1,'retired',` + key + `,'\x01','\x01',gen_random_uuid(),clock_timestamp(),clock_timestamp())`, retired},
	} {
		if _, err := f.h.MigrationPool().Exec(ctx, row.sql, row.id); err != nil {
			t.Fatal(err)
		}
	}
	for name, id := range map[string]uuid.UUID{"pending": pending, "active": active, "retired": retired} {
		_, err := f.h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_service_ca_issuers WHERE id=$1`, id)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("application role DELETE of a %s issuer: err=%v, want SQLSTATE 42501", name, err)
		}
	}
	var discarded int
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT discard_pending_mdm_service_ca_issuer()`).Scan(&discarded); err != nil || discarded != 1 {
		t.Fatalf("discard pending issuer: discarded=%d err=%v, want 1", discarded, err)
	}
	var remaining []string
	rows, err := f.h.ApplicationPool().Query(ctx, `SELECT state FROM mdm_service_ca_issuers ORDER BY state`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var state string
		if err := rows.Scan(&state); err != nil {
			t.Fatal(err)
		}
		remaining = append(remaining, state)
	}
	if len(remaining) != 2 || remaining[0] != "active" || remaining[1] != "retired" {
		t.Fatalf("issuers after discarding the pending one = %v, want active and retired", remaining)
	}
}
