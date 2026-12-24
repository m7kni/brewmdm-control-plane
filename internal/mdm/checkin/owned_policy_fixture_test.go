package checkin

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
)

// Replace fake custody failure flags with authenticated production ciphertext
// corruption. Only isolated fixture rows are touched, and restore never revives
// Wi-Fi legitimately deleted by a terminal owner. No production failure port.
func (f *policyFixture) corruptCustody(t *testing.T) func() {
	t.Helper()
	type original struct {
		id  uuid.UUID
		tag []byte
	}
	var saved []original
	rows, err := f.h.MigrationPool().Query(f.ctx, `SELECT plan_id,tag FROM mdm_return_to_service_wifi ORDER BY plan_id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var o original
		if err = rows.Scan(&o.id, &o.tag); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		saved = append(saved, o)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range saved {
		changed := append([]byte(nil), o.tag...)
		changed[0] ^= 1
		if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_wifi SET tag=$2 WHERE plan_id=$1`, o.id, changed); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		for _, o := range saved {
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_wifi SET tag=$2 WHERE plan_id=$1`, o.id, o.tag); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A different pool/search_path must get a freshly configured concrete graph;
// mutating a service pool pointer would intentionally fail exact-owner checks.
func (f *policyFixture) usePool(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	escrow, err := NewEscrowPreparation(pool, f.factory, f.factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	prep, err := ade.NewCredentialPreparation(pool, f.factory, f.factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	core, err := adebridge.NewBridgeCore(prep, verifier)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewADEPostgresService(pool, core, prep, escrow)
	if err != nil {
		t.Fatal(err)
	}
	f.service = service
	f.recorder.PostgresService = service
}
