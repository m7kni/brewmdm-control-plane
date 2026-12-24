package betaprogramme

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPublicationRefusesConcurrentDifferentReceipt(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	app, fixture := h.ApplicationPool(), h.MigrationPool()
	candidate := Candidate{ChoiceID: uuid.New(), MaterialID: uuid.New(), CredentialVersion: uuid.New()}
	if _, err := fixture.Exec(ctx, `INSERT INTO mdm_beta_publication_choices
 (id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period)
 VALUES ($1,'fixture-server',$2,'SYNTHETICMAC','fixture-profile','macOS','fixture-period')`, candidate.ChoiceID, candidate.CredentialVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.Exec(ctx, `INSERT INTO mdm_beta_publication_material
 (id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag)
 VALUES ($1,'fixture-server',$2,'macOS','fixture-period',1,1,decode(repeat('00',12),'hex'),decode('00','hex'),decode(repeat('00',16),'hex'))`, candidate.MaterialID, candidate.CredentialVersion); err != nil {
		t.Fatal(err)
	}

	// Exercise only persistence of already selected receipt references. No ADE
	// provider, real device, secret material or private readback participates.
	first, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(ctx) }()
	original, different := uuid.New(), uuid.New()
	if err := recordPrivatePublication(ctx, first, candidate, original); err != nil {
		t.Fatal(err)
	}
	publish := func(receipt uuid.UUID) error {
		return mapPublicationError(store.WithTx(ctx, app, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			return recordPrivatePublication(ctx, tx, candidate, receipt)
		}))
	}
	result := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		result <- publish(different)
	}()
	defer func() {
		cancel()
		<-done
	}()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
 WHERE datname=current_database() AND $1::integer=ANY(pg_blocking_pids(pid)))`, first.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("second publisher returned before the concurrent insert settled: %v", err)
		case <-ctx.Done():
			t.Fatal("second publisher did not reach the concurrent insert")
		case <-ticker.C:
		}
	}
	if err := first.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrNotCurrent) {
			t.Fatalf("second publisher must refuse a different receipt: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("second publisher did not return after commit")
	}
	if err := publish(original); err != nil {
		t.Fatalf("an exact replay must remain idempotent: %v", err)
	}
	var stored uuid.UUID
	if err := fixture.QueryRow(ctx, `SELECT assignment_receipt_id FROM mdm_beta_private_publications
 WHERE choice_id=$1 AND material_id=$2`, candidate.ChoiceID, candidate.MaterialID).Scan(&stored); err != nil || stored != original {
		t.Fatalf("publication did not retain the original receipt: %v", err)
	}
}
