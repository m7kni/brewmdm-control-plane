package betaprogramme_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestRevisionBindingRequiresMatchingChoiceSerial(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	fixture, app := h.MigrationPool(), h.ApplicationPool()

	write := func(query string, args ...any) {
		t.Helper()
		if _, err := fixture.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Inert relation fixtures only: no provider, usable material or serving call.
	choice, material, receipt, credentialRevision := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	write(`INSERT INTO mdm_beta_publication_choices
 (id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period)
 VALUES ($1,'fixture-server',$2,'SYNTHETICMAC01','fixture-profile','macOS','fixture-period')`, choice, credentialRevision)
	write(`INSERT INTO mdm_beta_publication_material
 (id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag)
 VALUES ($1,'fixture-server',$2,'macOS','fixture-period',1,1,decode(repeat('00',12),'hex'),decode('00','hex'),decode(repeat('00',16),'hex'))`, material, credentialRevision)
	write(`INSERT INTO mdm_beta_private_publications (choice_id,material_id,assignment_receipt_id)
 VALUES ($1,$2,$3)`, choice, material, receipt)

	declaration, revision := uuid.New(), uuid.New()
	write(`INSERT INTO mdm_declarations (id,declaration_class,declaration_type,identifier)
 VALUES ($1,'configuration','com.apple.configuration.softwareupdate.settings','fixture-beta-binding')`, declaration)
	var serverToken string
	if err := fixture.QueryRow(ctx, `INSERT INTO mdm_declaration_revisions (id,declaration_id,payload)
 VALUES ($1,$2,jsonb_build_object('PrivateBetaMaterialToken',$3::text)) RETURNING server_token`,
		revision, declaration, material.String()).Scan(&serverToken); err != nil {
		t.Fatal(err)
	}

	generation := uuid.New()
	seedEnrolment := func(channel, serial string) uuid.UUID {
		t.Helper()
		write(`INSERT INTO mdm_devices (device_channel_id,serial_number,authentication_generation)
 VALUES ($1,$2,$3)`, channel, serial, generation)
		id := uuid.New()
		write(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type)
 VALUES ($1,$2,$2,'device')`, id, channel)
		return id
	}
	matching := seedEnrolment("fixture-device-a", "SYNTHETICMAC01")
	different := seedEnrolment("fixture-device-b", "SYNTHETICMAC02")
	const insert = `INSERT INTO mdm_beta_revision_bindings
 (revision_id,declaration_id,server_token,enrolment_id,authentication_generation,choice_id,material_id,assignment_receipt_id)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`
	if _, err := app.Exec(ctx, insert, revision, declaration, serverToken, matching, generation, choice, material, receipt); err != nil {
		t.Fatalf("exact serial match was refused: %v", err)
	}

	// Change only the enrolment argument. Never commit the negative insert,
	// even on the unfixed schema where the statement is expected to succeed.
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, insert, revision, declaration, serverToken, different, generation, choice, material, receipt)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "mdm_beta_revision_bindings_choice_serial_match" {
		t.Fatalf("expected choice serial refusal from the database, got %v", err)
	}
}
