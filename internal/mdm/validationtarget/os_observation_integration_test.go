package validationtarget_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestOSObservationMigrationAndReadBinding(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// Qualify this immutable step against its exact snapshot, independently of
	// future fragment additions and the root's reserved-step composition order.
	step, err := os.ReadFile("../../../db/migrations/079_mdm_os_observation.sql")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitN(string(step), "\n", 4)
	if len(lines) != 4 || lines[0] != "-- brewmdm-migration: 079" {
		t.Fatal("wrong migration identity")
	}
	from := strings.TrimPrefix(lines[1], "-- from-digest: ")
	digest, err := hex.DecodeString(from)
	if !strings.HasPrefix(lines[1], "-- from-digest: ") || err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != from {
		t.Fatal("invalid canonical predecessor digest")
	}
	snapshots, err := os.OpenRoot("../../../db/migrations/snapshots")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snapshots.Close() }()
	compressed, err := snapshots.ReadFile(from + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	prior, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	source := appschema.Source{SQL: prior, Digest: sha256.Sum256(prior)}
	if source.HexDigest() != from {
		t.Fatal("predecessor digest mismatch")
	}
	fragment, err := os.ReadFile("../../../db/schema/000000001048_mdm_os_observation.sql")
	if err != nil {
		t.Fatal(err)
	}
	if lines[3] != string(fragment) {
		t.Fatal("migration does not apply exact fragment")
	}
	after := append(append([]byte{}, prior...), []byte("-- brewmdm-schema-fragment: 000000001048_mdm_os_observation.sql\n")...)
	after = append(after, fragment...)
	next := appschema.Source{SQL: after, Digest: sha256.Sum256(after)}
	if next.HexDigest() != strings.TrimPrefix(lines[2], "-- to-digest: ") {
		t.Fatal("target digest mismatch")
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	id, generation := uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version,authentication_generation) VALUES('legacy-os','ios','iPhone','18.1',$1)`, generation); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,'legacy-os','legacy-os','device')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, string(step)); err != nil {
		t.Fatal(err)
	}
	read := func(wantVersion string, wantWitness bool) *validationtarget.OSObservation {
		t.Helper()
		target, witness, err := validationtarget.ReadWithOSObservation(ctx, h.ApplicationPool(), id)
		if err != nil || target.OSVersion != wantVersion || (witness != nil) != wantWitness {
			t.Fatalf("bound read target=%+v witness=%+v want=%q/%v err=%v", target, witness, wantVersion, wantWitness, err)
		}
		scalar, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
		if err != nil || scalar != target {
			t.Fatalf("observation accessor changed scalar target: scalar=%+v bound=%+v err=%v", scalar, target, err)
		}
		return witness
	}
	read("18.1", false) // no activity-time backfill of a legacy retained value.
	observed := time.Now().UTC().Truncate(time.Microsecond)
	sourceID := uuid.New()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := validationtarget.RecordOSObservation(ctx, tx, "legacy-os", "18.1", generation, "device_information", sourceID, observed); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	witness := read("18.1", true)
	if witness.Value != "18.1" || witness.AuthenticationGeneration != generation || witness.SourceID != sourceID || !witness.ObservedAt.Equal(observed) {
		t.Fatalf("observation fields=%+v", witness)
	}
	// Source history is intentionally unnecessary: the synthetic command ID has
	// no corresponding message/session/command row, and the copy remains readable.
	// A scalar match alone cannot borrow another generation's observation.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='legacy-os'`); err != nil {
		t.Fatal(err)
	}
	read("18.1", false)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$1,os_version='18.2' WHERE device_channel_id='legacy-os'`, generation); err != nil {
		t.Fatal(err)
	}
	read("18.2", false)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='18.1',platform=NULL,model_family=NULL WHERE device_channel_id='legacy-os'`); err != nil {
		t.Fatal(err)
	}
	read("", false)
}
