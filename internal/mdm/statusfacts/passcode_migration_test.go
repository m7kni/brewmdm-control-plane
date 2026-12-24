package statusfacts_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The v4 widening is qualified by file name, not by migration number: the root
// renumbers a lane's step when it composes the run, and an older step's proof
// must not depend on where in the chain it landed.
func TestTypedFactsVersionFourMigrationWalksItsExactPredecessor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	paths, err := filepath.Glob("../../../db/migrations/*_mdm_device_facts_passcode_v4.sql")
	if err != nil || len(paths) != 1 {
		t.Fatalf("migration files=%v err=%v", paths, err)
	}
	// #nosec G304 -- the path comes only from the fixed repository migration glob above.
	step, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	var from string
	for _, line := range strings.Split(string(step), "\n") {
		if value, ok := strings.CutPrefix(line, "-- from-digest: "); ok {
			from = strings.TrimSpace(value)
		}
	}
	if len(from) != 64 {
		t.Fatalf("migration header lacks from-digest: %.200s", step)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(from) {
		t.Fatalf("migration from-digest %q is not a SHA-256", from)
	}
	// #nosec G304 G703 -- the digest is validated as 64 hex characters above and names a repository snapshot.
	compressed, err := os.ReadFile(filepath.Join("../../../db/migrations/snapshots", from+".sql.gz"))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	parts := strings.Split(string(priorSQL), "-- brewmdm-schema-fragment: ")
	if len(parts) < 2 || parts[0] != "" {
		t.Fatal("predecessor snapshot lacks canonical fragment headers")
	}
	for _, part := range parts[1:] {
		name, body, ok := strings.Cut(part, "\n")
		if _, duplicate := files[name]; !ok || duplicate {
			t.Fatal("predecessor snapshot has a malformed or duplicate fragment")
		}
		files[name] = &fstest.MapFile{Data: []byte(body)}
	}
	prior, err := appschema.Build(files)
	if err != nil || prior.HexDigest() != from {
		t.Fatalf("snapshot is not the exact predecessor: %v", err)
	}
	h := testdb.Start(t)
	if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	channel, enrolment, report := "passcode-walk-"+uuid.NewString(), uuid.New(), uuid.New()
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'ios','iPhone','iOS','27.0',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'test','magic','aa',1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	rawReport := []byte(`{"StatusItems":{},"Errors":[]}`)
	digest := sha256.Sum256(rawReport)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,received_at,authentication_generation) SELECT $1,$2,$3,$4,$5,authentication_generation FROM mdm_devices WHERE device_channel_id=$6`, report, enrolment, rawReport, digest[:], at, channel); err != nil {
		t.Fatal(err)
	}
	document := func(version int) []byte {
		t.Helper()
		definitions, err := statusfacts.DefinitionsForVersion(version)
		if err != nil {
			t.Fatal(err)
		}
		facts := statusfacts.DeviceFacts{SchemaVersion: version}
		for _, definition := range definitions {
			facts.Items = append(facts.Items, statusfacts.Item{StatusItem: definition.Name, Kind: definition.Kind, State: "unreported", Value: json.RawMessage("null")})
		}
		raw, err := json.Marshal(facts)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := func(version int) error {
		_, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at) VALUES($1,$2,$3,$4,$5)
ON CONFLICT (enrolment_id) DO UPDATE SET projection_version=EXCLUDED.projection_version,device_facts=EXCLUDED.device_facts`, enrolment, version, document(version), report, at)
		return err
	}
	// Before the step the retained v3 format is the newest the database admits.
	if err := write(3); err != nil {
		t.Fatalf("v3 refused by the predecessor: %v", err)
	}
	if err := write(4); err == nil {
		t.Fatal("predecessor already admitted v4: the step proves nothing")
	}
	if _, err := h.MigrationPool().Exec(ctx, string(step)); err != nil {
		t.Fatalf("migration step: %v", err)
	}
	var version int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT projection_version FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&version); err != nil || version != 3 {
		t.Fatalf("retained v3 row version=%d err=%v", version, err)
	}
	if err := write(4); err != nil {
		t.Fatalf("v4 refused after the step: %v", err)
	}
	future := statusfacts.DeviceFacts{SchemaVersion: 5}
	if err := json.Unmarshal(document(4), &future); err != nil {
		t.Fatal(err)
	}
	future.SchemaVersion = 5
	futureRaw, err := json.Marshal(future)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET projection_version=5,device_facts=$2 WHERE enrolment_id=$1`, enrolment, futureRaw); err == nil {
		t.Fatal("an unknown future version was admitted")
	}
	if err := write(3); err == nil || !strings.Contains(err.Error(), "MDM_DEVICE_FACTS_VERSION_DOWNGRADE") {
		t.Fatalf("v4 to v3 downgrade = %v", err)
	}
}
