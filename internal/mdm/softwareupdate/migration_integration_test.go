package softwareupdate

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Pin this qualification to migration 037, never to the latest schema/step.
// Read real source files without mutating the root-owned generated embed/digest.
func softwareUpdateMigrationSources(t *testing.T) (appschema.Source, appschema.Source) {
	t.Helper()
	files, priorFiles := fstest.MapFS{}, fstest.MapFS{}
	paths, err := filepath.Glob("../../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	const fragment = "000000000998_mdm_software_updates.sql"
	for _, path := range paths {
		name := filepath.Base(path)
		if name > fragment {
			continue
		}
		raw, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
		if name != fragment {
			priorFiles[name] = files[name]
		}
	}
	current, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := appschema.Build(priorFiles)
	if err != nil {
		t.Fatal(err)
	}
	steps := fstest.MapFS{}
	paths, err = filepath.Glob("../../../db/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		name := filepath.Base(path)
		if name[:3] > "037" {
			continue
		}
		raw, err := fs.ReadFile(os.DirFS("../../../db/migrations"), name)
		if err != nil {
			t.Fatal(err)
		}
		steps[name] = &fstest.MapFile{Data: raw}
	}
	current, err = appschema.WithMigrations(current, steps)
	if err != nil {
		t.Fatal(err)
	}
	last := current.Steps[len(current.Steps)-1]
	if last.ID != "037" || last.FromDigest != previous.HexDigest() || current.Steps[len(current.Steps)-2].ID != "036" {
		t.Fatal("software-update migration does not extend the exact 036 predecessor")
	}
	raw, err := os.ReadFile("../../../db/migrations/snapshots/" + last.FromDigest + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(snapshot, previous.SQL) || sha256.Sum256(snapshot) != previous.Digest {
		t.Fatalf("snapshot is not exact predecessor Build SQL: read=%v close=%v", readErr, closeErr)
	}
	previous.Steps = current.Steps[:len(current.Steps)-1]
	return previous, current
}

func TestSoftwareUpdateMigration037PreservesPredecessorCustody(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	previous, current := softwareUpdateMigrationSources(t)
	h := testdb.StartEmpty(t)
	if err := appschema.Apply(ctx, h.MigrationPool(), previous); err != nil {
		t.Fatal(err)
	}
	capture := func(query string) string {
		t.Helper()
		var result string
		if err := h.MigrationPool().QueryRow(ctx, query).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	identityQuery := `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`
	ledgerQuery := `SELECT jsonb_agg(to_jsonb(row) ORDER BY id)::text FROM brewmdm_schema_migrations row WHERE id < '037'`
	identity, ledger := capture(identityQuery), capture(ledgerQuery)
	channel := "migration-037-" + uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version) VALUES($1,'macOS','27.0')`, channel); err != nil {
		t.Fatal(err)
	}
	var deviceOID uint32
	if err := h.MigrationPool().QueryRow(ctx, `SELECT 'mdm_devices'::regclass::oid`).Scan(&deviceOID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
			t.Fatal(err)
		}
		if capture(identityQuery) != identity || capture(ledgerQuery) != ledger {
			t.Fatal("migration altered existing instance identity or ledger custody")
		}
		var retainedOID uint32
		var version string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT os_version,'mdm_devices'::regclass::oid FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&version, &retainedOID); err != nil || version != "27.0" || retainedOID != deviceOID {
			t.Fatalf("migration replaced or lost existing device: version=%s oid=%d err=%v", version, retainedOID, err)
		}
		var count int
		if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='037' AND from_digest=$1 AND to_digest=$2 AND content_digest=$3`, previous.HexDigest(), current.HexDigest(), fmt.Sprintf("%x", current.Steps[len(current.Steps)-1].Digest)).Scan(&count); err != nil || count != 1 {
			t.Fatalf("exact 037 ledger missing: count=%d err=%v", count, err)
		}
		if digest := capture(`SELECT digest FROM brewmdm_schema_state WHERE singleton`); digest != current.HexDigest() {
			t.Fatal("migration did not record final schema digest")
		}
	}
	// The forward DDL must expose the real poller tables under the app role.
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	poll := NewPoller(h.ApplicationPool(), transportFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), Request: request}, nil
	}))
	result, err := poll.PollIfDue(ctx)
	if err != nil || result.SnapshotID == nil {
		t.Fatalf("upgraded catalogue not usable by real poller: %+v %v", result, err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_software_update_catalogue_snapshots SET parser_version=parser_version WHERE id=$1`, *result.SnapshotID); err == nil || !strings.Contains(err.Error(), "snapshot is immutable") {
		t.Fatalf("upgraded snapshot mutation not refused: %v", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_software_update_catalogue_state`); err == nil {
		t.Fatal("application role can delete the durable polling reservation")
	}
}
