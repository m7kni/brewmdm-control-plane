package validationtarget_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"io/fs"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// migration042Sources fixes both endpoints to the assigned migration and its
// predecessor snapshot. Later legitimate fragments never redefine its proof.
func migration042Sources(t *testing.T) (appschema.Source, appschema.Source) {
	t.Helper()
	root := os.DirFS("../../../db/migrations")
	migration, err := fs.ReadFile(root, "042_mdm_validation_target.sql")
	if err != nil {
		t.Fatal(err)
	}
	header := func(key string) string {
		t.Helper()
		for _, line := range strings.Split(string(migration), "\n") {
			if value, ok := strings.CutPrefix(line, "-- "+key+": "); ok {
				return value
			}
		}
		t.Fatalf("042 missing %s header", key)
		return ""
	}
	if header("brewmdm-migration") != "042" {
		t.Fatal("wrong immutable migration identity")
	}
	from, to := header("from-digest"), header("to-digest")
	compressed, err := fs.ReadFile(root, "snapshots/"+from+".sql.gz")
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
	old := appschema.Source{SQL: prior, Digest: sha256.Sum256(prior)}
	if old.HexDigest() != from {
		t.Fatal("042 predecessor snapshot digest mismatch")
	}
	files := fstest.MapFS{}
	parts := strings.Split(string(prior), "-- brewmdm-schema-fragment: ")
	if parts[0] != "" {
		t.Fatal("042 snapshot missing canonical fragment headers")
	}
	for _, part := range parts[1:] {
		name, body, ok := strings.Cut(part, "\n")
		if !ok {
			t.Fatal("malformed snapshot fragment")
		}
		files[name] = &fstest.MapFile{Data: []byte(body)}
	}
	const targetName = "000000001000_mdm_validation_target.sql"
	if _, exists := files[targetName]; exists {
		t.Fatal("042 target fragment already in predecessor")
	}
	fragment, err := os.ReadFile("../../../db/schema/" + targetName)
	if err != nil {
		t.Fatal(err)
	}
	files[targetName] = &fstest.MapFile{Data: fragment}
	current, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	if current.HexDigest() != to {
		t.Fatal("042 target digest mismatch")
	}
	priorLedger, ledger := fstest.MapFS{}, fstest.MapFS{}
	names, err := fs.Glob(root, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name[:3] > "042" {
			continue
		}
		raw, err := fs.ReadFile(root, name)
		if err != nil {
			t.Fatal(err)
		}
		ledger[name] = &fstest.MapFile{Data: raw}
		if name[:3] < "042" {
			priorLedger[name] = &fstest.MapFile{Data: raw}
		}
	}
	old, err = appschema.WithMigrations(old, priorLedger)
	if err != nil {
		t.Fatal(err)
	}
	current, err = appschema.WithMigrations(current, ledger)
	if err != nil {
		t.Fatal(err)
	}
	return old, current
}

func toPG(id uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: id, Valid: true} }

func TestNumberedUpgradeQuarantinesHistoryAndReappliesIdenticalCleanReport(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	old, current := migration042Sources(t)
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(243), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	signer := sha256.Sum256(der)
	type historical struct {
		id, report                                     uuid.UUID
		channel, family, identifier, os, version, body string
	}
	cases := []historical{
		{uuid.New(), uuid.New(), "upgrade-mac", "Mac", "VirtualMac2,1", "macOS", "26.0", `{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.0"},"Errors":[]}`},
		{uuid.New(), uuid.New(), "upgrade-ios", "iPhone", "iPhone16,2", "iOS", "18.0", `{"StatusItems":{"device.model.family":"iPhone","device.model.identifier":"iPhone16,2","device.operating-system.family":"iOS","device.operating-system.version":"18.0"},"Errors":[]}`},
	}
	declaration := uuid.New()
	revision := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'activation','com.apple.activation.simple','com.example.upgrade-existing')`, declaration); err != nil {
		t.Fatal(err)
	}
	if _, err := mdmdb.New(h.ApplicationPool()).CreateMDMDeclarationRevision(ctx, mdmdb.CreateMDMDeclarationRevisionParams{ID: toPG(revision), DeclarationID: toPG(declaration), Payload: []byte(`{"StandardConfigurations":[]}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := mdmdb.New(h.ApplicationPool()).SetMDMDeclarationCurrentRevision(ctx, mdmdb.SetMDMDeclarationCurrentRevisionParams{DeclarationID: toPG(declaration), RevisionID: toPG(revision)}); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		for _, step := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO mdm_devices(device_channel_id,model_identifier,operating_system,os_version) VALUES($1,$2,$3,$4)`, []any{c.channel, c.identifier, c.os, c.version}},
			{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised,ddm_client_capabilities) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true,'{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}')`, []any{c.id, c.channel}},
			{`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'historical')`, []any{c.id}},
			{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, []any{c.channel, signer[:]}},
			{`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest) VALUES($1,$2,$3::jsonb,sha256(convert_to($3::jsonb::text,'UTF8')))`, []any{c.report, c.id, c.body}},
			{`INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at,last_applied_report_id,applied_tally) VALUES($1,$2,clock_timestamp(),$2,1)`, []any{c.id, c.report}},
			{`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id) SELECT $1,key,key,value,clock_timestamp(),$2 FROM jsonb_each(($3::jsonb)->'StatusItems')`, []any{c.id, c.report, c.body}},
		} {
			if _, err := h.ApplicationPool().Exec(ctx, step.sql, step.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatal(err)
	}
	// Prove the immutable042 result on its own schema before the current
	// generated reader and ingestion engine require later schema columns.
	for _, c := range cases {
		var quarantined, reset bool
		var paths []string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT platform IS NULL AND model_family IS NULL AND os_version IS NULL FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, c.id).Scan(&quarantined); err != nil || !quarantined {
			t.Fatalf("042 historical target escaped quarantine: %v err=%v", quarantined, err)
		}
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT model_target_error_paths,last_applied_report_id IS NULL FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, c.id).Scan(&paths, &reset); err != nil || len(paths) != 4 || !reset {
			t.Fatalf("042 history disposition/cursor not quarantined: %v reset=%v err=%v", paths, reset, err)
		}
	}
	latest, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), latest); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	effects := func() []byte {
		t.Helper()
		var raw []byte
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT jsonb_build_object('declarations',(SELECT jsonb_agg(to_jsonb(d)) FROM mdm_declarations d),'revisions',(SELECT jsonb_agg(to_jsonb(r)) FROM mdm_declaration_revisions r),'assignments',(SELECT jsonb_agg(to_jsonb(a)) FROM mdm_declaration_assignments a),'manifests',(SELECT jsonb_agg(to_jsonb(m)) FROM mdm_enrolment_declaration_manifests m),'queue',(SELECT jsonb_agg(to_jsonb(q)) FROM mdm_enrolment_queue q),'audit',(SELECT jsonb_agg(to_jsonb(e)) FROM audit_events e))`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	serve := func(c historical, body string) {
		t.Helper()
		_, err := engine.Serve(ctx, declarative.Request{EnrolmentID: c.id, Channel: mdmboundary.EnrolmentChannel{NormalisedID: c.channel, DeviceChannelID: c.channel, Type: "device"}, Endpoint: "status", Data: []byte(body), SignerCertificateDER: der})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range cases {
		target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), c.id)
		if err != nil || target.Platform != "" || target.ModelFamily != "" || target.OSVersion != "" {
			t.Fatalf("historical tuple escaped quarantine: %+v err=%v", target, err)
		}
		var paths []string
		var reset bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT model_target_error_paths,last_applied_report_id IS NULL FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, c.id).Scan(&paths, &reset); err != nil || len(paths) != 4 || !reset {
			t.Fatalf("history disposition/cursor not quarantined: %v reset=%v err=%v", paths, reset, err)
		}
		before := effects()
		if err := engine.Assign(ctx, declaration, c.id); err == nil {
			t.Fatal("upgrade target authorized Assign")
		}
		if _, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.upgrade-refused", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{c.id}}); err == nil {
			t.Fatal("upgrade target authorized Save")
		}
		if !bytes.Equal(before, effects()) {
			t.Fatal("refused upgrade mutation left effects")
		}
	}
	// The first Mac report is byte-identical to its historical applied report.
	// Its cursor reset is necessary for reapplication, not just digest insertion.
	mac := cases[0]
	serve(mac, mac.body)
	target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), mac.id)
	if err != nil || target.Platform != "macos" || target.OSVersion != "26.0" {
		t.Fatalf("identical post-upgrade report did not recover: %+v %v", target, err)
	}
	var before, after []byte
	snapshot := `SELECT jsonb_build_object('device',(SELECT to_jsonb(d) FROM mdm_devices d WHERE device_channel_id=$2),'facts',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.path) FROM mdm_declaration_status_facts f WHERE enrolment_id=$1),'typed',(SELECT to_jsonb(f) FROM mdm_enrolment_device_facts f WHERE enrolment_id=$1))`
	if err := h.ApplicationPool().QueryRow(ctx, snapshot, mac.id, mac.channel).Scan(&before); err != nil {
		t.Fatal(err)
	}
	serve(mac, mac.body)
	if err := h.ApplicationPool().QueryRow(ctx, snapshot, mac.id, mac.channel).Scan(&after); err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("immediate replay duplicated projection/provenance effects")
	}
	var applied, replayed int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT applied_tally,replay_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, mac.id).Scan(&applied, &replayed); err != nil || applied != 2 || replayed != 1 {
		t.Fatalf("cursor application counts=%d/%d err=%v", applied, replayed, err)
	}
	ios := cases[1]
	serve(ios, `{"StatusItems":{"device.operating-system.version":"18.1"},"Errors":[]}`)
	serve(ios, `{"StatusItems":{"package.list":[]},"Errors":[]}`)
	target, err = validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), ios.id)
	if err != nil || target.Platform != "" || target.OSVersion != "" {
		t.Fatalf("version-only laundered upgrade identity: %+v %v", target, err)
	}
	serve(ios, ios.body)
	target, err = validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), ios.id)
	if err != nil || target.Platform != "ios" || target.ModelFamily != "iPhone" || target.OSVersion != "18.0" {
		t.Fatalf("clean iOS report did not recover: %+v %v", target, err)
	}
	if err := engine.Assign(ctx, declaration, mac.id); err != nil {
		t.Fatalf("post-upgrade clean Assign refused: %v", err)
	}
}
