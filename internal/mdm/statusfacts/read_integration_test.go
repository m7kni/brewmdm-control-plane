package statusfacts_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	exports "github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// Trace real database calls at the process edge; no fake transaction or rows.
type queryCounter struct{ count atomic.Int64 }

func (counter *queryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}
func (*queryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestVersionedEnrolmentReaderPreservesV1AndChecksRetainedListProvenance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	files := fstest.MapFS{}
	paths, err := filepath.Glob("../../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		name := filepath.Base(path)
		if strings.HasPrefix(name, "PLACEHOLDER_") {
			continue
		}
		data, err := os.ReadFile(path) // #nosec G304 -- fixed test-owned schema glob.
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	if data, err := os.ReadFile("../../../db/schema/PLACEHOLDER_mdm_device_facts_v2.sql"); err == nil {
		if _, exists := files["999_mdm_device_facts_v2.sql"]; exists {
			t.Fatal("duplicate virtual schema key")
		}
		files["999_mdm_device_facts_v2.sql"] = &fstest.MapFile{Data: data}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	signers := map[string][]byte{}
	seed := func() (uuid.UUID, string) {
		t.Helper()
		id, channel := uuid.New(), "read-facts-"+uuid.NewString()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, id, channel); err != nil {
			t.Fatal(err)
		}
		if err := engine.Enable(ctx, id, "reader-test"); err != nil {
			t.Fatal(err)
		}
		signers[channel] = seedCanonicalStatusSigner(ctx, t, h, channel)
		return id, channel
	}
	main, mainChannel := seed()
	other, otherChannel := seed()
	absent, absentChannel := seed()
	ingest := func(id uuid.UUID, channel string) uuid.UUID {
		t.Helper()
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: id, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signers[channel], Endpoint: "status", Data: []byte(`{"StatusItems":{"device.operating-system.version":"26.0"},"Errors":[]}`)}); err != nil {
			t.Fatal(err)
		}
		var report uuid.UUID
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_applied_report_id FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&report); err != nil {
			t.Fatal(err)
		}
		return report
	}
	mainReport, otherReport := ingest(main, mainChannel), ingest(other, otherChannel)
	var at time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT observed_at FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='device.operating-system.version'`, main).Scan(&at); err != nil {
		t.Fatal(err)
	}
	// Independent base registry fixture, not generated from the extended registry.
	names := []string{"device.operating-system.version", "device.operating-system.build-version", "device.operating-system.supplemental.build-version", "device.operating-system.supplemental.extra-version", "device.power.battery-health", "account.list.caldav", "account.list.carddav", "account.list.exchange", "account.list.google", "account.list.ldap", "account.list.mail.incoming", "account.list.mail.outgoing", "account.list.subscribed-calendar", "security.certificate.list", "app.managed.list", "package.list", "security.lockdown-mode", "diskmanagement.filevault.enabled", "mdm.enrollment-type", "mdm.is-awaiting-configuration"}
	legacy := statusfacts.DeviceFacts{SchemaVersion: 1, Items: []statusfacts.Item{}}
	for _, name := range names {
		kind := "string"
		if strings.HasPrefix(name, "account.list.") {
			kind = "accounts"
		}
		switch name {
		case "security.certificate.list":
			kind = "certificates"
		case "app.managed.list":
			kind = "apps"
		case "package.list":
			kind = "packages"
		case "security.lockdown-mode", "diskmanagement.filevault.enabled", "mdm.is-awaiting-configuration":
			kind = "boolean"
		}
		legacy.Items = append(legacy.Items, statusfacts.Item{StatusItem: name, Kind: kind, State: "unreported", Value: json.RawMessage(`null`)})
	}
	reportText := mainReport.String()
	legacy.Items[0].State = "reported"
	legacy.Items[0].Value = json.RawMessage(`"26.0"`)
	legacy.Items[0].ObservedAt = &at
	legacy.Items[0].ReportID = &reportText
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, main); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at,authentication_generation) SELECT $1,1,$2,$3,$4,authentication_generation FROM mdm_declaration_status_reports WHERE id=$3`, main, raw, mainReport, at); err != nil {
		t.Fatal(err)
	}
	read := func(id uuid.UUID) (statusfacts.DeviceFacts, error) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return statusfacts.ReadEnrolment(ctx, tx, id)
	}
	normalized, err := read(main)
	if err != nil || normalized.SchemaVersion != statusfacts.CurrentSchemaVersion {
		t.Fatalf("v1 reader normalization: %+v %v", normalized, err)
	}
	oldBytes, _ := json.Marshal(legacy.Items)
	newBytes, _ := json.Marshal(normalized.Items[:len(legacy.Items)])
	if string(oldBytes) != string(newBytes) {
		t.Fatal("v1 reader changed legacy values/provenance")
	}
	for _, item := range normalized.Items[len(legacy.Items):] {
		if item.State != "unreported" || item.ObservedAt != nil || item.ReportID != nil || string(item.Value) != "null" {
			t.Fatal("normalization invented software-update provenance")
		}
	}
	var version int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT projection_version FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, main).Scan(&version); err != nil || version != 1 {
		t.Fatal("reader rewrote stored v1")
	}
	missing, err := read(absent)
	if err != nil || missing.SchemaVersion != statusfacts.CurrentSchemaVersion {
		t.Fatal("missing projection not unreported v2")
	}
	for _, item := range missing.Items {
		if item.State != "unreported" {
			t.Fatal("missing projection manufactured evidence")
		}
	}
	// A valid parent/cursor report cannot disguise a retained list element whose
	// report belongs to another enrolment. This checks the shared API itself.
	for i, item := range legacy.Items {
		if item.StatusItem == "package.list" {
			legacy.Items[i].State = "reported"
			legacy.Items[i].ObservedAt = &at
			legacy.Items[i].ReportID = &reportText
			value, _ := json.Marshal([]map[string]any{{"identifier": "A", "observedAt": at, "reportId": otherReport.String()}})
			legacy.Items[i].Value = value
		}
	}
	corrupt, _ := json.Marshal(legacy)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET device_facts=$2 WHERE enrolment_id=$1`, main, corrupt); err != nil {
		t.Fatal(err)
	}
	if _, err := read(main); err == nil {
		t.Fatal("retained cross-enrolment list report accepted")
	}
	actor, endpoint, emptyEndpoint := uuid.New(), uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{UserID: actor, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{endpoint, emptyEndpoint} {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$2,'test','active',clock_timestamp(),$3,'macos','/opt/homebrew')`, id, id.String(), actor); err != nil {
			t.Fatal(err)
		}
	}
	correlate := func(channel string, endpoint uuid.UUID) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, uuid.New(), channel, endpoint); err != nil {
			t.Fatal(err)
		}
	}
	correlate(mainChannel, endpoint)
	correlate(absentChannel, emptyEndpoint)
	many := func() (map[uuid.UUID]statusfacts.EnrolmentFacts, error) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return statusfacts.ReadCorrelatedMany(ctx, tx, []uuid.UUID{endpoint, emptyEndpoint})
	}
	if _, err := many(); err == nil {
		t.Fatal("uniquely selected malformed evidence collapsed into absence")
	}
	correlate(otherChannel, endpoint)
	selected, err := many()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := selected[endpoint]; exists {
		t.Fatal("ambiguous correlation selected evidence")
	}
	if selected[emptyEndpoint].EnrolmentID != absent.String() || selected[emptyEndpoint].DeviceFacts.SchemaVersion != statusfacts.CurrentSchemaVersion {
		t.Fatal("unique missing projection did not retain enrolment identity")
	}
	// Independently increase the selected population, each with a different real
	// accepted report. Query growth, not latency or private call order, is the
	// regression contract: one and many workloads must use only a few trips.
	endpoints := []uuid.UUID{}
	enrolments := []uuid.UUID{}
	reports := []uuid.UUID{}
	for i := 0; i < 24; i++ {
		enrolment, channel := seed()
		report := ingest(enrolment, channel)
		endpoint := uuid.New()
		// Retain older scalar and list witnesses while advancing the row cursor;
		// batch ownership must not require all items to equal the latest report.
		for _, payload := range []string{`{"StatusItems":{"package.list":[{"identifier":"A","version":"1"}]},"Errors":[],"FullReport":false}`, `{"StatusItems":{"management.declarations":{}},"Errors":[]}`} {
			if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signers[channel], Endpoint: "status", Data: []byte(payload)}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$2,'test','active',clock_timestamp(),$3,'macos','/opt/homebrew')`, endpoint, endpoint.String(), actor); err != nil {
			t.Fatal(err)
		}
		correlate(channel, endpoint)
		endpoints = append(endpoints, endpoint)
		enrolments = append(enrolments, enrolment)
		reports = append(reports, report)
	}
	config := h.ApplicationPool().Config()
	counter := &queryCounter{}
	config.ConnConfig.Tracer = counter
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer traced.Close()
	workload := func(ids []uuid.UUID) (map[uuid.UUID]statusfacts.EnrolmentFacts, int64, error) {
		t.Helper()
		tx, err := traced.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		counter.count.Store(0)
		facts, err := statusfacts.ReadCorrelatedMany(ctx, tx, ids)
		trips := counter.count.Load()
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
			t.Fatal(rollbackErr)
		}
		return facts, trips, err
	}
	counts := []int64{}
	for _, size := range []int{1, 8, 24} {
		facts, trips, err := workload(endpoints[:size])
		if err != nil || len(facts) != size {
			t.Fatalf("population %d read failed: %d %v", size, len(facts), err)
		}
		for i, endpoint := range endpoints[:size] {
			document := facts[endpoint]
			if document.EnrolmentID != enrolments[i].String() {
				t.Fatal("batch selected another enrolment")
			}
			item := document.DeviceFacts.Items[0]
			if item.State != "reported" || item.ReportID == nil || *item.ReportID != reports[i].String() {
				t.Fatal("batch lost enrolment/report provenance")
			}
		}
		counts = append(counts, trips)
		t.Logf("selected=%d actual PostgreSQL query trips=%d (retained scalar/list reports precede current cursor)", size, trips)
	}
	if counts[2] > counts[0]+2 || counts[2] > 5 {
		t.Fatalf("shared reader query fanout grows with selected population: one/several/many=%v", counts)
	}
	// Both consumers use the same actual database/reader, not a mock echo.
	exportService, err := exports.NewService(traced)
	if err != nil {
		t.Fatal(err)
	}
	job, err := exportService.Create(ctx, actor.String(), "batch-reader-export", exports.Devices)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := exportService.Open(ctx, actor.String(), job.ID, "json")
	if err != nil {
		t.Fatal(err)
	}
	var exportDoc struct {
		Rows []struct {
			ID    string                      `json:"deviceId"`
			Facts *statusfacts.EnrolmentFacts `json:"ddmFacts"`
		} `json:"rows"`
	}
	var file bytes.Buffer
	if err := artifact.WriteTo(ctx, &file); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(file.Bytes(), &exportDoc) != nil {
		t.Fatal("batch export malformed")
	}
	found := 0
	for _, row := range exportDoc.Rows {
		for i, endpoint := range endpoints {
			if row.ID == endpoint.String() {
				found++
				if row.Facts == nil || row.Facts.EnrolmentID != enrolments[i].String() {
					t.Fatal("many-endpoint export lost typed facts")
				}
			}
		}
	}
	if found != len(endpoints) {
		t.Fatal("many-endpoint export omitted selected endpoints")
	}
	var session uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,'general',decode(repeat('cd',32),'hex'),decode(repeat('ef',32),'hex'),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours') RETURNING id`, actor).Scan(&session); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	groupService := groups.NewService(traced, groups.Limits{PageItems: 100, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 100})
	preview, err := groupService.Preview(ctx, groups.PreviewInput{UserID: actor.String(), SessionID: session.String(), Rule: groups.Rule{Predicate: &groups.Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: "26.0"}}})
	if err != nil || len(preview.EndpointIDs) != len(endpoints) {
		t.Fatalf("many-endpoint real group preview: %+v %v", preview, err)
	}
	// Global report existence cannot authorize a report for a different pair.
	corruptItem := func(report string) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET device_facts=jsonb_set(device_facts,'{items,0,reportId}',to_jsonb($2::text)) WHERE enrolment_id=$1`, enrolments[0], report); err != nil {
			t.Fatal(err)
		}
	}
	for _, badReport := range []string{reports[1].String(), uuid.NewString()} {
		corruptItem(badReport)
		facts, _, err := workload(endpoints)
		if err == nil || facts != nil {
			t.Fatal("batch provenance corruption returned partial success")
		}
		if _, err := exportService.Create(ctx, actor.String(), "corrupt-"+badReport, exports.Devices); err == nil {
			t.Fatal("export accepted corrupt batch provenance")
		}
		if _, err := groupService.Preview(ctx, groups.PreviewInput{UserID: actor.String(), SessionID: session.String(), Rule: groups.Rule{Predicate: &groups.Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: "26.0"}}}); err == nil {
			t.Fatal("group accepted corrupt batch provenance")
		}
	}
	corruptItem(reports[0].String())
	// Legacy and stale projections are absence, whereas a current projection
	// containing a mixed-generation witness is corrupt evidence in every reader.
	var generation uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT authentication_generation FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolments[0]).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	assertUnavailable := func() {
		t.Helper()
		direct, err := read(enrolments[0])
		if err != nil {
			t.Fatal(err)
		}
		batch, _, err := workload(endpoints[:1])
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range []statusfacts.DeviceFacts{direct, batch[endpoints[0]].DeviceFacts} {
			for _, item := range doc.Items {
				if item.State != "unreported" {
					t.Fatalf("unproven generation exposed: %+v", item)
				}
			}
		}
	}
	for _, generationValue := range []any{nil, uuid.New()} {
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET authentication_generation=$2 WHERE enrolment_id=$1`, enrolments[0], generationValue); err != nil {
			t.Fatal(err)
		}
		assertUnavailable()
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET authentication_generation=$2 WHERE enrolment_id=$1`, enrolments[0], generation); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_status_reports SET authentication_generation=NULL WHERE id=$1`, reports[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := read(enrolments[0]); err == nil {
		t.Fatal("direct accepted current projection with legacy witness")
	}
	if _, _, err := workload(endpoints[:1]); err == nil {
		t.Fatal("batch accepted current projection with legacy witness")
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_status_reports SET authentication_generation=$2 WHERE id=$1`, reports[0], generation); err != nil {
		t.Fatal(err)
	}
	// An all-unreported document still needs its last-applied witness checked.
	unreported, _ := json.Marshal(statusfacts.Unreported())
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET device_facts=$2 WHERE enrolment_id=$1`, enrolments[0], unreported); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_status_reports SET authentication_generation=gen_random_uuid() WHERE id=(SELECT last_applied_report_id FROM mdm_enrolment_device_facts WHERE enrolment_id=$1)`, enrolments[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := read(enrolments[0]); err == nil {
		t.Fatal("direct accepted empty document with old applied witness")
	}
	if _, _, err := workload(endpoints[:1]); err == nil {
		t.Fatal("batch accepted empty document with old applied witness")
	}
	cancelled, cancelRead := context.WithCancel(ctx)
	cancelRead()
	tx, err := traced.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if facts, err := statusfacts.ReadCorrelatedMany(cancelled, tx, endpoints); err == nil || facts != nil {
		t.Fatal("cancelled batch returned partial success")
	}
}

// Construct a parseable channel-associated signer, not device-recorded evidence.
func seedCanonicalStatusSigner(ctx context.Context, t *testing.T, h *testdb.Harness, channel string) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	return der
}
