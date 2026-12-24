package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	exports "github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// facts2HTTP uses actual persisted browser credentials, ingestion, reads,
// materialization and audit appenders. Every witness below is constructed.
type facts2HTTP struct {
	ctx       context.Context
	h         *testdb.Harness
	session   auth.Session
	endpoint  uuid.UUID
	enrolment uuid.UUID
	signerDER []byte
	channel   string
	engine    *declarative.PostgresEngine
	reads     *ownerread.Service
	store     *auth.Store
	reports   *ReportBrowserSessions
	exports   *exports.Service
}

// startFacts2HTTPHarness returns a harness holding the current schema, built
// with Build, on its own clone of the binary's template.
func startFacts2HTTPHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	paths, err := filepath.Glob("../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		name := filepath.Base(path)
		if strings.HasPrefix(name, "PLACEHOLDER_") {
			continue
		}
		data, err := os.ReadFile(path) // #nosec G304 -- fixed test schema directory.
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	data, err := os.ReadFile("../../db/schema/PLACEHOLDER_mdm_device_facts_v2.sql")
	if err == nil {
		const virtual = "999_mdm_device_facts_v2.sql"
		if _, exists := files[virtual]; exists {
			t.Fatal("duplicate virtual schema key")
		}
		files[virtual] = &fstest.MapFile{Data: data}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func newFacts2HTTP(t *testing.T) *facts2HTTP {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	h := startFacts2HTTPHarness(t)
	session, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), testBrowserBytes(browserauth.BrowserAuthGeneralSessionTokenBytes, 0x41)...))
	csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), testBrowserBytes(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42)...))
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, session.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	f := &facts2HTTP{ctx: ctx, h: h, session: session, endpoint: uuid.New(), enrolment: uuid.New(), channel: "facts2-" + uuid.NewString()}
	f.store = auth.NewStore(h.ApplicationPool())
	var err error
	f.reports, err = NewReportBrowserSessions(f.store, h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	f.exports, err = exports.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	f.reads = ownerread.NewService(h.ApplicationPool(), 100, 4<<20)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,created_at,enrollment_approving_owner_user_id) VALUES($1,'Constructed software update Mac','test','active','macos','/opt/homebrew','2026-09-01T12:00:00Z',$2)`, f.endpoint, session.UserID); err != nil {
		t.Fatal(err)
	}
	// Agent evidence is a separate existing observation, never merged with DDM.
	observation := uuid.New()
	agent := `{"operatingSystem":{"version":"26.0","build":"25A"},"hardware":{"architecture":"arm64","modelIdentifier":"ConstructedModel","marketingName":"Constructed Mac","serialNumber":"SYNTHETIC"}}`
	digest := sha256.Sum256([]byte(agent))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,'2026-09-01T12:00:00Z','2026-09-01T12:00:01Z',$3,$4::jsonb)`, observation, f.endpoint, digest[:], agent); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,'2026-09-01T12:00:00Z','2026-09-01T12:00:01Z')`, f.endpoint, observation); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, f.channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, f.enrolment, f.channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, uuid.New(), f.channel, f.endpoint); err != nil {
		t.Fatal(err)
	}
	f.signerDER = seedCanonicalStatusSigner(ctx, t, h, f.channel)
	f.engine = declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := f.engine.Enable(ctx, f.enrolment, "facts2-test"); err != nil {
		t.Fatal(err)
	}
	f.ingest(t, `{"StatusItems":{"softwareupdate.device-id":"ConstructedModel","softwareupdate.install-state":"prepared","softwareupdate.install-reason":{"reason":["declaration"],"declaration-id":"constructed-update"},"softwareupdate.pending-version":{"os-version":"26.1","build-version":"25B","target-local-date-time":"2026-11-01T18:30:00"},"softwareupdate.failure-reason":{"count":0}},"Errors":[],"FullReport":true}`)
	return f
}

func (f *facts2HTTP) ingest(t *testing.T, raw string) {
	t.Helper()
	_, err := f.engine.Serve(f.ctx, declarative.Request{EnrolmentID: f.enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: f.channel, DeviceChannelID: f.channel, Type: "device"}, SignerCertificateDER: f.signerDER, Endpoint: "status", Data: []byte(raw)})
	if err != nil {
		t.Fatal(err)
	}
}
func (f *facts2HTTP) router(t *testing.T, responseLimit uint64) chi.Router {
	t.Helper()
	r := chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(r, OwnerWaveTwoRoutesConfig{Sessions: f.store, Reads: f.reads, Activation: policy.NewService(f.h.ApplicationPool(), nil, audit.NewPostgresAppender()), Compliance: compliance.NewService(f.h.ApplicationPool(), audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin, CursorUTF8Bytes: 4096, ResponseBytes: responseLimit}); err != nil {
		t.Fatal(err)
	}
	if err := exports.MountHTTPRoutes(r, exports.HTTPConfig{Sessions: f.reports, Service: f.exports, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	return r
}
func (f *facts2HTTP) request(t *testing.T, r http.Handler, method, path, key string) *httptest.ResponseRecorder {
	t.Helper()
	body := ""
	if method == http.MethodPost {
		body = `{"model":"devices"}`
	}
	return f.requestBody(t, r, method, path, key, body)
}

func (f *facts2HTTP) requestBody(t *testing.T, r http.Handler, method, path, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(f.ctx)
	request.AddCookie(testBrowserSessionCookie(browserauth.BrowserAuthGeneralSessionTokenBytes, 0x41))
	request.AddCookie(testBrowserCSRFCookie(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42))
	request.Header.Set("X-CSRF-Token", testBrowserHeader(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42))
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", key)
	}
	response := httptest.NewRecorder()
	r.ServeHTTP(response, request)
	return response
}

// assertDDM checks the typed document of a read at version: 6, the Mac view
// (without the iOS-only items), for a Mac owner read and for the materialized
// export alike.
func (f *facts2HTTP) assertDDM(t *testing.T, raw json.RawMessage, version int) {
	t.Helper()
	var ddm struct {
		EnrolmentID string `json:"enrolmentId"`
		DeviceFacts struct {
			SchemaVersion int `json:"schemaVersion"`
			Items         []struct {
				Name   string          `json:"statusItem"`
				State  string          `json:"state"`
				Value  json.RawMessage `json:"value"`
				Report string          `json:"reportId"`
				At     time.Time       `json:"observedAt"`
			} `json:"items"`
		} `json:"deviceFacts"`
	}
	if json.Unmarshal(raw, &ddm) != nil || ddm.EnrolmentID != f.enrolment.String() || ddm.DeviceFacts.SchemaVersion != version {
		t.Fatalf("missing validated public v2 DDM facts: %s", raw)
	}
	var report uuid.UUID
	var at time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT report_id,observed_at FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='softwareupdate.install-state'`, f.enrolment).Scan(&report, &at); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range ddm.DeviceFacts.Items {
		if item.Name == "softwareupdate.install-state" {
			found = true
			if item.State != "reported" || string(item.Value) != `"prepared"` || item.Report != report.String() || !item.At.Equal(at) {
				t.Fatalf("independently expected value/provenance absent: %+v", item)
			}
		}
	}
	if !found {
		t.Fatal("software update item absent")
	}
}
func (f *facts2HTTP) effects(t *testing.T) string {
	t.Helper()
	var value string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT jsonb_build_array(
	 (SELECT COALESCE(jsonb_agg(to_jsonb(j) ORDER BY j.id),'[]') FROM materialized_export_jobs j WHERE created_by_user_id=$1),
	 (SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.export_id,a.format),'[]') FROM materialized_export_artifacts a JOIN materialized_export_jobs j ON j.id=a.export_id WHERE j.created_by_user_id=$1),
	 (SELECT COALESCE(jsonb_agg(to_jsonb(d) ORDER BY d.export_id),'[]') FROM materialized_export_audit_events d WHERE actor_user_id=$1),
	 (SELECT COALESCE(jsonb_agg(to_jsonb(e) ORDER BY e.id),'[]') FROM audit_events e WHERE actor_user_id=$1 AND event_type IN ('export.materialized','export.downloaded'))
	)::text`, f.session.UserID).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}
func (f *facts2HTTP) expire(t *testing.T, kind string) {
	t.Helper()
	query := `UPDATE sessions SET revoked_at=NULL,idle_expires_at=clock_timestamp()+interval '1 hour',absolute_expires_at=clock_timestamp()+interval '2 hours' WHERE id=$1`
	if _, err := f.h.ApplicationPool().Exec(f.ctx, query, f.session.ID); err != nil {
		t.Fatal(err)
	}
	switch kind {
	case "revoked":
		query = `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`
	case "idle":
		query = `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 minute' WHERE id=$1`
	case "absolute":
		query = `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '2 minutes',absolute_expires_at=clock_timestamp()-interval '1 minute' WHERE id=$1`
	default:
		t.Fatal("unknown expiry fixture")
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, query, f.session.ID); err != nil {
		t.Fatal(err)
	}
}

func TestOwnerDeviceFactsV2MountedAuthorizationAndResponseBudget(t *testing.T) {
	t.Parallel()
	f := newFacts2HTTP(t)
	r := f.router(t, 4<<20)
	paths := []string{"/api/v1/devices", "/api/v1/devices/" + f.endpoint.String()}
	for _, path := range paths {
		response := f.request(t, r, http.MethodGet, path, "")
		if response.Code != 200 {
			t.Fatalf("%s: %d %s", path, response.Code, response.Body.String())
		}
		var row map[string]json.RawMessage
		if path == paths[0] {
			var page struct {
				Items []map[string]json.RawMessage `json:"items"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 1 {
				t.Fatalf("list: %v", err)
			}
			row = page.Items[0]
		} else if err := json.Unmarshal(response.Body.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		f.assertDDM(t, row["ddmFacts"], statusfacts.SchemaVersionV6)
		if !bytes.Contains(row["facts"], []byte(`"osVersion":"26.0"`)) || !bytes.Contains(row["facts"], []byte(`"architecture":"arm64"`)) {
			t.Fatalf("agent facts changed: %s", row["facts"])
		}
		for _, csrf := range []string{"", "mismatched"} {
			request := httptest.NewRequest(http.MethodGet, path, nil).WithContext(f.ctx)
			request.AddCookie(testBrowserSessionCookie(browserauth.BrowserAuthGeneralSessionTokenBytes, 0x41))
			request.AddCookie(testBrowserCSRFCookie(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42))
			request.Header.Set("X-CSRF-Token", csrf)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			response := httptest.NewRecorder()
			r.ServeHTTP(response, request)
			if response.Code != 401 || bytes.Contains(response.Body.Bytes(), []byte("ddmFacts")) {
				t.Fatalf("CSRF refusal: %d %s", response.Code, response.Body.String())
			}
		}
	}
	// An enlarged yet legal per-item document is produced by accepted ingestion.
	large := strings.Repeat("x", 30<<10)
	f.ingest(t, `{"StatusItems":{"softwareupdate.device-id":"`+large+`","softwareupdate.install-reason":{"reason":["declaration"],"declaration-id":"`+large+`"}},"Errors":[]}`)
	// Freeze the real list evaluation using its signed pagination cursor. This
	// avoids substituting a fake clock/read service at the byte boundary.
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,created_at,enrollment_approving_owner_user_id) VALUES($1,'Newer cursor endpoint','test','active','macos','/opt/homebrew',clock_timestamp(),$2)`, uuid.New(), f.session.UserID); err != nil {
		t.Fatal(err)
	}
	f.reads = ownerread.NewService(f.h.ApplicationPool(), 1, 4<<20)
	first, err := f.reads.ListDevicesQuery(f.ctx, f.session, ownerread.ListQuery{})
	if err != nil || first.NextCursor == nil {
		t.Fatalf("cursor probe: %v", err)
	}
	page, err := f.reads.ListDevicesQuery(f.ctx, f.session, ownerread.ListQuery{Cursor: *first.NextCursor})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != f.endpoint.String() {
		t.Fatalf("enlarged real service probe: %+v %v", page, err)
	}
	var emitted bytes.Buffer
	encoder := json.NewEncoder(&emitted)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(page); err != nil {
		t.Fatal(err)
	}
	responseLimit := uint64(emitted.Len()) // #nosec G115 -- bytes.Buffer length is nonnegative.
	path := "/api/v1/devices?cursor=" + *first.NextCursor
	response := f.request(t, f.router(t, responseLimit), http.MethodGet, path, "")
	if response.Code != 200 || !bytes.Equal(response.Body.Bytes(), emitted.Bytes()) {
		t.Fatalf("exact emitted boundary: %d got=%d want=%d", response.Code, response.Body.Len(), responseLimit)
	}
	response = f.request(t, f.router(t, responseLimit-1), http.MethodGet, path, "")
	if response.Code != 503 || bytes.Contains(response.Body.Bytes(), []byte("ddmFacts")) || bytes.Contains(response.Body.Bytes(), []byte(large[:100])) {
		t.Fatalf("one-byte refusal leaked partial facts: %d %s", response.Code, response.Body.String())
	}
	for _, kind := range []string{"revoked", "idle", "absolute"} {
		f.expire(t, kind)
		for _, path := range paths {
			response := f.request(t, r, http.MethodGet, path, "")
			if response.Code != 401 || bytes.Contains(response.Body.Bytes(), []byte("ddmFacts")) {
				t.Fatalf("%s %s refusal: %d", kind, path, response.Code)
			}
		}
	}
}

func (f *facts2HTTP) create(t *testing.T, r http.Handler, key string) exports.Job {
	t.Helper()
	response := f.request(t, r, http.MethodPost, "/api/v1/exports", key)
	if response.Code != 201 {
		t.Fatalf("create: %d %s", response.Code, response.Body.String())
	}
	var job exports.Job
	if err := json.Unmarshal(response.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}
	return job
}
func (f *facts2HTTP) download(t *testing.T, r http.Handler, job exports.Job, format string) []byte {
	t.Helper()
	response := f.request(t, r, http.MethodGet, "/api/v1/exports/"+job.ID+"/"+format, "")
	wantType := "application/json"
	if format == "csv" {
		wantType = "text/csv"
	}
	if response.Code != 200 || response.Header().Get("Content-Type") != wantType || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Disposition") != "attachment; filename=devices-export-"+job.ID+"."+format {
		t.Fatalf("download headers/status: %d %v", response.Code, response.Header())
	}
	var stored, digest []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT content,content_digest FROM materialized_export_artifacts WHERE export_id=$1 AND format=$2`, job.ID, format).Scan(&stored, &digest); err != nil {
		t.Fatal(err)
	}
	actual := sha256.Sum256(response.Body.Bytes())
	if !bytes.Equal(stored, response.Body.Bytes()) || !bytes.Equal(digest, actual[:]) {
		t.Fatal("download bytes/digest differ from stored artifact")
	}
	return append([]byte(nil), response.Body.Bytes()...)
}
func TestDevicesV2ExportMountedAuthorizationAndDownloads(t *testing.T) {
	t.Parallel()
	f := newFacts2HTTP(t)
	r := f.router(t, 4<<20)
	job := f.create(t, r, "facts2-export-success-key")
	var document struct {
		SchemaVersion string                       `json:"schemaVersion"`
		Rows          []map[string]json.RawMessage `json:"rows"`
	}
	raw := f.download(t, r, job, "json")
	if json.Unmarshal(raw, &document) != nil || document.SchemaVersion != "brewmdm.materialized-export/v2" || len(document.Rows) != 1 {
		t.Fatalf("Devices v2 artifact absent: %s", raw)
	}
	f.assertDDM(t, document.Rows[0]["ddmFacts"], statusfacts.SchemaVersionV6)
	if !bytes.Contains(document.Rows[0]["facts"], []byte(`"version": "26.0"`)) && !bytes.Contains(document.Rows[0]["facts"], []byte(`"version":"26.0"`)) {
		t.Fatal("export lost agent facts")
	}
	csvBytes := f.download(t, r, job, "csv")
	records, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil || len(records) != 2 || records[0][len(records[0])-4] != "ddmFacts" {
		t.Fatalf("CSV v2 column missing: %v", err)
	}
	f.assertDDM(t, json.RawMessage(records[1][len(records[1])-4]), statusfacts.SchemaVersionV6)
	f.ingest(t, `{"StatusItems":{"softwareupdate.install-state":"installing"},"Errors":[]}`)
	if !bytes.Equal(raw, f.download(t, r, job, "json")) || !bytes.Equal(csvBytes, f.download(t, r, job, "csv")) {
		t.Fatal("later status ingestion mutated immutable artifacts")
	}
	for _, kind := range []string{"revoked", "idle", "absolute"} {
		f.expire(t, kind)
		before := f.effects(t)
		for _, request := range []struct{ method, path, key string }{{http.MethodPost, "/api/v1/exports", "refused-export-" + kind + "-key"}, {http.MethodGet, "/api/v1/exports/" + job.ID + "/json", ""}, {http.MethodGet, "/api/v1/exports/" + job.ID + "/csv", ""}} {
			response := f.request(t, r, request.method, request.path, request.key)
			if response.Code != 401 {
				t.Fatalf("%s %s authorization: %d", kind, request.path, response.Code)
			}
		}
		if before != f.effects(t) {
			t.Fatal("rejected creation/download changed actor-scoped jobs/artifacts/audits")
		}
	}
}

func TestDevicesV2ExportMountedPreservesHistoricalV1AndReplay(t *testing.T) {
	t.Parallel()
	f := newFacts2HTTP(t)
	r := f.router(t, 4<<20)
	// Constructed from the named-base public v1 contract, NOT the current
	// serializer and NOT device-recorded evidence. Fixed bytes remain immutable.
	oldJSON := []byte(`{"schemaVersion":"brewmdm.materialized-export/v1","model":"devices","sourceAt":"2026-09-01T12:00:00Z","rows":[{"deviceId":"11111111-1111-4111-8111-111111111111","name":"Historical constructed Mac","placement":null,"authorityStatus":"active","liveness":"never-seen","lastSeenAt":"2026-09-01T12:00:00Z","variant":"test","createdAt":"2026-09-01T12:00:00Z","revokedAt":null,"sourceObservationId":null,"factCollectedAt":null,"facts":null}]}`)
	oldCSV := []byte("sourceAt,deviceId,name,placement,authorityStatus,liveness,lastSeenAt,variant,createdAt,revokedAt,sourceObservationId,factCollectedAt,facts\n2026-09-01T12:00:00Z,\"\"\"11111111-1111-4111-8111-111111111111\"\"\",\"\"\"Historical constructed Mac\"\"\",null,\"\"\"active\"\"\",\"\"\"never-seen\"\"\",\"\"\"2026-09-01T12:00:00Z\"\"\",\"\"\"test\"\"\",\"\"\"2026-09-01T12:00:00Z\"\"\",null,null,null,null\n")
	key := "facts2-historical-replay-key"
	digest := sha256.Sum256([]byte("brewmdm.materialized-export.idempotency/v1\x00" + f.session.UserID + "\x00" + key))
	var now time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	old := exports.Job{ID: uuid.NewString(), Model: exports.Devices, SourceAt: time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC), RowCount: 1, CreatedAt: now.UTC(), ExpiresAt: now.UTC().Add(time.Hour)}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO materialized_export_jobs(id,created_by_user_id,idempotency_digest,model,source_at,row_count,created_at,expires_at) VALUES($1,$2,$3,'devices',$4,1,$5,$6)`, old.ID, f.session.UserID, digest[:], old.SourceAt, old.CreatedAt, old.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	for format, content := range map[string][]byte{"json": oldJSON, "csv": oldCSV} {
		hash := sha256.Sum256(content)
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO materialized_export_artifacts(export_id,format,content_digest,content) VALUES($1,$2,$3,$4)`, old.ID, format, hash[:], content); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(oldJSON, f.download(t, r, old, "json")) || !bytes.Equal(oldCSV, f.download(t, r, old, "csv")) {
		t.Fatal("historical initial download changed")
	}
	newJob := f.create(t, r, "facts2-new-v2-export-key")
	newJSON := f.download(t, r, newJob, "json")
	if !bytes.Contains(newJSON, []byte(`"schemaVersion":"brewmdm.materialized-export/v2"`)) {
		t.Fatal("new Devices export did not adopt v2")
	}
	f.ingest(t, `{"StatusItems":{"softwareupdate.install-state":"failed"},"Errors":[]}`)
	before := f.effects(t)
	replay := f.create(t, r, key)
	if replay.ID != old.ID || replay.Model != old.Model || replay.RowCount != old.RowCount || !replay.SourceAt.Equal(old.SourceAt) || !replay.CreatedAt.Equal(old.CreatedAt) || !replay.ExpiresAt.Equal(old.ExpiresAt) || before != f.effects(t) {
		t.Fatalf("historical replay changed metadata/materialization: %+v want %+v", replay, old)
	}
	if !bytes.Equal(oldJSON, f.download(t, r, old, "json")) || !bytes.Equal(oldCSV, f.download(t, r, old, "csv")) {
		t.Fatal("v2 introduction/replay rewrote historical bytes")
	}
}

func TestDevicesV2ExportMountedArtifactBudgetRollback(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"json-only", "csv-only"} {
		t.Run(kind, func(t *testing.T) {
			f := newFacts2HTTP(t)
			// A 10 MiB artifact limit, so that a small fleet overflows it.
			limited, err := exports.NewService(f.h.ApplicationPool(), exports.WithLimits(adminapi.ExportLimits{PartBytes: 4 << 20, ArtifactBytes: 10 << 20}))
			if err != nil {
				t.Fatal(err)
			}
			f.exports = limited
			r := f.router(t, 4<<20)
			// Baseline v2 success uses real status evidence before overflow seeding.
			job := f.create(t, r, "facts2-budget-baseline-key")
			baselineBytes := f.download(t, r, job, "json")
			if !bytes.Contains(baselineBytes, []byte(`"schemaVersion":"brewmdm.materialized-export/v2"`)) {
				t.Fatal("Devices v2 missing")
			}
			var baseline struct {
				Rows []map[string]any `json:"rows"`
			}
			if err := json.Unmarshal(baselineBytes, &baseline); err != nil || len(baseline.Rows) != 1 {
				t.Fatalf("baseline row: %v", err)
			}
			baselineDDM, err := json.Marshal(baseline.Rows[0]["ddmFacts"])
			if err != nil {
				t.Fatal(err)
			}
			f.assertDDM(t, baselineDDM, statusfacts.SchemaVersionV6)
			name := "budget dataset"
			if kind == "csv-only" {
				name = strings.Repeat(`"`, 2048)
			}
			// Independent requirement-derived row encoding, not production bounded
			// buffers or an oversized mock result. All generated UUIDs have equal size.
			at := "2026-09-01T12:00:00+00:00"
			row := map[string]any{"deviceId": "11111111-1111-4111-8111-111111111111", "name": name + "-000001", "placement": nil, "authorityStatus": "active", "liveness": "never-seen", "lastSeenAt": at, "variant": "test", "createdAt": at, "revokedAt": nil, "sourceObservationId": nil, "factCollectedAt": nil, "facts": nil, "ddmFacts": nil, "homebrewHealth": nil, "platform": nil, "factsState": "not_collected", "ddmFactsState": "not_collected"}
			encoded, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			columns := []string{"deviceId", "name", "placement", "authorityStatus", "liveness", "lastSeenAt", "variant", "createdAt", "revokedAt", "sourceObservationId", "factCollectedAt", "facts", "homebrewHealth", "ddmFacts", "platform", "factsState", "ddmFactsState"}
			var csvRow bytes.Buffer
			writer := csv.NewWriter(&csvRow)
			record := []string{"2026-10-01T12:00:00.123456Z"}
			for _, column := range columns {
				value, err := json.Marshal(row[column])
				if err != nil {
					t.Fatal(err)
				}
				record = append(record, string(value))
			}
			if err := writer.Write(record); err != nil {
				t.Fatal(err)
			}
			writer.Flush()
			if err := writer.Error(); err != nil {
				t.Fatal(err)
			}
			const limit = 10 << 20
			perRow := len(encoded) + 1
			if kind == "csv-only" {
				perRow = csvRow.Len()
			}
			count := limit/perRow + 100
			jsonSize := count*(len(encoded)+1) + 1024
			csvSize := count*csvRow.Len() + 1024
			if count > 100000 || kind == "json-only" && (jsonSize <= limit || csvSize >= limit-65536) || kind == "csv-only" && (csvSize <= limit || jsonSize >= limit-65536) {
				t.Fatalf("fixture does not independently isolate bound: rows=%d json=%d csv=%d", count, jsonSize, csvSize)
			}
			t.Logf("constructed dataset %s: rows=%d estimated JSON=%d CSV=%d bound=%d; >64KiB separation from other bound", kind, count, jsonSize, csvSize, limit)
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,created_at,last_seen_at,enrollment_approving_owner_user_id) SELECT gen_random_uuid(),$1 || '-' || lpad(ordinal::text,6,'0'),'test','active','macos','/opt/homebrew','2026-09-01T12:00:00Z','2026-09-01T12:00:00Z',$3::uuid FROM generate_series(1,$2::integer) AS ordinal`, name, count, f.session.UserID); err != nil {
				t.Fatal(err)
			}
			// Derive actual encoded dataset sizes independently from actual persisted
			// UUIDs/names and the fixed constructor's other public fields. Include
			// the already validated baseline row and both public format headers.
			rows, err := f.h.ApplicationPool().Query(f.ctx, `SELECT id::text,name FROM managed_endpoints WHERE id<>$1 ORDER BY id`, f.endpoint)
			if err != nil {
				t.Fatal(err)
			}
			allRows := []map[string]any{baseline.Rows[0]}
			for rows.Next() {
				var id, name string
				if err := rows.Scan(&id, &name); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				actual := map[string]any{}
				for key, value := range row {
					actual[key] = value
				}
				actual["deviceId"] = id
				actual["name"] = name
				allRows = append(allRows, actual)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				t.Fatal(err)
			}
			var jsonRowsBytes int
			for i, row := range allRows {
				encoded, err := json.Marshal(row)
				if err != nil {
					t.Fatal(err)
				}
				jsonRowsBytes += len(encoded)
				if i > 0 {
					jsonRowsBytes++
				}
			}
			jsonHeader := func(source string) int {
				encoded, err := json.Marshal(map[string]any{"schemaVersion": "brewmdm.materialized-export/v2", "model": "devices", "sourceAt": source})
				if err != nil {
					t.Fatal(err)
				}
				return len(encoded) - 1 + len(`,"rows":[`) + len(`]}`)
			}
			csvSizeFor := func(source string) int {
				var output bytes.Buffer
				writer := csv.NewWriter(&output)
				if err := writer.Write(append([]string{"sourceAt"}, columns...)); err != nil {
					t.Fatal(err)
				}
				for _, row := range allRows {
					record := []string{source}
					for _, column := range columns {
						value, err := json.Marshal(row[column])
						if err != nil {
							t.Fatal(err)
						}
						record = append(record, string(value))
					}
					if err := writer.Write(record); err != nil {
						t.Fatal(err)
					}
				}
				writer.Flush()
				if err := writer.Error(); err != nil {
					t.Fatal(err)
				}
				return output.Len()
			}
			// PostgreSQL source timestamps have microsecond precision. Every emitted
			// UTC sourceAt lies within these length bounds, including CSV per-row use.
			const minSource = "2026-10-01T12:00:00Z"
			const maxSource = "2026-10-01T12:00:00.123456Z"
			jsonMin, jsonMax := jsonRowsBytes+jsonHeader(minSource), jsonRowsBytes+jsonHeader(maxSource)
			csvMin, csvMax := csvSizeFor(minSource), csvSizeFor(maxSource)
			if kind == "json-only" && (jsonMin <= limit || csvMax > limit) || kind == "csv-only" && (csvMin <= limit || jsonMax > limit) {
				t.Fatalf("actual independently encoded dataset does not isolate bound: JSON=[%d,%d] CSV=[%d,%d]", jsonMin, jsonMax, csvMin, csvMax)
			}
			t.Logf("actual independently encoded %s rows=%d JSON=[%d,%d] CSV=[%d,%d] 10MiB=%d", kind, len(allRows), jsonMin, jsonMax, csvMin, csvMax, limit)
			before := f.effects(t)
			key := "facts2-overflow-" + kind + "-key"
			response := f.request(t, r, http.MethodPost, "/api/v1/exports", key)
			if response.Code != 413 || response.Body.String() != "{\"error\":\"This export is larger than the largest file an export can be.\"}\n" {
				t.Fatalf("actual materializer overflow: %d %s", response.Code, response.Body.String())
			}
			if before != f.effects(t) {
				t.Fatal("overflow left partial job/artifact/materialization audit effects")
			}
			var exposed int
			digest := sha256.Sum256([]byte("brewmdm.materialized-export.idempotency/v1\x00" + f.session.UserID + "\x00" + key))
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM materialized_export_jobs WHERE created_by_user_id=$1 AND idempotency_digest=$2`, f.session.UserID, digest[:]).Scan(&exposed); err != nil || exposed != 0 {
				t.Fatalf("failed request exposed downloadable job: %d %v", exposed, err)
			}
		})
	}
}

func TestDeviceFactsV2PersistenceRejectsDowngradeAndMismatch(t *testing.T) {
	t.Parallel()
	f := newFacts2HTTP(t)
	var before []byte
	var version int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT projection_version,device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, f.enrolment).Scan(&version, &before); err != nil || version != statusfacts.CurrentSchemaVersion {
		t.Fatalf("v2 persistence missing: %d %v", version, err)
	}
	for _, query := range []string{
		`UPDATE mdm_enrolment_device_facts SET projection_version=1 WHERE enrolment_id=$1`,
		`UPDATE mdm_enrolment_device_facts SET projection_version=1,device_facts=jsonb_set(device_facts,'{schemaVersion}','1') WHERE enrolment_id=$1`,
		`UPDATE mdm_enrolment_device_facts SET device_facts=jsonb_set(device_facts,'{schemaVersion}','99') WHERE enrolment_id=$1`,
		`UPDATE mdm_enrolment_device_facts SET device_facts=jsonb_set(device_facts,'{schemaVersion}','"2"') WHERE enrolment_id=$1`,
	} {
		_, err := f.h.ApplicationPool().Exec(f.ctx, query, f.enrolment)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("invalid writer not atomically refused: %v", err)
		}
		var after []byte
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT projection_version,device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, f.enrolment).Scan(&version, &after); err != nil || version != statusfacts.CurrentSchemaVersion || !bytes.Equal(before, after) {
			t.Fatal("refused update altered projection")
		}
	}
}

func TestDeviceFactsReadRejectsCrossEnrolmentProvenance(t *testing.T) {
	t.Parallel()
	f := newFacts2HTTP(t)
	r := f.router(t, 4<<20)
	other, channel, report := uuid.New(), "other-"+uuid.NewString(), uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1)`, other, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest) SELECT $1,$2,report,sha256(convert_to(report::text,'UTF8')) FROM (SELECT '{"StatusItems":{},"Errors":[]}'::jsonb AS report) seed`, report, other); err != nil {
		t.Fatal(err)
	}
	// Keep the cursor FK valid but corrupt only one retained legacy item.
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolment_device_facts SET device_facts=jsonb_set(device_facts,'{items}',(SELECT jsonb_agg(CASE WHEN item->>'statusItem'='device.operating-system.version' THEN item || jsonb_build_object('state','reported','value','26.0','reportId',$2::text,'observedAt','2026-09-01T12:00:00Z') ELSE item END) FROM jsonb_array_elements(device_facts->'items') item)) WHERE enrolment_id=$1`, f.enrolment, report.String()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/devices", "/api/v1/devices/" + f.endpoint.String()} {
		response := f.request(t, r, http.MethodGet, path, "")
		if response.Code != 503 || bytes.Contains(response.Body.Bytes(), []byte("ddmFacts")) {
			t.Fatalf("cross-enrolment Owner read accepted: %d", response.Code)
		}
	}
	reader, err := deviceread.NewService(f.h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Device(f.ctx, f.session, f.endpoint.String()); !errors.Is(err, deviceread.ErrUnavailable) {
		t.Fatalf("MDM provenance read: %v", err)
	}
	groupService := groups.NewService(f.h.ApplicationPool(), groups.Limits{PageItems: 100, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 100})
	preview, err := groupService.Preview(f.ctx, groups.PreviewInput{UserID: f.session.UserID, SessionID: f.session.ID, Rule: groups.Rule{Predicate: &groups.Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: "26.0"}}})
	if err == nil && len(preview.EndpointIDs) != 0 {
		t.Fatal("corrupt provenance manufactured group match")
	}
	before := f.effects(t)
	response := f.request(t, r, http.MethodPost, "/api/v1/exports", "facts2-corrupt-export-key")
	if response.Code != 503 || before != f.effects(t) {
		t.Fatalf("corrupt provenance export wrote effects: %d", response.Code)
	}
}

func TestReportBrowserSessionsReestablishRoleCapability(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()

	tests := []struct {
		name       string
		role       string
		capability authz.Capability
		allowed    bool
	}{
		{name: "owner reads", role: "owner", capability: authz.ReportsRead, allowed: true},
		{name: "admin manages", role: "admin", capability: authz.ReportsManage, allowed: true},
		{name: "auditor reads", role: "auditor", capability: authz.ReportsRead, allowed: true},
		{name: "auditor cannot manage", role: "auditor", capability: authz.ReportsManage, allowed: false},
		{name: "operator cannot read", role: "operator", capability: authz.ReportsRead, allowed: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			session, _ := seedOwnerEnrollmentSession(ctx, t, harness, test.role)
			store := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return session, nil
			})
			sessions, err := NewReportBrowserSessions(store, harness.ApplicationPool())
			if err != nil {
				t.Fatalf("NewReportBrowserSessions() error = %v", err)
			}
			request := httptest.NewRequest("GET", "/api/v1/reports", nil)
			request.AddCookie(testBrowserSessionCookie(browserauth.BrowserAuthGeneralSessionTokenBytes, 0x41))
			request.AddCookie(testBrowserCSRFCookie(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42))
			request.Header.Set("X-CSRF-Token", testBrowserHeader(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42))
			_, err = sessions.AuthorizeReportRequest(request, test.capability)
			if test.allowed && err != nil {
				t.Fatalf("AuthorizeReportRequest() error = %v", err)
			}
			if !test.allowed && !errors.Is(err, auth.ErrSessionUnavailable) {
				t.Fatalf("AuthorizeReportRequest() error = %v, want session unavailable", err)
			}
		})
	}
}

func TestPairedGeneralSessionPreservesDependencyFailure(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	dependency := errors.New("session database unavailable")
	store := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{}, dependency
	})
	sessions, err := NewReportBrowserSessions(store, harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPut, "/api/v1/command-analytics/user-origin/control", nil)
	request.AddCookie(testBrowserSessionCookie(browserauth.BrowserAuthGeneralSessionTokenBytes, 0x41))
	request.AddCookie(testBrowserCSRFCookie(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42))
	request.Header.Set("X-CSRF-Token", testBrowserHeader(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42))
	if _, err := sessions.PairedGeneralSession(request); !errors.Is(err, dependency) {
		t.Fatalf("PairedGeneralSession() error=%v", err)
	}
}

func testBrowserSessionCookie(size uint64, fill byte) *http.Cookie {
	return &http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(testBrowserBytes(size, fill)), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

//nolint:gosec // The production CSRF cookie is deliberately script-readable.
func testBrowserCSRFCookie(size uint64, fill byte) *http.Cookie {
	return &http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(testBrowserBytes(size, fill)), Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}
}

func testBrowserHeader(size uint64, fill byte) string {
	return base64.RawURLEncoding.EncodeToString(testBrowserBytes(size, fill))
}

func testBrowserBytes(size uint64, fill byte) []byte {
	if size > uint64(math.MaxInt) {
		panic("test browser token size exceeds int")
	}
	return bytes.Repeat([]byte{fill}, int(size)) // #nosec G115 -- bounded above by math.MaxInt.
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
