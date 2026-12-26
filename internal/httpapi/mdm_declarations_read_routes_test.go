package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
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
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMDMDeclarationsReadRealTransportRolesIsolationAndEvidence(t *testing.T) {
	t.Parallel()
	// Stays on Start: declarationsForeignDatabase applies the schema into a
	// second database it creates on the same cluster.
	h := testdb.StartEmpty(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := appschema.Apply(ctx, h.MigrationPool(), mdmDeclarationSyncSource(t)); err != nil {
		t.Fatalf("apply declaration sync schema: %v", err)
	}
	server := declarationsReadServer(t, h.ApplicationPool(), 100)
	identities := []mountedSyncIdentity{}
	for index, role := range []string{"owner", "admin", "operator", "auditor"} {
		reader := seedDeclarationsReader(ctx, t, h, index, role)
		// Read access does not acquire the mutation-only fresh proof requirement.
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, reader.session.ID); err != nil {
			t.Fatal(err)
		}
		identities = append(identities, reader)
	}
	if output := os.Getenv("MDM_DECLARATIONS_ROLES_FIXTURE_OUT"); output != "" {
		grants := map[string][]authz.Capability{}
		for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
			grants[string(role)] = authz.Capabilities(role)
		}
		encoded, err := json.Marshal(grants)
		if err != nil {
			t.Fatal(err)
		}
		writeDeclarationsReadFixture(t, output, encoded)
	}
	// The empty response is an authenticated real collection, not a stub.
	status, body := declarationsReadHTTP(t, server, identities[0], nil)
	if status != 200 || !strings.Contains(body, `"status":"empty"`) {
		t.Fatalf("empty status=%d body=%s", status, body)
	}
	declarationID, err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.global-test", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{identities[0].enrolment}})
	if err != nil {
		t.Fatal(err)
	}
	for index, identity := range identities {
		status, body := declarationsReadHTTP(t, server, identity, nil)
		if status != 200 {
			t.Fatalf("role index %d status=%d body=%s", index, status, body)
		}
		var result MDMDeclarationsRead
		if err := json.Unmarshal([]byte(body), &result); err != nil {
			t.Fatal(err)
		}
		if result.Status != "complete" || len(result.Items) != 1 || result.Items[0].ID != declarationID.String() || result.Items[0].RevisionID == nil || result.Items[0].ConfiguredAt == nil || len(result.Items[0].Assignments) != 1 {
			t.Fatalf("configured intent=%+v", result)
		}
		observation := result.Items[0].Assignments[0]
		if observation.Ownership != "direct" {
			t.Fatalf("a direct assignment is not marked direct: %+v", observation)
		}
		if observation.ObservationStatus != "unavailable" || observation.LastReportAt != nil || observation.EvidenceDeviceID != nil {
			t.Fatalf("intent fabricated observation: %+v", observation)
		}
		if strings.Contains(body, `"payload"`) || strings.Contains(body, "push_magic") {
			t.Fatal("sensitive payload leaked")
		}
	}
	// Observe real ingestion, and verify the same device projection used by the
	// linked console page. Assignment alone never becomes an observation.
	identity := identities[0]
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, identity.enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	device := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES ($1,'declarations evidence','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, device, identity.session.UserID); err != nil {
		t.Fatal(err)
	}
	// Canonical public correlation vocabulary and digest from deviceread.
	evidence := `{"basis":"complete-current-tuple","tuple":"complete"}`
	digest := sha256.Sum256([]byte(evidence))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES ($1,$2,$3,'verified','verified',$4::jsonb,$5,clock_timestamp())`, uuid.New(), channel, device, evidence, digest[:]); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	if err := engine.Enable(ctx, identity.enrolment, identity.session.UserID); err != nil {
		t.Fatal(err)
	}
	signerDER := seedCanonicalStatusSigner(ctx, t, h, channel)
	// Current observations need an authentication generation before ingestion.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(ctx, declarative.Request{SignerCertificateDER: signerDER, EnrolmentID: identity.enrolment, Channel: mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "status", Data: []byte(`{"StatusItems":{"device.operating-system.version":"26.0"},"Errors":[],"FullReport":true}`)}); err != nil {
		t.Fatal(err)
	}
	status, body = declarationsReadHTTP(t, server, identity, nil)
	var observed MDMDeclarationsRead
	if status != 200 || json.Unmarshal([]byte(body), &observed) != nil {
		t.Fatalf("observed status=%d body=%s", status, body)
	}
	if output := os.Getenv("MDM_DECLARATIONS_FIXTURE_OUT"); output != "" {
		writeDeclarationsReadFixture(t, output, []byte(body))
	}
	assignment := observed.Items[0].Assignments[0]
	if assignment.ObservationStatus != "reported" || assignment.LastReportAt == nil || assignment.LastFullReportAt == nil || assignment.EvidenceDeviceID == nil || *assignment.EvidenceDeviceID != device.String() || assignment.DeviceName == nil || *assignment.DeviceName != "declarations evidence" || assignment.SentAt != nil {
		t.Fatalf("real observation=%+v", assignment)
	}
	status, body = declarationsReadHTTP(t, server, identity, func(r *http.Request) { r.URL.Path = "/api/v1/devices/" + *assignment.EvidenceDeviceID + "/mdm" })
	var view deviceread.Device
	if status != 200 || json.Unmarshal([]byte(body), &view) != nil || view.MDM.Declarative.Status != "observed" {
		t.Fatalf("evidence device transport does not resolve: status=%d body=%s", status, body)
	}
	if output := os.Getenv("MDM_DECLARATIONS_DEVICE_FIXTURE_OUT"); output != "" {
		writeDeclarationsReadFixture(t, output, []byte(body))
	}
	status, body = declarationsReadHTTP(t, server, mountedSyncIdentity{}, nil)
	if status != 401 || strings.Contains(body, declarationID.String()) {
		t.Fatalf("unauthenticated status=%d body=%s", status, body)
	}
	for _, invalid := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-a-read-header") },
		func(r *http.Request) { r.URL.RawQuery = "tenantId=" + uuid.NewString() },
		func(r *http.Request) {
			r.URL.RawQuery = "declarationId=" + declarationID.String() + "&declarationId=" + declarationID.String()
		},
		func(r *http.Request) { r.URL.ForceQuery = true },
	} {
		status, body = declarationsReadHTTP(t, server, identity, invalid)
		if (status != 400 && status != 401) || strings.Contains(body, declarationID.String()) {
			t.Fatalf("request boundary status=%d body=%s", status, body)
		}
	}
	// An operator who can read individual in-scope devices cannot use a
	// configuration-wide evidence read to enumerate the fleet.
	scoped := identities[2]
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, scoped.session.UserID, identity.session.UserID); err != nil {
		t.Fatal(err)
	}
	for _, bearer := range []bool{false, true} {
		status, body = declarationsReadHTTP(t, server, scoped, func(r *http.Request) {
			r.URL.RawQuery = "declarationId=" + declarationID.String()
			if bearer {
				r.Header.Set("Authorization", "Bearer synthetic")
			}
		})
		refused := status == http.StatusForbidden || (bearer && status == http.StatusBadRequest)
		if !refused || strings.Contains(body, identity.enrolment.String()) || strings.Contains(body, "declarations evidence") {
			t.Fatalf("scoped declaration evidence status=%d body=%s", status, body)
		}
	}
	// Separate databases implement tenant/installation isolation. A real session
	// minted in A is unknown in B, even though its role is authorized in A.
	foreignPool := declarationsForeignDatabase(ctx, t, h)
	foreignServer := declarationsReadServer(t, foreignPool, 100)
	foreignIdentity := seedForeignDeclarationsReader(ctx, t, foreignPool)
	// Colliding resource UUIDs do not cross the installation boundary.
	if _, err := foreignPool.Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES ($1,'activation','com.apple.activation.simple','com.example.foreign-installation')`, declarationID); err != nil {
		t.Fatal(err)
	}
	status, body = declarationsReadHTTP(t, foreignServer, foreignIdentity, nil)
	if status != 200 || !strings.Contains(body, `"status":"partial"`) || !strings.Contains(body, `"revisionId":null`) || !strings.Contains(body, "com.example.foreign-installation") || strings.Contains(body, "com.example.global-test") {
		t.Fatalf("foreign positive control status=%d body=%s", status, body)
	}
	status, body = declarationsReadHTTP(t, server, identity, nil)
	if status != 200 || strings.Contains(body, "com.example.foreign-installation") {
		t.Fatalf("local data isolation status=%d body=%s", status, body)
	}
	status, body = declarationsReadHTTP(t, server, foreignIdentity, nil)
	if status != 401 || strings.Contains(body, declarationID.String()) {
		t.Fatalf("foreign credential in local route status=%d body=%s", status, body)
	}
	status, body = declarationsReadHTTP(t, foreignServer, identity, nil)
	if status != 401 || strings.Contains(body, declarationID.String()) {
		t.Fatalf("cross-installation status=%d body=%s", status, body)
	}
	routes := mdmDeclarationsReadRoutes{config: MDMDeclarationsReadRoutesConfig{Pool: foreignPool, MaximumItems: 100}}
	if _, err := routes.read(ctx, identity.session, nil); !errors.Is(err, errMDMDeclarationsReadForbidden) {
		t.Fatalf("foreign service authority=%v", err)
	}
	// The route re-resolves active DB authority, not the role in a cached session.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, identity.session.ID); err != nil {
		t.Fatal(err)
	}
	status, _ = declarationsReadHTTP(t, server, identity, nil)
	if status != 401 {
		t.Fatalf("revoked session status=%d", status)
	}
	// A real repository fault is unavailable, never an authenticated empty list.
	if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE mdm_declarations RENAME TO mdm_declarations_fault`); err != nil {
		t.Fatal(err)
	}
	status, body = declarationsReadHTTP(t, server, identities[1], nil)
	if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE mdm_declarations_fault RENAME TO mdm_declarations`); err != nil {
		t.Fatal(err)
	}
	if status != 503 || strings.Contains(body, `"status":"empty"`) {
		t.Fatalf("repository fault status=%d body=%s", status, body)
	}
}

func writeDeclarationsReadFixture(t *testing.T, output string, data []byte) {
	t.Helper()
	// The caller selects the fixture directory; confine the write to that root
	// so an existing output symlink cannot escape it.
	root, err := os.OpenRoot(filepath.Dir(output))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := root.WriteFile(filepath.Base(output), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestMDMDeclarationsReadPartialAndOpenAPI(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	identity := seedDeclarationsReader(ctx, t, h, 0, "auditor")
	for _, identifier := range []string{"com.example.first", "com.example.second"} {
		if _, err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: identifier, Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{identity.enrolment}}); err != nil {
			t.Fatal(err)
		}
	}
	secondTarget := seedDeclarationsReader(ctx, t, h, 1, "operator")
	var firstID uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_declarations WHERE identifier='com.example.first'`).Scan(&firstID); err != nil {
		t.Fatal(err)
	}
	if err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Assign(ctx, firstID, secondTarget.enrolment); err != nil {
		t.Fatal(err)
	}
	server := declarationsReadServer(t, h.ApplicationPool(), 1)
	status, body := declarationsReadHTTP(t, server, identity, nil)
	var result MDMDeclarationsRead
	if status != 200 || json.Unmarshal([]byte(body), &result) != nil || result.Status != "partial" || len(result.Items) != 1 || result.Items[0].AssignmentsStatus != "partial" || len(result.Items[0].Assignments) != 1 {
		t.Fatalf("partial status=%d body=%s", status, body)
	}
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMDeclarationOpenAPI(document)
	addMDMDeclarationsReadOpenAPI(document)
	path := document["paths"].(map[string]any)["/api/v1/mdm/declarations"].(map[string]any)
	if path["get"] == nil || path["post"] == nil {
		t.Fatal("read route replaced mutation OpenAPI")
	}
	readSchema, _ := json.Marshal(path["get"].(map[string]any)["responses"].(map[string]any)["200"])
	if !strings.Contains(string(readSchema), `"ownership":{`) || !strings.Contains(string(readSchema), `"enum":["direct","cohort","all-devices"]`) || !strings.Contains(string(readSchema), `"required":["enrolmentId","assignedAt","ownership"`) {
		t.Fatalf("assignment ownership is not an exact required key: %s", readSchema)
	}
	for _, cause := range []string{"cohort-owned-assignment", "standing-owned-assignment"} {
		if !strings.Contains(string(readSchema), cause) {
			t.Fatalf("assignment ownership description does not name %s: %s", cause, readSchema)
		}
	}
	if err := MountMDMDeclarationsReadRoutes(chi.NewRouter(), MDMDeclarationsReadRoutesConfig{Pool: h.ApplicationPool(), ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 101}); err == nil {
		t.Fatal("unbounded list accepted")
	}
}

// The read marks which assignments a cohort owns so the console can leave them
// out of anything it offers to remove.
func TestMDMDeclarationsReadMarksAssignmentOwnership(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	server := declarationsReadServer(t, h.ApplicationPool(), 100)
	direct := seedDeclarationsReader(ctx, t, h, 0, "owner")
	cohort := seedDeclarationsReader(ctx, t, h, 1, "admin")
	declarationID, err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.ownership-test", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{direct.enrolment, cohort.enrolment}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_declaration_assignments SET cohort_workload_id=$1 WHERE declaration_id=$2 AND enrolment_id=$3`, uuid.New(), declarationID, cohort.enrolment); err != nil {
		t.Fatal(err)
	}
	status, body := declarationsReadHTTP(t, server, direct, nil)
	var result MDMDeclarationsRead
	if status != 200 || json.Unmarshal([]byte(body), &result) != nil || len(result.Items) != 1 || len(result.Items[0].Assignments) != 2 {
		t.Fatalf("status=%d body=%s", status, body)
	}
	got := map[string]string{}
	for _, assignment := range result.Items[0].Assignments {
		got[assignment.EnrolmentID] = assignment.Ownership
	}
	if got[direct.enrolment.String()] != "direct" || got[cohort.enrolment.String()] != "cohort" {
		t.Fatalf("ownership=%v", got)
	}
}

func seedDeclarationsReader(ctx context.Context, t *testing.T, h *testdb.Harness, index int, role string) mountedSyncIdentity {
	return seedMountedSyncIdentity(ctx, t, h, index, struct {
		name       string
		role       string
		stale      bool
		disabled   bool
		unproved   bool
		wrongScope bool
		want       int
	}{name: role, role: role})
}

func declarationsReadServer(t *testing.T, pool *pgxpool.Pool, maximum uint64) *httptest.Server {
	t.Helper()
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "declarations-test", Ready: mdmDeclarationRouterReady{},
		MDMDeclarationsRead: &MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: maximum},
		MDMDevices:          &MDMDeviceRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 4 << 20},
		DeviceGroupScopes:   auth.NewStore(pool),
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	server.Client().Timeout = 15 * time.Second
	return server
}

func declarationsReadHTTP(t *testing.T, server *httptest.Server, identity mountedSyncIdentity, alter func(*http.Request)) (int, string) {
	t.Helper()
	request := mountedSyncRequest(identity)
	request.Method = http.MethodGet
	request.Body = nil
	request.ContentLength = 0
	request.GetBody = nil
	request.URL, _ = request.URL.Parse(server.URL + "/api/v1/mdm/declarations")
	request.RequestURI = ""
	request.Header.Del("Content-Type")
	request.Header.Del("Idempotency-Key")
	request.Header.Del("Origin")
	if len(identity.token) == 0 {
		request.Header.Del("Cookie")
		request.Header.Del("X-CSRF-Token")
	}
	if alter != nil {
		alter(request)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cacheable read: %v", response.Header)
	}
	return response.StatusCode, string(body)
}

func seedForeignDeclarationsReader(ctx context.Context, t *testing.T, pool *pgxpool.Pool) mountedSyncIdentity {
	t.Helper()
	identity := mountedSyncIdentity{token: bytes.Repeat([]byte{0x85}, 32), csrf: bytes.Repeat([]byte{0x86}, 32)}
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM person`, userID); err != nil {
		t.Fatal(err)
	}
	tokenDigest := mountedSyncSecretDigest("brewmdm.session-token/v1", identity.token)
	csrfDigest := mountedSyncSecretDigest("brewmdm.session-csrf/v1", identity.csrf)
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return identity
}

func declarationsForeignDatabase(ctx context.Context, t *testing.T, h *testdb.Harness) *pgxpool.Pool {
	t.Helper()
	name := "declarations_foreign_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := h.AdminPool().Exec(ctx, `CREATE DATABASE `+name+` OWNER brewmdm_migration`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := h.AdminPool().Exec(cleanup, `DROP DATABASE `+name); err != nil {
			t.Error(err)
		}
	})
	open := func(original *pgxpool.Pool) *pgxpool.Pool {
		config := original.Config().Copy()
		config.ConnConfig.Database = name
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	migration, application := open(h.MigrationPool()), open(h.ApplicationPool())
	if _, err := migration.Exec(ctx, `REVOKE ALL ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO brewmdm_app, brewmdm_delivery, brewmdm_mdm_assets`); err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".sql") {
			data, err := os.ReadFile("../../db/schema/" + entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			files[entry.Name()] = &fstest.MapFile{Data: data}
		}
	}
	source, err := appschema.BuildSQLOnly(files)
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, migration, source); err != nil {
		t.Fatal(err)
	}
	return application
}

// A wipe and re-enrolment rotates the device channel's authentication generation
// while the enrolment, its assignments and the ingest cursor survive. The read
// must not present a report from before the wipe as the assignment's observation:
// the timestamps and the "reported" status describe a current-generation report
// only, and the last full report timestamp (retained across partial reports)
// needs a current-generation full report.
func TestMDMDeclarationsReadHidesEarlierGenerationReportEvidence(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	identity := seedDeclarationsReader(ctx, t, h, 0, "owner")
	declaration, err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.generation-test", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{identity.enrolment}})
	if err != nil {
		t.Fatal(err)
	}
	// A different declaration fills the collection's first page. The exact
	// evidence read must not depend on where a declaration sorts in that list.
	if _, err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.earlier", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{identity.enrolment}}); err != nil {
		t.Fatal(err)
	}
	server := declarationsReadServer(t, h.ApplicationPool(), 1)
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, identity.enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	// report writes one report in the device's current generation and advances the
	// ingest cursor the way a status ingest does.
	report := func(digest string, full bool) {
		t.Helper()
		reportID := uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,jsonb_build_object('Errors','[]'::jsonb,'StatusItems','{}'::jsonb,'FullReport',$5::boolean),decode(repeat($3,32),'hex'),(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$4))`, reportID, identity.enrolment, digest, channel, full)
		exec(`INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at,last_full_report_at,authentication_generation,manifest_recompute_failed_at) VALUES ($1,$2,clock_timestamp(),CASE WHEN $3::boolean THEN clock_timestamp() END,(SELECT authentication_generation FROM mdm_declaration_status_reports WHERE id=$2),CASE WHEN $4='aa' THEN clock_timestamp() END)
ON CONFLICT (enrolment_id) DO UPDATE SET last_report_id=EXCLUDED.last_report_id,last_report_at=EXCLUDED.last_report_at,last_full_report_at=COALESCE(EXCLUDED.last_full_report_at,mdm_declaration_status_ingest.last_full_report_at),authentication_generation=EXCLUDED.authentication_generation,manifest_recompute_failed_at=EXCLUDED.manifest_recompute_failed_at`, identity.enrolment, reportID, full, digest)
	}
	read := func() MDMDeclarationReadAssignment {
		t.Helper()
		status, body := declarationsReadHTTP(t, server, identity, func(r *http.Request) {
			r.URL.RawQuery = "declarationId=" + declaration.String()
		})
		var result MDMDeclarationsRead
		if status != 200 || json.Unmarshal([]byte(body), &result) != nil || len(result.Items) != 1 || result.Items[0].ID != declaration.String() || len(result.Items[0].Assignments) != 1 {
			t.Fatalf("status=%d body=%s", status, body)
		}
		return result.Items[0].Assignments[0]
	}
	expect := func(label, observation string, lastReport, lastFull bool) {
		t.Helper()
		assignment := read()
		if (assignment.ManifestRecomputeFailedAt != nil) != (label == "current generation full report") {
			t.Fatalf("%s: failure timestamp=%v", label, assignment.ManifestRecomputeFailedAt)
		}
		if assignment.ObservationStatus != observation || (assignment.LastReportAt != nil) != lastReport || (assignment.LastFullReportAt != nil) != lastFull {
			t.Fatalf("%s: status=%q lastReportAt=%v lastFullReportAt=%v, want %q lastReport=%v lastFull=%v", label, assignment.ObservationStatus, assignment.LastReportAt, assignment.LastFullReportAt, observation, lastReport, lastFull)
		}
	}

	expect("no report yet", "unavailable", false, false)

	// Read-side fixture only. The signed check-in integration test exercises
	// the actual writer independently of this projection.
	sentAt := time.Date(2026, 10, 13, 7, 5, 0, 0, time.UTC)
	var revision string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT current_revision_id::text FROM mdm_declarations WHERE id=$1`, declaration).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_declaration_dispatches(assignment_id,revision_id,authentication_generation,sent_at)
SELECT assignment.id,declaration.current_revision_id,device.authentication_generation,$3
FROM mdm_declaration_assignments assignment JOIN mdm_declarations declaration ON declaration.id=assignment.declaration_id
JOIN mdm_devices device ON device.device_channel_id=$2 WHERE assignment.declaration_id=$1`, declaration, channel, sentAt)
	if assignment := read(); assignment.SentAt == nil || !assignment.SentAt.Equal(sentAt) || assignment.SentRevisionID == nil || *assignment.SentRevisionID != revision || assignment.Reported != nil {
		t.Fatalf("dispatch must remain independent of an absent report: %+v", assignment)
	}

	report("aa", true)
	expect("current generation full report", "reported", true, true)

	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	expect("after wipe and re-enrolment", "unavailable", false, false)
	if assignment := read(); assignment.SentAt != nil || assignment.SentRevisionID != nil {
		t.Fatalf("old generation dispatch presented as current: %+v", assignment)
	}

	report("bb", false)
	expect("partial report in the new generation", "reported", true, false)

	report("cc", true)
	expect("full report in the new generation", "reported", true, true)

	exec(`UPDATE mdm_devices SET authentication_generation=NULL WHERE device_channel_id=$1`, channel)
	expect("device generation unproven", "unavailable", false, false)
}

func TestMDMDeclarationListReadsAssignmentsOnce(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx := t.Context()
	reader := seedDeclarationsReader(ctx, t, h, 0, "auditor")
	pool, trace := testdb.TraceQueries(t, h.ApplicationPool(), func(sql string) bool { return strings.Contains(sql, "mdm_declaration_assignments") })
	server := declarationsReadServer(t, pool, 100)
	for i := range 12 {
		_, err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.batch-" + string(rune('a'+i)), Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{reader.enrolment}})
		if err != nil {
			t.Fatal(err)
		}
	}
	status, body := declarationsReadHTTP(t, server, reader, nil)
	var result MDMDeclarationsRead
	if status != 200 || json.Unmarshal([]byte(body), &result) != nil || len(result.Items) != 12 {
		t.Fatalf("status=%d declarations=%d", status, len(result.Items))
	}
	for _, item := range result.Items {
		if len(item.Assignments) != 1 || item.Assignments[0].EnrolmentID != reader.enrolment.String() {
			t.Fatal("missing assignment")
		}
	}
	if calls, rows := trace.Take(); calls != 1 || rows != 12 {
		t.Fatalf("read %d assignments in %d statements, want 12 in one", rows, calls)
	}
}
