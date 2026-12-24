package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// Constructed assignments exercise the real browser authentication, operator
// transaction, generated target validation and persisted assignment surface.
func TestSecurityBaselineSupervisionAssignmentRoute(t *testing.T) {
	t.Parallel()
	refusalContract := compileDeclarationBadRequestSchema(t, "/api/v1/mdm/declarations/assignments")
	h := startMDMDeclarationSyncHarness(t)
	ctx := context.Background()
	identity := seedMountedSyncIdentity(ctx, t, h, 0, struct {
		name                                  string
		role                                  string
		stale, disabled, unproved, wrongScope bool
		want                                  int
	}{name: "baseline owner", role: "owner"})
	source := seedMountedSyncIdentity(ctx, t, h, 1, struct {
		name                                  string
		role                                  string
		stale, disabled, unproved, wrongScope bool
		want                                  int
	}{name: "baseline source", role: "owner"})
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	if err := engine.Enable(ctx, identity.enrolment, identity.session.UserID); err != nil {
		t.Fatal(err)
	}
	service := declarative.NewOperatorService(h.ApplicationPool(), audit.NewPostgresAppender(), false)
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Authority: service, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	for _, control := range []struct{ name, payload string }{
		{"passcode.settings", `{"RequirePasscode":true}`},
		{"diskmanagement.settings", `{"Restrictions":{"ExternalStorage":"Disallowed"}}`},
		{"services.background-tasks", `{"TaskType":"Daemon","TaskDescription":"Constructed task","ExecutableAssetReference":"com.example.asset"}`},
	} {
		for _, state := range []struct {
			name       string
			supervised any
			ade        bool
			cause      string
		}{
			{"unsupervised", false, false, "requires-supervision"},
			{"unknown", nil, false, "requires-known-supervision"},
			{"supervised", true, false, ""},
			{"ade", true, true, ""},
		} {
			t.Run(control.name+"/"+state.name, func(t *testing.T) {
				declaration, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration." + control.name, Identifier: "com.example.baseline." + control.name + "." + state.name, Payload: []byte(control.payload), EnrolmentIDs: []uuid.UUID{source.enrolment}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=$2,ade=$3 WHERE id=$1`, identity.enrolment, state.supervised, state.ade); err != nil {
					t.Fatal(err)
				}
				body, _ := json.Marshal(map[string]string{"declarationId": declaration.String(), "enrolmentId": identity.enrolment.String()})
				request := mountedSyncRequest(identity)
				request.URL.Path = "/api/v1/mdm/declarations/assignments"
				request.Body = io.NopCloser(bytes.NewReader(body))
				request.ContentLength = int64(len(body))
				request.Header.Set("Idempotency-Key", "baseline-assignment-"+declaration.String())
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				var count int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declaration, identity.enrolment).Scan(&count); err != nil {
					t.Fatal(err)
				}
				if state.cause != "" {
					var envelope any
					if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
						t.Fatal(err)
					}
					if err := refusalContract.Validate(envelope); err != nil {
						t.Fatalf("authenticated refusal violates OpenAPI: %v", err)
					}
					var refusal struct {
						Error, Cause string
						Retryable    bool
					}
					if err := json.Unmarshal(response.Body.Bytes(), &refusal); err != nil {
						t.Fatal(err)
					}
					if response.Code != 400 || refusal.Error != "invalid-request" || refusal.Cause != state.cause || refusal.Retryable || count != 0 {
						t.Fatalf("refusal status=%d body=%s assignments=%d; want safe cause %s and no assignment", response.Code, response.Body, count, state.cause)
					}
				} else if response.Code != 200 || count != 1 {
					t.Fatalf("eligible status=%d body=%s assignments=%d", response.Code, response.Body, count)
				}
			})
		}
	}
}

func TestSecurityBaselineProfileControlsDoNotRequireMacSupervision(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx := context.Background()
	identity := seedMountedSyncIdentity(ctx, t, h, 0, struct {
		name                                  string
		role                                  string
		stale, disabled, unproved, wrongScope bool
		want                                  int
	}{name: "profile baseline owner", role: "owner"})
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, identity.enrolment); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountMDMProfileRoutes(router, MDMProfileRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	for _, control := range []struct {
		name    string
		payload map[string]any
	}{
		{"com.apple.security.firewall", map[string]any{"EnableFirewall": true}},
		{"com.apple.systempolicy.control", map[string]any{"EnableAssessment": true}},
		{"com.apple.system-extension-policy", map[string]any{"AllowedTeamIdentifiers": []string{"TEAMFIXTURE"}}},
		{"com.apple.servicemanagement", map[string]any{"Rules": []any{map[string]any{"RuleType": "Label", "RuleValue": "com.example.task"}}}},
		{"com.apple.notificationsettings", map[string]any{"NotificationSettings": []any{map[string]any{"BundleIdentifier": "com.example.app", "NotificationsEnabled": true}}}},
	} {
		for _, state := range []struct {
			name       string
			supervised any
			ade        bool
		}{{"unsupervised", false, false}, {"unknown", nil, false}, {"supervised", true, false}, {"ade", true, true}} {
			t.Run(control.name+"/"+state.name, func(t *testing.T) {
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=$2,ade=$3 WHERE id=$1`, identity.enrolment, state.supervised, state.ade); err != nil {
					t.Fatal(err)
				}
				identifier := "com.example.baseline." + control.name + "." + state.name
				payload := map[string]any{"PayloadType": control.name, "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload", "PayloadUUID": uuid.NewString()}
				for key, value := range control.payload {
					payload[key] = value
				}
				raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Constructed security baseline", "PayloadScope": "System", "PayloadContent": []any{payload}})
				if err != nil {
					t.Fatal(err)
				}
				body, _ := json.Marshal(map[string]string{"profile": base64.StdEncoding.EncodeToString(raw), "enrolmentId": identity.enrolment.String()})
				request := mountedSyncRequest(identity)
				request.URL.Path = "/api/v1/mdm/profiles"
				request.Body = io.NopCloser(bytes.NewReader(body))
				request.ContentLength = int64(len(body))
				request.Header.Set("Idempotency-Key", "baseline-profile-"+uuid.NewString())
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				var count int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2 AND desired_present`, identity.enrolment, identifier).Scan(&count); err != nil {
					t.Fatal(err)
				}
				if response.Code != http.StatusAccepted || count != 1 {
					t.Fatalf("macOS profile status=%d body=%s assignments=%d; metadata does not require supervision", response.Code, response.Body, count)
				}
			})
		}
	}
}

// SecurityInfo witnesses below are schema-constructed, not Apple examples or
// device recordings. Command transport uses real signatures and certificate
// association, then the real in-flight result transaction and public read.
type baselineCommandTransport struct {
	channelKey string
	queue      *command.PostgresQueue
	transport  *protocol.Transport
	f          *facts2HTTP
}

func newBaselineCommandTransport(t *testing.T, f *facts2HTTP) baselineCommandTransport {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Constructed baseline test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, f.channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	queue := command.NewPostgresQueue(f.h.ApplicationPool())
	server := httptest.NewServer(command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: queue}))
	t.Cleanup(server.Close)
	transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return certificate, key, nil }), protocol.WithMDMURLs(server.URL+mdmboundary.ConnectPath, server.URL+"/unused"), protocol.WithClient(server.Client()))
	return baselineCommandTransport{channelKey: "UDID", queue: queue, transport: transport, f: f}
}
func (proof baselineCommandTransport) send(t *testing.T, fields map[string]any) int {
	t.Helper()
	fields[proof.channelKey] = proof.f.channel
	raw, err := plist.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	response, err := proof.transport.DoReportResultsAndFetchNext(proof.f.ctx, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatal(err)
	}
	return response.StatusCode
}
func (proof baselineCommandTransport) acknowledge(t *testing.T, requestType string, payload map[string]any) string {
	t.Helper()
	id := uuid.NewString()
	raw, _ := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": requestType}})
	if err := proof.queue.Enqueue(proof.f.ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: proof.f.enrolment, UUID: id, RequestType: requestType, Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if status := proof.send(t, map[string]any{"Status": "Idle"}); status != 200 {
		t.Fatalf("Idle status %d", status)
	}
	payload["CommandUUID"] = id
	payload["Status"] = "Acknowledged"
	if status := proof.send(t, payload); status != 200 {
		t.Fatalf("ack status %d", status)
	}
	return id
}

func TestSecurityBaselineFirewallJSONBBudgetWithdrawsRatherThanRollback(t *testing.T) {
	t.Parallel()
	f := newFacts2HTTP(t)
	proof := newBaselineCommandTransport(t, f)
	proof.acknowledge(t, "SecurityInfo", map[string]any{"SecurityInfo": map[string]any{"FirewallSettings": map[string]any{"FirewallEnabled": true}}})
	apps := make([]any, 32)
	for index := range apps {
		apps[index] = map[string]any{"Name": strings.Repeat("x", 4096)}
	}
	apps[len(apps)-1] = map[string]any{"Name": ""}
	settings := map[string]any{"Applications": apps}
	compact, err := json.Marshal(map[string]any{"schemaVersion": 1, "state": "reported", "settings": settings})
	if err != nil {
		t.Fatal(err)
	}
	remaining := statusfacts.MaxFirewallBytes - 16 - len(compact)
	if remaining < 0 || remaining > 4096 {
		t.Fatal("boundary fixture does not exercise known string/array limits")
	}
	apps[len(apps)-1] = map[string]any{"Name": strings.Repeat("y", remaining)}
	proof.acknowledge(t, "SecurityInfo", map[string]any{"SecurityInfo": map[string]any{"FirewallSettings": settings}})
	var value []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT value FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path=$2`, f.enrolment, statusfacts.FirewallInventoryPath).Scan(&value); err != nil {
		t.Fatal(err)
	}
	fact, err := statusfacts.DecodeFirewall(value)
	if err != nil || fact.State != "invalid" || fact.Settings != nil {
		t.Fatal("boundary response retained old usable firewall or failed withdrawal", err)
	}
}

// Contract fixture generation uses a deterministic schema-constructed view.
// This is not the authorization proof: the real signed/DB test below is.
func TestSecurityBaselineResponseFixture(t *testing.T) {
	t.Parallel()
	const deviceID = "11111111-1111-4111-8111-111111111111"
	at := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	device := declarativeFixtureDevice(deviceID, nil)
	facts, err := statusfacts.Apply(device.MDM.Declarative.Channels[0].DeviceFacts, []statusfacts.ItemValue{{Name: "services.background-task", Value: json.RawMessage(`[{"identifier":"A-daemon","uid":0,"path":"/Library/a.plist","state":"enabled","type":"daemon","launchd":{"label":"a","program":"/bin/a","checksum":"checksum","device-management":{"configuration-identifier":"C","asset-identifier":"A","asset-server-token":"T"}}},{"identifier":"B-login","uid":501,"path":"/Applications/Example.app","state":"requires-approval","type":"login-item"}]`)}}, false, uuid.MustParse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"), at, declarative.StatusItemsForTarget(schema.Target{OS: "macOS", Platform: "macos"}))
	if err != nil {
		t.Fatal(err)
	}
	device.MDM.Declarative.Channels[0].DeviceFacts = facts
	device.MDM.Declarative.Channels[0].InventoryFacts = append(device.MDM.Declarative.Channels[0].InventoryFacts, deviceread.MDMDeclarativeFact{Path: statusfacts.FirewallInventoryPath, Source: "SecurityInfo", ObservedAt: at, Value: json.RawMessage(`{"schemaVersion":1,"state":"reported","settings":{"FirewallEnabled":false,"StealthMode":true,"LoggingOption":"brief","Applications":[{"Allowed":true,"BundleID":"example","Name":"Example"}]}}`)})
	router := chi.NewRouter()
	if err := MountMDMSecurityBaselineRoutes(router, MDMDeviceRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: mdmDeviceFixtureService{result: device}, ExpectedOrigin: "https://console.example.test", ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/mdm/security-baseline"))
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body)
	}
	const path = "testdata/security-baseline/observed.json"
	if os.Getenv("UPDATE_MDM_SECURITY_BASELINE_FIXTURES") == "1" {
		if err := os.MkdirAll("testdata/security-baseline", 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, response.Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expected, response.Body.Bytes()) {
		t.Fatal("security baseline fixture drifted; regenerate with UPDATE_MDM_SECURITY_BASELINE_FIXTURES=1")
	}
}

func TestSecurityBaselineRealIngestionSignedInventoryAndAuthorizedHTTP(t *testing.T) {
	t.Parallel()
	f := newFacts2HTTP(t)
	// The real device read strictly decodes complete agent protocol facts too.
	// Add a schema-constructed canonical head instead of the report helper's
	// deliberately minimal legacy JSON; retain that older observation unchanged.
	canonicalFacts := []byte(`{"hashRevision":"brewmdm.device-facts/v1","collectedAt":"2026-09-01T12:00:02Z","operatingSystem":{"name":"macOS","version":"26.0","build":"25A"},"hardware":{"modelIdentifier":"ConstructedModel","marketingName":"Constructed Mac","architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"SYNTHETIC"},"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null}}`)
	canonicalDigest := sha256.Sum256(canonicalFacts)
	observation := uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,'2026-09-01T12:00:02Z','2026-09-01T12:00:03Z',$3,$4)`, observation, f.endpoint, canonicalDigest[:], canonicalFacts); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE device_fact_heads SET observation_id=$2,collected_at='2026-09-01T12:00:02Z',accepted_at='2026-09-01T12:00:03Z' WHERE device_id=$1`, f.endpoint, observation); err != nil {
		t.Fatal(err)
	}
	// The real MDM read requires canonical safe correlation evidence and its
	// digest, unlike the broader report fixture's observational placeholder.
	evidence, err := json.Marshal(deviceread.CorrelationEvidence{Basis: "complete-current-tuple", Tuple: "complete"})
	if err != nil {
		t.Fatal(err)
	}
	evidenceDigest := sha256.Sum256(evidence)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_agent_device_correlations SET evidence=$2,evidence_digest=$3 WHERE device_channel_id=$1`, f.channel, evidence, evidenceDigest[:]); err != nil {
		t.Fatal(err)
	}
	reads, err := deviceread.NewService(f.h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	config := MDMDeviceRoutesConfig{Sessions: f.store, Service: reads, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}
	if err := MountMDMSecurityBaselineRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	read := func() MDMSecurityBaselineRead {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/devices/"+f.endpoint.String()+"/mdm/security-baseline"))
		if response.Code != 200 || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("baseline read %d %s", response.Code, response.Body)
		}
		if bytes.Contains(response.Body.Bytes(), []byte(`"program-arguments":`)) {
			t.Fatal("background program arguments exposed by public read")
		}
		var view MDMSecurityBaselineRead
		if json.Unmarshal(response.Body.Bytes(), &view) != nil || len(view.Channels) != 1 || len(view.Channels[0].Baseline.Controls) != 8 {
			t.Fatal("missing eight-control typed readback")
		}
		return view
	}
	find := func(view MDMSecurityBaselineRead, name string) statusfacts.SecurityControlObservation {
		t.Helper()
		for _, control := range view.Channels[0].Baseline.Controls {
			if control.Control == name {
				return control
			}
		}
		t.Fatal("control missing", name)
		return statusfacts.SecurityControlObservation{}
	}
	for _, name := range []string{"background-tasks", "managed-login-item", "firewall"} {
		if find(read(), name).Availability != "unreported" {
			t.Fatal("missing observations manufactured", name)
		}
	}
	// Exact immutable Apple example, wrapped only in a status report envelope.
	apple, err := os.ReadFile("../mdm/statusfacts/testdata/background-task-new.json")
	if err != nil {
		t.Fatal(err)
	}
	f.ingest(t, `{"StatusItems":`+string(apple)+`,"Errors":[],"FullReport":true}`)
	registered := find(read(), "background-tasks")
	if registered.Availability != "reported" || registered.Value == nil || len(*registered.Value.Registrations) != 1 || (*registered.Value.Registrations)[0].State != "enabled" || registered.Provenance.ReportID == nil {
		t.Fatal("Apple registration not persisted/read")
	}
	first := (*registered.Value.Registrations)[0]
	if first.Launchd == nil || first.Launchd.Checksum == "" {
		t.Fatal("launchd observation missing")
	}
	f.ingest(t, `{"StatusItems":{"services.background-task":[{"identifier":"Z-login","uid":501,"path":"/Applications/Example.app","type":"login-item","state":"requires-approval"}]},"Errors":[]}`)
	login := find(read(), "managed-login-item")
	if login.Availability != "reported" || len(*login.Value.Registrations) != 1 || (*login.Value.Registrations)[0].State != "requires-approval" {
		t.Fatal("login registration readback missing")
	}
	tasks := find(read(), "background-tasks")
	if len(*tasks.Value.Registrations) != 2 || (*tasks.Value.Registrations)[0].ReportID != first.ReportID || (*tasks.Value.Registrations)[0].ObservedAt != first.ObservedAt {
		t.Fatal("delta rewrote retained provenance")
	}
	// Explicit item errors withdraw usability while retaining element custody;
	// malformed nested attribution cannot manufacture completeness or absence.
	f.ingest(t, `{"StatusItems":{},"Errors":[{"StatusItem":"services.background-task","Reasons":[{"Code":"unavailable"}]}],"FullReport":true}`)
	failedTasks := find(read(), "background-tasks")
	if failedTasks.Availability != "invalid" || len(*failedTasks.Value.Registrations) != 2 || (*failedTasks.Value.Registrations)[0].ReportID != first.ReportID {
		t.Fatal("item error lost retained provenance or usability withdrawal")
	}
	malformed, err := json.Marshal([]map[string]any{{"identifier": first.Identifier, "uid": 501, "path": "/Library/a.plist", "state": "enabled", "type": "daemon", "launchd": map[string]any{"label": "L", "program": "P", "checksum": "C", "device-management": map[string]any{"configuration-identifier": "C"}}}})
	if err != nil {
		t.Fatal(err)
	}
	f.ingest(t, `{"StatusItems":{"services.background-task":`+string(malformed)+`},"Errors":[]}`)
	if malformedTasks := find(read(), "background-tasks"); malformedTasks.Availability != "invalid" || len(*malformedTasks.Value.Registrations) != 1 {
		t.Fatal("malformed nested attribution retained usability")
	}
	f.ingest(t, `{"StatusItems":`+string(apple)+`,"Errors":[],"FullReport":true}`)
	f.ingest(t, `{"StatusItems":{"services.background-task":[{"identifier":"Z-login","uid":501,"path":"/Applications/Example.app","type":"login-item","state":"requires-approval"}]},"Errors":[]}`)
	var queuedBeforeQuery int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, f.enrolment).Scan(&queuedBeforeQuery); err != nil || queuedBeforeQuery != 0 {
		t.Fatal("read/ingestion auto-enqueued a query", err)
	}
	proof := newBaselineCommandTransport(t, f)
	commandUUID := proof.acknowledge(t, "SecurityInfo", map[string]any{"SecurityInfo": map[string]any{"FirewallSettings": map[string]any{"FirewallEnabled": false, "StealthMode": true, "Applications": []any{map[string]any{"Allowed": true, "BundleID": "example", "Name": "Example"}}, "LoggingOption": "detail"}, "FDE_Enabled": true, "PasscodeCompliant": true}})
	firewall := find(read(), "firewall")
	if firewall.Availability != "reported" || firewall.Value == nil || firewall.Value.Firewall.FirewallEnabled == nil || *firewall.Value.Firewall.FirewallEnabled || firewall.Value.Firewall.BlockAllIncoming != nil || firewall.Provenance.ReportID != nil {
		t.Fatal("firewall false/unknown/inventory provenance lost")
	}
	var storedCommand string
	var at time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT c.command_uuid,f.observed_at FROM mdm_inventory_facts f JOIN mdm_commands c ON c.id=f.command_id JOIN mdm_command_results r ON r.command_id=f.command_id AND r.enrolment_id=f.enrolment_id WHERE f.enrolment_id=$1 AND f.path=$2 AND r.status='Acknowledged' AND r.received_at=f.observed_at`, f.enrolment, statusfacts.FirewallInventoryPath).Scan(&storedCommand, &at); err != nil || storedCommand != commandUUID || !at.Equal(firewall.Provenance.ObservedAt) {
		t.Fatal("inventory command custody mismatch", err)
	}
	// ProfileList/active-valid DDM are installation/acceptance-looking witnesses,
	// not resulting state. FileVault must not become mount-restriction enforcement.
	profiles := []any{}
	for _, kind := range []string{"com.apple.systempolicy.control", "com.apple.system-extension-policy", "com.apple.servicemanagement", "com.apple.notificationsettings"} {
		profiles = append(profiles, map[string]any{"PayloadIdentifier": kind, "PayloadUUID": uuid.NewString(), "IsManaged": true, "PayloadContent": []any{map[string]any{"PayloadType": kind, "PayloadIdentifier": kind, "PayloadUUID": uuid.NewString()}}})
	}
	proof.acknowledge(t, "ProfileList", map[string]any{"ProfileList": profiles})
	f.ingest(t, `{"StatusItems":{"management.declarations":{"configurations":[{"identifier":"constructed-passcode","server-token":"T","active":true,"valid":"valid"},{"identifier":"constructed-mount-policy","server-token":"T","active":true,"valid":"valid"}]},"diskmanagement.filevault.enabled":true,"passcode.is-compliant":true},"Errors":[]}`)
	view := read()
	for _, name := range []string{"passcode", "disk-management", "gatekeeper", "system-extension", "notifications"} {
		control := find(view, name)
		if control.Availability != "unavailable" || control.Source != "none" || control.Value != nil || control.Provenance != nil || control.Reason == nil || *control.Reason != "unsupported-apple-resulting-state" {
			t.Fatal("installation/acceptance substituted for resulting state", name)
		}
	}
	// Exact Apple removal removes the daemon, not the login registration.
	removed, err := os.ReadFile("../mdm/statusfacts/testdata/background-task-removed.json")
	if err != nil {
		t.Fatal(err)
	}
	f.ingest(t, `{"StatusItems":`+string(removed)+`,"Errors":[]}`)
	if len(*find(read(), "background-tasks").Value.Registrations) != 1 {
		t.Fatal("Apple removal did not persist")
	}
	// Replay of a terminal command cannot overwrite false with a cached result.
	if status := proof.send(t, map[string]any{"CommandUUID": commandUUID, "Status": "Acknowledged", "SecurityInfo": map[string]any{"FirewallSettings": map[string]any{"FirewallEnabled": true}}}); status != 200 {
		t.Fatal("replay response", status)
	}
	if *find(read(), "firewall").Value.Firewall.FirewallEnabled {
		t.Fatal("cached replay overwrote inventory")
	}
	proof.acknowledge(t, "SecurityInfo", map[string]any{"SecurityInfo": map[string]any{"FirewallSettings": "malformed"}})
	if control := find(read(), "firewall"); control.Availability != "invalid" || control.Value != nil {
		t.Fatal("malformed replacement retained firewall usability")
	}
	proof.acknowledge(t, "SecurityInfo", map[string]any{"SecurityInfo": map[string]any{"FDE_Enabled": true}})
	if control := find(read(), "firewall"); control.Availability != "unreported" || control.Provenance != nil {
		t.Fatal("missing replacement retained prior firewall")
	}
	f.ingest(t, `{"StatusItems":{},"Errors":[],"FullReport":true}`)
	for _, name := range []string{"background-tasks", "managed-login-item"} {
		if control := find(read(), name); control.Availability != "unreported" || control.Value != nil {
			t.Fatal("installed profile alone manufactured registration", name)
		}
	}
	// User Enrollment's device channel supports the dictionary, but not
	// Applications. Keep this distinct from the existing user-channel guard.
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	// User Enrollment identifies its device channel with EnrollmentID on the wire.
	proof.channelKey = "EnrollmentID"
	proof.acknowledge(t, "SecurityInfo", map[string]any{"SecurityInfo": map[string]any{"FirewallSettings": map[string]any{"Applications": []any{}}}})
	if control := find(read(), "firewall"); control.Availability != "invalid" || control.Value != nil {
		t.Fatal("User Enrollment applications exposed")
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enrolment_type='device' WHERE id=$1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	proof.channelKey = "UDID"
	// Existing authenticated OS context, not response assertions, controls support.
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_devices SET operating_system='iOS',platform='ios',model_family='iPhone',model_identifier='iPhone16,2',os_version='18.0' WHERE device_channel_id=$1`, f.channel); err != nil {
		t.Fatal(err)
	}
	proof.acknowledge(t, "SecurityInfo", map[string]any{"SecurityInfo": map[string]any{"FirewallSettings": map[string]any{"FirewallEnabled": true}}})
	var count int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path=$2`, f.enrolment, statusfacts.FirewallInventoryPath).Scan(&count); err != nil || count != 0 {
		t.Fatal("wrong platform stored firewall", err)
	}
	// A signed user-channel result is acknowledged but cannot publish device
	// inventory. This exercises the existing caller guard, not just a helper.
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',platform='macos',model_family='Mac',model_identifier='VirtualMac2,1',os_version='26.0' WHERE device_channel_id=$1`, f.channel); err != nil {
		t.Fatal(err)
	}
	userEnrolment := uuid.New()
	userID := "constructed-user"
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, userID, f.channel); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$3,$4,'user',true,'test','magic','aa',1)`, userEnrolment, f.channel+":"+userID, f.channel, userID); err != nil {
		t.Fatal(err)
	}
	userCommand := uuid.NewString()
	userRaw, _ := plist.Marshal(map[string]any{"CommandUUID": userCommand, "Command": map[string]any{"RequestType": "SecurityInfo"}})
	if err := proof.queue.Enqueue(f.ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: userEnrolment, UUID: userCommand, RequestType: "SecurityInfo", Raw: userRaw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if status := proof.send(t, map[string]any{"Status": "Idle", "UserID": userID}); status != 200 {
		t.Fatal("user Idle", status)
	}
	if status := proof.send(t, map[string]any{"Status": "Acknowledged", "CommandUUID": userCommand, "UserID": userID, "SecurityInfo": map[string]any{"FirewallSettings": map[string]any{"FirewallEnabled": true}}}); status != 200 {
		t.Fatal("user ack", status)
	}
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_inventory_facts WHERE enrolment_id=$1`, userEnrolment).Scan(&count); err != nil || count != 0 {
		t.Fatal("user channel published inventory", err)
	}
	// Native public browser boundary, byte refusal, and live session revocation.
	request := mdmDeviceRouteRequest(http.MethodGet, "/api/v1/devices/"+f.endpoint.String()+"/mdm/security-baseline")
	request.Header.Del("X-CSRF-Token")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != 401 {
		t.Fatal("missing CSRF admitted", response.Code)
	}
	bounded := chi.NewRouter()
	config.ResponseBytes = 1
	if err := MountMDMSecurityBaselineRoutes(bounded, config); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	bounded.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/devices/"+f.endpoint.String()+"/mdm/security-baseline"))
	if response.Code != 503 {
		t.Fatal("byte refusal missing", response.Code)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.session.ID); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/devices/"+f.endpoint.String()+"/mdm/security-baseline"))
	if response.Code != 401 {
		t.Fatal("revoked session admitted", response.Code)
	}
}
