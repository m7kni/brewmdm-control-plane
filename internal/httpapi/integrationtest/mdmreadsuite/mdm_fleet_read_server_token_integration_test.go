package mdmreadsuite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

// A declaration server token is an unsalted SHA-256 over the declaration type,
// identifier and payload text, so a reader who sees one can confirm a guessed
// payload offline. fleet.read is held by every auditor, so no fleet.read GET may
// carry a token that the server stored or that a device echoed back.
//
// The walk is over the registered GET routes of the production router, not a
// list in this test: a newly mounted route in any group below with a path
// parameter this test cannot fill fails the walk until someone decides how to
// exercise it.
//
// Mounted, each built from the same service constructors cmd/brewmdmd uses
// (that composition is one 400-line function in a root-owned file, so the
// groups are repeated here rather than shared): MDMDevices (device mdm read,
// security baseline, enrolment list and detail, uncorrelated list),
// MDMDeclarationsRead, MDMConfiguration, MDMBuilder, MDMCohorts, OwnerWaveTwo
// (device list and detail, which attach the typed facts through
// ReadCorrelatedMany), FleetDepth, OwnerDashboard, DeviceGroups, DeviceFacts
// and Exports (the devices export also reads ReadCorrelatedMany). Every group
// that needs browser sessions gets the browser origin.
//
// Not mounted, and why:
//   - MDMLayer, MDMProfiles, MDMOnboarding, MDMEnrolmentLifecycle, MDMLostMode,
//     MDMActivationLock, MDMDestructive, MDMRemoteOperations, MDMSettingsCommands,
//     MDMInventory, MDMApplications, ADERead, AppsCatalogue, CredentialAlarms:
//     they need signing, custody or composed runtimes the harness does not have,
//     and their read shapes carry no declaration server token, hashed
//     declarations token or typed device facts (checked by reading the response
//     types, not by this test).
//   - Taps, PackageRollups, VersionLocks, PackageTaxonomy, LicenseRollups,
//     Advisories, LifecycleDeadlines, Catalogue, Reports, WaveFiveReads,
//     CommandAnalyticsReads and the other owner-console groups: Homebrew,
//     catalogue, policy and report data. They never read the MDM declaration
//     tables or statusfacts.
//   - Agent* groups, OwnerEnrollment and the other mutation groups: not
//     fleet.read GET surfaces.
func TestNoFleetReadRouteExposesAStoredDeclarationServerToken(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	if response := f.post(agentRoutePath, agentRouteBody(), nil); response.Code != http.StatusAccepted {
		t.Fatalf("delivery status=%d body=%s", response.Code, response.Body)
	}
	var declarationID, identifier string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id::text, identifier FROM mdm_declarations WHERE declaration_class = 'configuration' ORDER BY created_at LIMIT 1`).Scan(&declarationID, &identifier); err != nil {
		t.Fatal(err)
	}

	// An agent-correlated device, as the console reaches it.
	device := uuid.NewString()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Token walk fixture','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, device, f.session.UserID)
	evidence := []byte(`{"basis":"complete-current-tuple","tuple":"complete"}`)
	evidenceDigest := sha256.Sum256(evidence)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'agent-route-device',$2,'verified','verified',$3::jsonb,$4,clock_timestamp())`, uuid.New(), device, string(evidence), evidenceDigest[:])

	// Every token the server holds: the revision the delivery stored and what the
	// enrolment manifest sent to the device.
	stored := map[string]struct{}{}
	rows, err := f.h.ApplicationPool().Query(f.ctx, `SELECT server_token FROM mdm_declaration_revisions
		UNION SELECT token #>> '{}' FROM mdm_enrolment_declaration_manifests, jsonb_path_query(manifest, '$.Declarations.*[*].ServerToken') AS token`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var token string
		if err := rows.Scan(&token); err != nil {
			t.Fatal(err)
		}
		stored[token] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// The manifest-level token is a hash over every server token the device was
	// sent, so it is as good a guessing oracle for a payload as a token itself.
	var declarationsToken string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id = $1`, agentRouteEnrolment).Scan(&declarationsToken); err != nil {
		t.Fatal(err)
	}
	stored[declarationsToken] = struct{}{}
	// A DeclarativeManagement command already queued for the device carries that
	// token in its payload, which the receipts list used to surface.
	command := base64.StdEncoding.EncodeToString([]byte(`{"SyncTokens":{"DeclarationsToken":"` + declarationsToken + `"}}`))
	commandID, queueID := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,'77777777-7777-4777-8777-777777777777','DeclarativeManagement',$2,clock_timestamp()+interval '1 hour')`, commandID,
		[]byte(`<?xml version="1.0" encoding="UTF-8"?><plist><dict><key>CommandUUID</key><string>77777777-7777-4777-8777-777777777777</string><key>Command</key><dict><key>RequestType</key><string>DeclarativeManagement</string><key>Data</key><data>`+command+`</data></dict></dict></plist>`))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,(SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'queued')`, queueID, agentRouteEnrolment, commandID)

	for token := range stored {
		if len(token) < 32 {
			t.Fatalf("fixture token %q is too short for a substring check to mean anything", token)
		}
	}
	if len(stored) == 0 {
		t.Fatal("the fixture stored no declaration server token, so the walk would prove nothing")
	}

	// The device echoes the token it was sent: once matched, once under an
	// identifier the server never assigned.
	var sentToken string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revision.server_token FROM mdm_declarations declaration
		JOIN mdm_declaration_revisions revision ON revision.id = declaration.current_revision_id WHERE declaration.id = $1`, declarationID).Scan(&sentToken); err != nil {
		t.Fatal(err)
	}
	if _, held := stored[sentToken]; !held {
		t.Fatal("the declaration's current token is not among the stored tokens")
	}
	reported := map[string]any{"configurations": []map[string]any{
		{"identifier": identifier, "server-token": sentToken, "active": true, "valid": "valid"},
		{"identifier": "com.example.never-assigned", "server-token": sentToken, "active": true, "valid": "valid"},
	}}
	// The device also reports the asset token inside a background-task
	// registration, which the typed deviceFacts and the security baseline surface.
	statusReport, err := json.Marshal(map[string]any{"FullReport": true, "Errors": []any{}, "StatusItems": map[string]any{
		"management.declarations": reported,
		"services.background-task": []map[string]any{{
			"identifier": "com.example.job", "uid": 0, "path": "/Library/LaunchDaemons/com.example.job.plist", "state": "enabled", "type": "daemon",
			"launchd": map[string]any{"label": "com.example.job", "program": "/usr/local/bin/job", "checksum": "job-checksum",
				"device-management": map[string]any{"configuration-identifier": identifier, "asset-identifier": "com.example.asset", "asset-server-token": sentToken}},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// A real signed status report through the engine, so the typed projection is
	// the one the production reader sees.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	signer, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	signerDigest := sha256.Sum256(signer)
	challenge := sha256.Sum256(append([]byte("fixture issued profile:"), signer...))
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, challenge[:])
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, challenge[:])
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,'agent-route-device',clock_timestamp()+interval '1 hour')`, signerDigest[:], signer)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, signerDigest[:], challenge[:])
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('agent-route-device',$1)`, signerDigest[:])
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if _, err := engine.Serve(f.ctx, declarative.Request{EnrolmentID: uuid.MustParse(agentRouteEnrolment), Channel: mdmboundary.EnrolmentChannel{NormalisedID: "agent-route-device", DeviceChannelID: "agent-route-device", Type: "device"}, SignerCertificateDER: signer, RequireIssuedIdentity: true, Endpoint: "status", Data: statusReport}); err != nil {
		t.Fatal(err)
	}

	// The caller holds fleet.read and nothing else.
	exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, f.session.UserID)

	service, err := deviceread.NewService(f.h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	pool := f.h.ApplicationPool()
	sessions := auth.NewStore(pool)
	layers, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	cohorts, err := cohort.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	exports, err := export.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	reportSessions, err := httpapi.NewReportBrowserSessions(sessions, pool)
	if err != nil {
		t.Fatal(err)
	}
	ownerReads := ownerread.NewService(pool, 100, 1<<20)
	const bound = 1 << 20
	handler, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "server-token-walk", Ready: mdmRouterReadiness{}, BrowserSessions: sessions, BrowserOrigin: ownerEnrollmentTestOrigin,
		MDMDevices:          &httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: bound},
		MDMDeclarationsRead: &httpapi.MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100},
		MDMConfiguration:    &httpapi.MDMConfigurationRoutesConfig{Sessions: sessions, Service: layers, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: bound},
		MDMBuilder:          &httpapi.MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMCohorts:          &httpapi.MDMCohortRoutesConfig{Sessions: sessions, Service: cohorts, ExpectedOrigin: ownerEnrollmentTestOrigin},
		OwnerWaveTwo: &httpapi.OwnerWaveTwoRoutesConfig{
			Sessions: sessions, Reads: ownerReads, Activation: refusingPolicyActivation{}, Compliance: compliance.NewService(pool, audit.NewPostgresAppender()),
			ExpectedOrigin: ownerEnrollmentTestOrigin, CursorUTF8Bytes: 4096, ResponseBytes: bound,
		},
		FleetDepth:     &httpapi.FleetDepthRoutesConfig{Sessions: sessions, Reads: ownerReads, ExpectedOrigin: ownerEnrollmentTestOrigin, CursorUTF8Bytes: 4096, ResponseBytes: bound},
		OwnerDashboard: &httpapi.OwnerDashboardRoutesConfig{Sessions: sessions, Reads: ownerReads, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: bound},
		DeviceGroups: &httpapi.DeviceGroupRoutesConfig{
			Sessions: sessions, ExpectedOrigin: ownerEnrollmentTestOrigin, IngressBytes: bound, CursorUTF8Bytes: 4096, ResponseBytes: bound,
			NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100,
			Service: groups.NewService(pool, groups.Limits{PageItems: 100, CursorUTF8Bytes: 4096, ResponseBytes: bound, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100}),
		},
		DeviceFacts: &httpapi.DeviceFactsRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(pool), Sessions: sessions, Service: devicefacts.NewService(pool), ExpectedOrigin: ownerEnrollmentTestOrigin},
		Exports:     &export.HTTPConfig{Sessions: reportSessions, Service: exports, ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	// A devices export taken now holds the typed facts the same way the owner
	// device list does, so it is walked too.
	exportJob, err := exports.Create(f.ctx, f.session.UserID, "server-token-walk-export", export.Devices)
	if err != nil {
		t.Fatal(err)
	}
	type walkedRoute struct {
		handler http.Handler
		route   string
	}
	var gets []walkedRoute
	for _, candidate := range []http.Handler{handler} {
		routes, ok := candidate.(chi.Routes)
		if !ok {
			t.Fatalf("router %T cannot be walked", candidate)
		}
		if err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
			if method == http.MethodGet {
				gets = append(gets, walkedRoute{handler: candidate, route: route})
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	sort.Slice(gets, func(i, j int) bool { return gets[i].route < gets[j].route })

	unknown := uuid.NewString()
	// The builder revision diff (BMC-0181.01) is walked between the current
	// revision and itself, so it answers 200 with a real revision pair.
	var currentRevisionID string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT current_revision_id::text FROM mdm_declarations WHERE id = $1`, declarationID).Scan(&currentRevisionID); err != nil {
		t.Fatal(err)
	}
	parameters := map[string]string{
		"deviceId": device, "enrolmentId": agentRouteEnrolment, "declarationId": declarationID,
		"fromRevisionId": currentRevisionID, "toRevisionId": currentRevisionID,
		"previewId": unknown, "publicationId": unknown, "rolloutId": unknown, "groupId": unknown, "profileId": unknown, "revision": "1",
		"exportID": exportJob.ID, "format": "json", "family": "configuration", "schema": "com.apple.configuration.passcode.settings",
		// Owner baseline export and diff (BMC-0389), when that router is mounted.
		"template": "baseline", "from": "2026.10.1", "to": "2026.10.1",
	}
	exercised := map[string]int{}
	bodies := map[string]string{}
	for _, walked := range gets {
		route := walked.route
		// The export download is walked in both of its formats.
		for _, format := range []string{"json", "csv"} {
			if format == "csv" && !strings.Contains(route, "{format}") {
				continue
			}
			path := route
			for name, value := range parameters {
				if name == "format" {
					value = format
				}
				path = strings.ReplaceAll(path, "{"+name+"}", value)
			}
			if strings.ContainsAny(path, "{}*") {
				t.Errorf("GET %s has a path parameter this walk does not fill; add it to parameters", route)
				continue
			}
			request := ownerLogRequestWithCredentials(http.MethodGet, path, nil, f.token, f.csrf)
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			recorder := httptest.NewRecorder()
			walked.handler.ServeHTTP(recorder, request)
			body := recorder.Body.String()
			if strings.Contains(route, "{format}") {
				route := route + " as " + format
				exercised[route], bodies[route] = recorder.Code, body
			} else {
				exercised[route], bodies[route] = recorder.Code, body
			}
			for token := range stored {
				if strings.Contains(body, token) {
					t.Errorf("GET %s (status %d) returns a stored declaration server token to a fleet.read caller", path, recorder.Code)
				}
			}
			for _, field := range []string{`"sentToken"`, `"reportedToken"`, `"declarationsToken"`, `"queuedToken"`, `"asset-server-token"`, "asset-server-token"} {
				if strings.Contains(body, field) {
					t.Errorf("GET %s (status %d) still carries the token field %s", path, recorder.Code, field)
				}
			}
		}
	}
	// This mounted route requires OperationsCreate before looking up the draft.
	const draftRoute = "/api/v1/mdm/builder/profile-drafts/{profileId}"
	if exercised[draftRoute] != http.StatusForbidden {
		t.Errorf("GET %s answered %d for a fleet.read caller, want %d", draftRoute, exercised[draftRoute], http.StatusForbidden)
	}
	// The groups whose response shape carries typed device facts must have been
	// answered with data, or a green walk says nothing about them.
	for _, route := range []string{
		"/api/v1/devices", "/api/v1/devices/{deviceId}", "/api/v1/devices/{deviceId}/mdm",
		"/api/v1/devices/{deviceId}/mdm/security-baseline", "/api/v1/mdm/enrolments/{enrolmentId}", "/api/v1/exports/{exportID}/{format} as json",
	} {
		if exercised[route] != http.StatusOK {
			t.Errorf("GET %s answered %d, so this group was not exercised: %s", route, exercised[route], bodies[route])
		}
	}
	for _, route := range []string{"/api/v1/devices", "/api/v1/devices/{deviceId}", "/api/v1/devices/{deviceId}/mdm", "/api/v1/devices/{deviceId}/mdm/security-baseline", "/api/v1/exports/{exportID}/{format} as json"} {
		if !strings.Contains(bodies[route], "com.example.asset") {
			t.Errorf("GET %s did not return the background-task registration whose token is masked, so its typed-fact path was not exercised: %s", route, bodies[route])
		}
	}

	// The walk is only worth anything if the routes that carry the data answered.
	deviceRoute := "/api/v1/devices/{deviceId}/mdm"
	if exercised[deviceRoute] != http.StatusOK {
		t.Fatalf("%s answered %d, so the declarative read was not exercised", deviceRoute, exercised[deviceRoute])
	}
	read := httptest.NewRecorder()
	request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/devices/"+device+"/mdm", nil, f.token, f.csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	handler.ServeHTTP(read, request)
	var body deviceread.Device
	if err := json.Unmarshal(read.Body.Bytes(), &body); err != nil || len(body.MDM.Declarative.Channels) != 1 {
		t.Fatalf("device read did not return the channel: %v %s", err, read.Body)
	}
	states := map[string]string{}
	for _, declaration := range body.MDM.Declarative.Channels[0].Declarations {
		states[declaration.Identifier] = declaration.State
	}
	if states[identifier] != "matched" || states["com.example.never-assigned"] != "unexpected" {
		t.Fatalf("drift must stay classified on the server and be readable without tokens: %v", states)
	}
	if !strings.Contains(read.Body.String(), `"management.declarations"`) {
		t.Fatalf("the reported management.declarations fact was not returned, so the raw-fact path was not exercised: %s", read.Body)
	}
	// The typed registration must still be readable, minus the token.
	if !strings.Contains(read.Body.String(), `"com.example.asset"`) || !strings.Contains(read.Body.String(), `"commandUuid":"77777777-7777-4777-8777-777777777777"`) {
		t.Fatalf("the background-task registration or the queued receipt was not returned, so those paths were not exercised: %s", read.Body)
	}
}

// The owner device routes never activate policy; the walk only reads.
type refusingPolicyActivation struct{}

func (refusingPolicyActivation) Activate(context.Context, policy.ActivationRequest) (policy.ActivationReceipt, error) {
	return policy.ActivationReceipt{}, errors.New("not used by a read walk")
}
