package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/micromdm/plist"
)

func TestMDMLayerPriorityBackupRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := newLayerPriorityBackupFixture(t)
	sourceGroup := source.group(t, "Original group", nil)
	priorityPath := func(group string) string { return "/api/v1/mdm/device-groups/" + group + "/layer-priority" }
	write := func(f layerPriorityBackupFixture, method, path, body, key string, want int) []byte {
		t.Helper()
		resp := layerHTTPWrite(t, f.router, method, path, body, key, true)
		if resp.Code != want {
			t.Fatalf("%s: status=%d want=%d", method, resp.Code, want)
		}
		return resp.Body.Bytes()
	}
	setPriority := func(f layerPriorityBackupFixture, group string, priority int, key string) {
		t.Helper()
		write(f, http.MethodPut, priorityPath(group), fmt.Sprintf(`{"priority":%d}`, priority), key, http.StatusOK)
	}
	claim := func(f layerPriorityBackupFixture, group, text string) layercompose.AssignmentRevision {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.priority-restore", "PayloadUUID": uuid.NewString(),
			"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.priority-restore.login", "PayloadUUID": uuid.NewString(), "LoginwindowText": text}},
		})
		if err != nil {
			t.Fatal("cannot build synthetic profile")
		}
		body := fmt.Sprintf(`{"authoringKind":"profile","selector":{"kind":"group","groupId":%q},"displayName":"Login message","claim":{"profile":{"rawBase64":%q}}}`, group, base64.StdEncoding.EncodeToString(raw))
		var result layercompose.AssignmentRevision
		if err := json.Unmarshal(write(f, http.MethodPost, "/api/v1/mdm/layer-assignments", body, "fixture-claim-"+group, http.StatusCreated), &result); err != nil || result.AssignmentID == uuid.Nil || result.Revision != 1 {
			t.Fatal("missing assignment receipt")
		}
		return result
	}

	const opaqueMarker = "fixture-opaque-profile-value"
	setPriority(source, sourceGroup, 20, "fixture-original-priority")
	claim(source, sourceGroup, opaqueMarker)
	backup := func(f layerPriorityBackupFixture, group, name string) []byte {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/fleet-config/export", strings.NewReader(`{"sourceRevision":"`+strings.Repeat("a", 40)+`","scope":{"mode":"partial","keys":["imported-staticgroup-`+group+`","imported-mdmlayerpriority-`+group+`"]}}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		addOnboardingBrowserCredentials(request)
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		var bundle fleetconfig.ExportResponse
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &bundle) != nil || len(bundle.Files) != 2 {
			t.Fatalf("priority export: status=%d, files=%d", response.Code, len(bundle.Files))
		}
		var resource []byte
		for _, file := range append([]fleetconfig.TransportFile{bundle.Root}, bundle.Files...) {
			data, err := base64.StdEncoding.DecodeString(file.ContentBase64)
			if err != nil {
				t.Fatal("malformed export transport")
			}
			for _, unexpected := range []string{opaqueMarker, `"rawBase64"`, `"rawProfile"`, `"tokenHex"`, `"privateKey"`} {
				if bytes.Contains(data, []byte(unexpected)) {
					t.Fatal("export contains opaque profile or custody data")
				}
			}
			if strings.HasPrefix(file.Path, "resources/mdm-layer-priorities/") {
				resource = data
			}
		}
		var record fleetconfig.Resource
		wantSpec := fmt.Sprintf(`{"name":%q,"group":{"kind":"StaticGroup","key":"imported-staticgroup-%s"},"priority":20}`, name, group)
		if json.Unmarshal(resource, &record) != nil || record.APIVersion != fleetconfig.APIVersion || record.DesiredState != "present" || record.Kind != "MDMLayerPriority" || record.Key != "imported-mdmlayerpriority-"+group || string(record.Spec) != wantSpec {
			t.Fatal("export did not preserve the exact group reference and priority")
		}
		return resource
	}
	resource := backup(source, sourceGroup, "Original group")

	target := newLayerPriorityBackupFixture(t)
	enrolment, channel := layerHTTPEnrolment(t, target.db)
	endpoint := uuid.New()
	pool := target.db.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Fixture endpoint','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, target.owner.UserID); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("priority restore correlation"))
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, proof[:]); err != nil {
		t.Fatal(err)
	}
	members := []string{endpoint.String()}
	destination, competing := target.group(t, "Destination group", members), target.group(t, "Competing group", members)
	path := priorityPath(destination) + "/restore"
	const key = "fixture-priority-restore"
	accepted := write(target, http.MethodPost, path, string(resource), key, http.StatusAccepted)
	var receipt struct {
		layercompose.PriorityRevision
		State string `json:"state"`
	}
	if json.Unmarshal(accepted, &receipt) != nil || receipt.GroupID.String() != destination || receipt.Priority != 20 || receipt.PriorityRevision.PriorityRevision != 1 || receipt.State != "evaluation_pending" {
		t.Fatal("restore did not queue evaluation for the exact destination priority revision")
	}
	if replay := write(target, http.MethodPost, path, string(resource), key, http.StatusAccepted); !bytes.Equal(replay, accepted) {
		t.Fatal("restore retry did not replay the original receipt")
	}
	if got := layerHTTPWrite(t, target.router, http.MethodPost, path, string(resource), key, false); got.Code != http.StatusUnauthorized {
		t.Fatalf("restore without credentials: status=%d, want=401", got.Code)
	}
	changed := strings.Replace(string(resource), `"priority":20`, `"priority":99`, 1)
	write(target, http.MethodPost, path, changed, key, http.StatusConflict)
	var refusal struct{ Error, Cause string }
	if json.Unmarshal(write(target, http.MethodPost, path, changed, "fixture-new-restore-conflict", http.StatusConflict), &refusal) != nil || refusal.Error != "invalid-state" || refusal.Cause != "group-priority-already-set" {
		t.Fatal("restore did not report the existing destination priority")
	}
	// A declined restore did not overwrite the destination priority.
	backup(target, destination, "Destination group")
	// A missing value is not an instruction to set a default. Probe a group
	// with no priority so an overwrite refusal cannot mask bad decoding.
	unsetPath := priorityPath(competing) + "/restore"
	for _, invalid := range []struct{ name, body string }{
		{"missing", strings.Replace(string(resource), `,"priority":20`, "", 1)},
		{"null", strings.Replace(string(resource), `"priority":20`, `"priority":null`, 1)},
		{"unknown", strings.Replace(string(resource), `"priority":20`, `"priority":20,"privateKey":"fixture-unknown-value"`, 1)},
	} {
		if denied := write(target, http.MethodPost, unsetPath, invalid.body, "fixture-invalid-backup-"+invalid.name, http.StatusBadRequest); bytes.Contains(denied, []byte("fixture-unknown-value")) {
			t.Fatal("malformed restore echoed input")
		}
	}
	write(target, http.MethodPost, priorityPath(uuid.NewString())+"/restore", string(resource), "fixture-missing-destination", http.StatusNotFound)
	var unset bool
	if err := pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM mdm_layer_group_priorities WHERE group_id=$1)`, competing).Scan(&unset); err != nil || !unset {
		t.Fatalf("malformed restore did not leave priority unset: %v", err)
	}
	var revisions, attributed, triggers int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE group_id=$1 AND priority=20 AND priority_revision=1 AND actor_user_id=$2 AND actor_session_id=$3 AND agent_use_id IS NULL) FROM mdm_layer_group_priority_revisions`, destination, target.owner.UserID, target.owner.ID).Scan(&revisions, &attributed); err != nil || revisions != 1 || attributed != 1 {
		t.Fatalf("restore history: revisions=%d attributed=%d err=%v", revisions, attributed, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_layer_triggers WHERE kind='group_priority' AND group_id=$1`, destination).Scan(&triggers); err != nil || triggers != 1 {
		t.Fatalf("restore triggers: count=%d err=%v", triggers, err)
	}

	// Ordinary writes keep their own idempotency domain.
	setPriority(target, competing, 10, key)
	winner := claim(target, destination, "Destination text")
	loser := claim(target, competing, "Competing text")
	worker := layercompose.NewWorker(pool, profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), nil)
	t.Cleanup(func() { _ = worker.Close() })
	configuration := func() layerread.Configuration {
		t.Helper()
		if err := worker.Tick(ctx); err != nil {
			t.Fatal("layer worker failed")
		}
		response := layerHTTPRead(t, target.router, "/api/v1/mdm/enrolments/"+enrolment.String()+"/configuration")
		var result layerread.Configuration
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Evaluation == nil {
			t.Fatalf("evaluation readback: status=%d", response.Code)
		}
		return result
	}
	match := func(source layering.Source, assignment layercompose.AssignmentRevision, group string, priority int, priorityRevision int64) bool {
		return source.AssignmentID == assignment.AssignmentID.String() && source.Revision == assignment.Revision && source.SelectorKind == "group" && source.SelectorID == group && source.GroupPriority != nil && *source.GroupPriority == priority && source.GroupPriorityRevision != nil && *source.GroupPriorityRevision == priorityRevision
	}
	const layerKey = "opaque/profile/com.example.priority-restore"
	selected := configuration()
	if selected.Evaluation.Status != "selected" || selected.AcceptedGeneration != 1 || len(selected.Conflicts) != 0 || len(selected.Entries) != 1 || selected.Entries[0].Key != layerKey || !match(selected.Entries[0].Source, winner, destination, 20, receipt.PriorityRevision.PriorityRevision) {
		t.Fatal("composer did not select the claim with the restored priority revision")
	}
	setPriority(target, competing, 20, "fixture-competing-tie")
	tied := configuration()
	if tied.Evaluation.Status != "conflict" || tied.AcceptedGeneration != selected.AcceptedGeneration || len(tied.Conflicts) != 1 || tied.Conflicts[0].Key != layerKey || len(tied.Conflicts[0].Claimants) != 2 {
		t.Fatal("composer did not report the tied key and retain the accepted generation")
	}
	var winnerCited, loserCited bool
	for _, contender := range tied.Conflicts[0].Claimants {
		winnerCited = winnerCited || match(contender, winner, destination, 20, receipt.PriorityRevision.PriorityRevision)
		loserCited = loserCited || match(contender, loser, competing, 20, 2)
	}
	if !winnerCited || !loserCited {
		t.Fatal("conflict did not identify both exact destination claims")
	}

	// Zero is an explicitly set priority, not an unset one.
	setPriority(target, competing, 0, "fixture-explicit-zero-priority")
	if json.Unmarshal(write(target, http.MethodPost, unsetPath, string(resource), "fixture-refuse-overwriting-zero", http.StatusConflict), &refusal) != nil || refusal.Error != "invalid-state" || refusal.Cause != "group-priority-already-set" {
		t.Fatal("restore did not distinguish zero from an unset priority")
	}
}

type layerPriorityBackupFixture struct {
	db     *testdb.Harness
	owner  auth.Session
	router http.Handler
}

func newLayerPriorityBackupFixture(t *testing.T) layerPriorityBackupFixture {
	t.Helper()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	owner := layerHTTPPrincipal(t, h, "owner", false)
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	if _, err := pool.Exec(t.Context(), `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, owner.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	const uploadBytes = 64 << 10
	validator, err := profiles.NewValidator(uploadBytes)
	if err != nil {
		t.Fatal(err)
	}
	correlation, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	configRead, err := layerread.NewService(pool, 10)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := fleetconfig.NewService(pool, fleetconfig.Limits{MaximumTargets: 10})
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "priority-backup-test", Ready: mdmProfileOpenAPIReadiness{},
		FleetConfig:      &httpapi.FleetConfigRoutesConfig{Sessions: sessions, Tokens: tokens, Service: fleet, ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMConfiguration: &httpapi.MDMConfigurationRoutesConfig{Sessions: sessions, Service: configRead, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20},
		MDMLayer:         &httpapi.MDMLayerRoutesConfig{Sessions: sessions, Authoring: layercompose.NewAuthoring(pool, validator, nil), Correlation: correlation, Control: layercompose.NewControlWriter(pool), ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: uploadBytes, PageItems: 10},
	})
	if err != nil {
		t.Fatal(err)
	}
	return layerPriorityBackupFixture{db: h, owner: owner, router: router}
}

func (f layerPriorityBackupFixture) group(t *testing.T, name string, members []string) string {
	t.Helper()
	service := groups.NewService(f.db.ApplicationPool(), groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	key, fingerprint := sha256.Sum256([]byte("create "+name)), sha256.Sum256([]byte(name))
	created, err := service.Create(t.Context(), groups.CreateInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Name: name, EndpointIDs: members, IdempotencyDigest: key[:], RequestFingerprint: fingerprint[:]})
	if err != nil {
		t.Fatal(err)
	}
	return created.Group.ID
}
