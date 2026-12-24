package fleetbrewfilesuite

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

const agentPPPCEditor = "/api/v1/mdm/profile-editors/pppc"
const agentPPPCPolicy = `{"Services":{"AddressBook":[{"Identifier":"com.example.fixture","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.fixture","Authorization":"Allow"}]}}`

func agentPPPCFixture(t *testing.T, layered bool) (*agentKit, *profiles.Service, string) {
	t.Helper()
	var service *profiles.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		validator, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		service, err = profiles.NewService(profiles.NewPostgresStore(kit.pool, audit.NewPostgresAppender()), validator)
		if err != nil {
			t.Fatal(err)
		}
		if layered {
			service.SetLayerAdapter(layercompose.NewAuthoring(kit.pool, validator, nil))
		}
		config.MDMProfiles = &httpapi.MDMProfileRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin, UploadBytes: 1 << 20}
	})
	id, channel := uuid.NewString(), "pppc-fixture-"+uuid.NewString()
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','14.0',gen_random_uuid())`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, []any{id, channel}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{id}},
	} {
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	return kit, service, id
}

func TestOwnerAgentPPPCEdits(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"direct", "layered"} {
		t.Run(mode, func(t *testing.T) {
			kit, service, target := agentPPPCFixture(t, mode == "layered")
			schemaPath := agentPPPCEditor + "/schema?enrolmentId=" + target
			read := kit.bearer(kit.grant.Secret, http.MethodGet, schemaPath, "", "")
			if read.Code != http.StatusOK {
				t.Fatalf("bearer schema read: %d %s", read.Code, read.Body)
			}
			var schema profiles.PPPCEditorSchemaResponse
			kit.decode(read, &schema)
			if schema.PayloadType != "com.apple.TCC.configuration-profile-policy" || schema.Target.OS != "macOS" || len(schema.Fields) == 0 {
				t.Fatal("schema omitted the target or PPPC descriptor")
			}
			kit.lastUse("GET " + agentPPPCEditor + "/schema")
			mixed := kit.request(http.MethodGet, schemaPath, "", "")
			mixed.Header.Set("Authorization", "Bearer "+kit.grant.Secret)
			mixed.Header.Set("Sec-Fetch-Site", "same-origin")
			if got := kit.serve(mixed).Code; got != http.StatusBadRequest {
				t.Fatalf("bearer with browser metadata: %d, want 400", got)
			}
			scoped, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "PPPC export fixture", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			unrelated := kit.bearer(scoped.Secret, http.MethodGet, schemaPath, "", "")
			if unrelated.Code != http.StatusForbidden && unrelated.Code != http.StatusUnauthorized {
				t.Fatalf("unrelated token scope read schema: %d", unrelated.Code)
			}

			request := profiles.PPPCEditorSaveRequest{EnrolmentID: target, DisplayName: "Contacts policy", ProfileIdentifier: "com.example.agent-pppc", Payload: json.RawMessage(agentPPPCPolicy)}
			body := func(input profiles.PPPCEditorSaveRequest) string {
				t.Helper()
				encoded, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				return string(encoded)
			}
			save := func(key string) profiles.PPPCEditorSaveResponse {
				t.Helper()
				response := kit.bearer(kit.grant.Secret, http.MethodPost, agentPPPCEditor, body(request), key)
				if response.Code != http.StatusAccepted {
					t.Fatalf("bearer editor save: %d %s", response.Code, response.Body)
				}
				var saved profiles.PPPCEditorSaveResponse
				kit.decode(response, &saved)
				if saved.Document.ID == "" || saved.Document.RevisionID == "" || saved.Document.EnrolmentID != target || saved.Document.ProfileIdentifier != request.ProfileIdentifier || saved.Assignment.Source != "editor_pppc" {
					t.Fatalf("save did not persist the requested editor intent: %+v", saved)
				}
				return saved
			}
			if response := kit.bearer(scoped.Secret, http.MethodPost, agentPPPCEditor, body(request), "agent-pppc-fixture-wrong-scope"); response.Code != http.StatusForbidden && response.Code != http.StatusUnauthorized {
				t.Fatalf("unrelated token scope saved PPPC: %d", response.Code)
			}
			const createKey = "agent-pppc-fixture-create"
			first := save(createKey)
			const post = "POST " + agentPPPCEditor
			var exact bool
			if mode == "layered" {
				kit.attributed(post, first.Assignment.LayerAssignmentID)
				err = kit.pool.QueryRow(kit.ctx, `SELECT actor_user_id=$3 AND agent_use_id=$4 AND actor_session_id IS NULL FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2`, first.Assignment.LayerAssignmentID, first.Assignment.LayerRevision, kit.owner.UserID, kit.lastUse(post)).Scan(&exact)
			} else {
				err = kit.pool.QueryRow(kit.ctx, `SELECT actor_user_id=$3 AND agent_use_id=$4 AND actor_session_id IS NULL FROM mdm_profile_intent_receipts WHERE assignment_id=$1 AND generation=$2`, first.Assignment.AssignmentID, first.Assignment.Generation, kit.owner.UserID, kit.lastUse(post)).Scan(&exact)
			}
			if err != nil || !exact {
				t.Fatalf("PPPC creation not attributable to the exact Owner grant use: %v", err)
			}
			if replay := save(createKey); replay.Document.ID != first.Document.ID || replay.Document.RevisionID != first.Document.RevisionID {
				t.Fatal("replay did not return the committed document and revision")
			}
			// A credential revises the document by its id, as its Owner can (R7).
			revision := request
			revision.DocumentID, revision.DisplayName = first.Document.ID, "Agent contacts policy"
			response := kit.bearer(kit.grant.Secret, http.MethodPost, agentPPPCEditor, body(revision), "agent-pppc-fixture-revise")
			if response.Code != http.StatusAccepted {
				t.Fatalf("bearer revision by document ID: %d %s, want 202", response.Code, response.Body)
			}
			var revised profiles.PPPCEditorSaveResponse
			kit.decode(response, &revised)
			if revised.Document.ID != first.Document.ID || revised.Document.RevisionID == first.Document.RevisionID || revised.Document.DisplayName != revision.DisplayName {
				t.Fatal("bearer revision did not add a revision to the same document")
			}
			if mode == "layered" {
				kit.attributed(post, revised.Assignment.LayerAssignmentID)
			}
			revision.DisplayName = "Updated contacts policy"
			before := kit.snapshot("mdm_profile_documents", "mdm_profile_document_revisions", "mdm_profiles", "mdm_layer_assignment_revisions")
			readCtx, readUse := kit.admit("GET "+agentPPPCEditor+"/schema", authz.OperationsRead)
			writeCtx, writeUse := kit.admit(post, authz.OperationsCreate)
			kit.revoke()
			if _, err := service.PPPCEditorSchema(readCtx, readUse, target); !errors.Is(err, profiles.ErrForbidden) {
				t.Fatalf("revoked schema use: %v, want forbidden", err)
			}
			if _, err := service.SavePPPCEditor(writeCtx, writeUse, request, createKey); !errors.Is(err, profiles.ErrForbidden) {
				t.Fatalf("revoked save use: %v, want forbidden", err)
			}
			retargeted := revision
			retargeted.EnrolmentID = uuid.NewString()
			if response := kit.console(http.MethodPost, agentPPPCEditor, body(retargeted), "browser-pppc-fixture-retarget"); response.Code != http.StatusConflict {
				t.Fatalf("editor document retargeted: %d, want 409", response.Code)
			}
			kit.unchanged(before)

			response = kit.console(http.MethodPost, agentPPPCEditor, body(revision), "browser-pppc-fixture-revise")
			if response.Code != http.StatusAccepted {
				t.Fatalf("browser editor revision: %d %s", response.Code, response.Body)
			}
			var updated profiles.PPPCEditorSaveResponse
			kit.decode(response, &updated)
			if updated.Document.ID != first.Document.ID || updated.Document.RevisionID == revised.Document.RevisionID || updated.Document.DisplayName != revision.DisplayName {
				t.Fatal("update did not produce a new revision of the same PPPC editor document")
			}
		})
	}
}

func TestOwnerAgentRawCompiledPPPCRefusalNamesEditor(t *testing.T) {
	t.Parallel()
	kit, _, target := agentPPPCFixture(t, true)
	var payload map[string]any
	if err := json.Unmarshal([]byte(agentPPPCPolicy), &payload); err != nil {
		t.Fatal(err)
	}
	payload["PayloadType"] = "com.apple.TCC.configuration-profile-policy"
	payload["PayloadIdentifier"] = "com.brewmdm.layer.pppc.payload"
	payload["PayloadVersion"] = 1
	payload["PayloadUUID"] = uuid.NewString()
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.brewmdm.layer.pppc",
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Synthetic compiled privacy settings", "PayloadContent": []any{payload},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"enrolmentId": target, "profile": base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		t.Fatal(err)
	}
	before := kit.snapshot("mdm_profiles", "mdm_profile_assignments", "mdm_layer_assignment_revisions", "mdm_enrolment_queue")
	response := kit.bearer(kit.grant.Secret, http.MethodPost, "/api/v1/mdm/profiles", string(body), "agent-pppc-fixture-raw")
	if response.Code != http.StatusBadRequest {
		t.Fatalf("raw compiled PPPC upload: %d, want 400", response.Code)
	}
	var refusal struct {
		Error     string `json:"error"`
		Cause     string `json:"cause"`
		Editor    string `json:"editor"`
		Retryable *bool  `json:"retryable"`
		RequestID string `json:"requestId"`
	}
	kit.decode(response, &refusal)
	if refusal.Error != "invalid-request" || refusal.Cause != "server-compiled-profile" || refusal.Editor != agentPPPCEditor {
		t.Fatalf("raw upload refused without the PPPC editor route: %+v", refusal)
	}
	if refusal.Retryable == nil || *refusal.Retryable || refusal.RequestID == "" {
		t.Fatalf("raw upload refusal must be non-retryable and name a request ID: %+v", refusal)
	}
	kit.unchanged(before)
}
