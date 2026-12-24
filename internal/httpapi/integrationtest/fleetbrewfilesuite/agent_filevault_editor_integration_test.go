package fleetbrewfilesuite

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestAgentFileVaultEditorFirstSaveUsesExistingEscrowBoundary(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"direct", "layered"} {
		t.Run(name, func(t *testing.T) {
			var service *profiles.Service
			kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
				var instance string
				if err := kit.pool.QueryRow(kit.ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
					t.Fatal(err)
				}
				wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x31}, 32)})
				if err != nil {
					t.Fatal(err)
				}
				manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(kit.pool), wrapping, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				keys, err := filevault.NewEscrowKeyService(manager)
				if err != nil {
					t.Fatal(err)
				}
				validator, err := profiles.NewValidator(1 << 20)
				if err != nil {
					t.Fatal(err)
				}
				service, err = profiles.NewService(profiles.NewPostgresStore(kit.pool, audit.NewPostgresAppender()), validator)
				if err != nil {
					t.Fatal(err)
				}
				service.SetFileVaultEscrowKeys(keys)
				if name == "layered" {
					service.SetLayerAdapter(layercompose.NewAuthoring(kit.pool, validator, nil))
				}
				config.MDMProfiles = &httpapi.MDMProfileRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin, UploadBytes: 1 << 20, FileVaultEscrowEnabled: true}
			})
			seed := func(rights int) string {
				t.Helper()
				enrolment, channel := uuid.NewString(), "editor-"+uuid.NewString()
				for _, statement := range []struct {
					sql  string
					args []any
				}{
					{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, []any{channel}},
					{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, []any{enrolment, channel}},
					{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, []any{enrolment, rights}},
				} {
					if _, err := kit.h.MigrationPool().Exec(kit.ctx, statement.sql, statement.args...); err != nil {
						t.Fatal(err)
					}
				}
				return enrolment
			}
			const path, key = "/api/v1/mdm/profile-editors/filevault", "filevault-first-agent-key"
			const route = "POST " + path
			body := func(request profiles.FileVaultEditorSaveRequest) string {
				t.Helper()
				encoded, err := json.Marshal(request)
				if err != nil {
					t.Fatal(err)
				}
				return string(encoded)
			}
			request := profiles.FileVaultEditorSaveRequest{EnrolmentID: seed(8191), DisplayName: "Synthetic FileVault policy", ProfileIdentifier: "com.example.agent-filevault", Payload: json.RawMessage(`{"mode":"escrow_only","location":"IT"}`)}
			refused := request
			refused.EnrolmentID = seed(0)
			if w := kit.bearer(kit.grant.Secret, "POST", path, body(refused), key); w.Code != http.StatusForbidden {
				t.Errorf("without issued rights: %d, want 403", w.Code)
			}
			var epochs int
			if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*) FROM mdm_filevault_escrow_keys`).Scan(&epochs); err != nil || epochs != 0 {
				t.Fatalf("rights refusal stored %d epochs (%v)", epochs, err)
			}
			response := kit.bearer(kit.grant.Secret, "POST", path, body(request), key)
			if response.Code != http.StatusAccepted {
				t.Fatalf("agent first save: %d, want 202", response.Code)
			}
			var saved profiles.FileVaultEditorSaveResponse
			kit.decode(response, &saved)
			if saved.Document.EscrowEpoch != 1 || saved.Document.EnrolmentID != request.EnrolmentID || saved.Document.RevisionID == "" {
				t.Fatal("first save did not return a document for the new epoch and target")
			}
			kit.domainEvent(route, "mdm.filevault.escrow-key-created", "")
			var exact bool
			if name == "layered" {
				kit.attributed(route, saved.Assignment.LayerAssignmentID)
				if err := kit.pool.QueryRow(kit.ctx, `SELECT actor_user_id=$3 AND agent_use_id=$4 AND actor_session_id IS NULL FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2`, saved.Assignment.LayerAssignmentID, saved.Assignment.LayerRevision, kit.owner.UserID, kit.lastUse(route)).Scan(&exact); err != nil {
					t.Fatal(err)
				}
			} else {
				kit.attributed(route, saved.Document.ID)
				kit.domainEvent(route, "mdm.profile.filevault-saved", saved.Assignment.AssignmentID)
				if err := kit.pool.QueryRow(kit.ctx, `SELECT actor_user_id=$2 AND agent_use_id=$3 AND actor_session_id IS NULL FROM mdm_profile_intent_receipts WHERE assignment_id=$1`, saved.Assignment.AssignmentID, kit.owner.UserID, kit.lastUse(route)).Scan(&exact); err != nil {
					t.Fatal(err)
				}
			}
			if !exact {
				t.Fatal("stored profile intent did not name the exact credential use and issuing Owner")
			}
			beforeReplay := kit.snapshot("mdm_profile_document_revisions", "api_agent_resource_effects", "api_agent_domain_events")
			response = kit.bearer(kit.grant.Secret, "POST", path, body(request), key)
			if response.Code != http.StatusAccepted {
				t.Fatalf("agent save replay: %d, want 202", response.Code)
			}
			var replayed profiles.FileVaultEditorSaveResponse
			kit.decode(response, &replayed)
			if replayed.Document.ID != saved.Document.ID || replayed.Document.RevisionID != saved.Document.RevisionID {
				t.Fatal("save replay did not return the committed document revision")
			}
			kit.unchanged(beforeReplay)
			useCtx, use := kit.admit(route, authz.OperationsCreate)
			kit.revoke()
			if _, err := service.SaveFileVaultEditor(useCtx, use, request, key); !errors.Is(err, profiles.ErrForbidden) {
				t.Fatalf("revoked admitted use: %v, want forbidden", err)
			}
			kit.unchanged(beforeReplay)
		})
	}
}
