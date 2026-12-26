package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

type fileVaultUploadOnlyService struct{ httpapi.MDMProfileService }

func syntheticFileVaultCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic FileVault escrow"},
		NotBefore: issued, NotAfter: issued.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func fileVaultEditorHTTPFixture(t *testing.T, withBuilder bool) (*testdb.Harness, uuid.UUID, func(bool) http.Handler, func(http.Handler, string, string, string, string) *httptest.ResponseRecorder, func(string, string, *bytes.Buffer) *http.Request) {
	t.Helper()
	_, token, csrf, h := productionSystemExtensionsEditorRouter(t, "owner")
	ctx := context.Background()
	certificateID := uuid.New()
	certificate := syntheticFileVaultCertificate(t)
	digest := sha256.Sum256(certificate)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',$2,$3,1,1,$4,$5,$6)`, certificateID, certificate, digest[:], make([]byte, 12), []byte{1}, make([]byte, 16)); err != nil {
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
	service.SetLayerAdapter(layercompose.NewAuthoring(h.ApplicationPool(), validator, nil))
	makeRouter := func(enabled bool) http.Handler {
		t.Helper()
		config := httpapi.RouterConfig{ReleaseVersion: "historical-filevault-test", Ready: mdmProfileOpenAPIReadiness{}, MDMProfiles: &httpapi.MDMProfileRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20, FileVaultEscrowEnabled: enabled}}
		if withBuilder {
			config.MDMBuilder = &httpapi.MDMBuilderRoutesConfig{Pool: h.ApplicationPool(), ExpectedOrigin: ownerEnrollmentTestOrigin}
		}
		router, err := httpapi.NewRouter(config)
		if err != nil {
			t.Fatal(err)
		}
		return router
	}
	makeRequest := func(method, path string, body *bytes.Buffer) *http.Request {
		request := ownerLogRequestWithCredentials(method, path, body, token, csrf)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		return request
	}
	send := func(router http.Handler, method, path, body, key string) *httptest.ResponseRecorder {
		request := makeRequest(method, path, bytes.NewBufferString(body))
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Idempotency-Key", key)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	return h, certificateID, makeRouter, send, makeRequest
}

func TestFileVaultOpenAPIDisabledPersistedDeliveryAndExclude(t *testing.T) {
	t.Parallel()
	h, _, makeRouter, send, makeRequest := fileVaultEditorHTTPFixture(t, false)
	ctx := context.Background()
	enabled, disabled := makeRouter(true), makeRouter(false)
	openapi := httptest.NewRecorder()
	disabled.ServeHTTP(openapi, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	var document map[string]any
	if err := json.Unmarshal(openapi.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	const listPath = "/api/v1/mdm/profiles/enrolments/{enrolmentId}"
	const actualList = "/api/v1/mdm/profiles/enrolments/33333333-3333-4333-8333-333333333333"
	const schemaPath = "/api/v1/mdm/profile-editors/filevault/schema?enrolmentId=33333333-3333-4333-8333-333333333333"
	metadata := send(enabled, http.MethodGet, schemaPath, "", "")
	if metadata.Code != http.StatusOK {
		t.Fatalf("schema=%d %s", metadata.Code, metadata.Body.String())
	}
	var descriptor struct {
		AppleRevision string `json:"appleRevision"`
		Fields        []struct {
			InputKey  string `json:"inputKey"`
			Title     string `json:"title"`
			ValueType string `json:"valueType"`
			Available bool   `json:"available"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(metadata.Body.Bytes(), &descriptor); err != nil || len(descriptor.Fields) != 4 || descriptor.AppleRevision == "" {
		t.Fatalf("generated schema missing: %s %v", metadata.Body.String(), err)
	}
	for _, field := range descriptor.Fields {
		if field.InputKey == "" || field.Title == "" || field.ValueType == "" || !field.Available {
			t.Fatalf("incomplete schema field: %+v", field)
		}
	}
	if refused := send(disabled, http.MethodGet, schemaPath, "", ""); refused.Code != http.StatusNotFound {
		t.Fatalf("default-off schema unexpectedly available: %d", refused.Code)
	}
	invalid := send(enabled, http.MethodPost, "/api/v1/mdm/profile-editors/filevault", `{"enrolmentId":"33333333-3333-4333-8333-333333333333","displayName":"Refused scalar","profileIdentifier":"app.example.invalid-filevault","payload":{"mode":"enforce","location":"IT","showRecoveryKey":null}}`, "filevault-invalid-scalar-http")
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid generated scalar HTTP=%d %s", invalid.Code, invalid.Body.String())
	}
	var refusedMaterial int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_documents)+(SELECT count(*) FROM mdm_profiles)`).Scan(&refusedMaterial); err != nil || refusedMaterial != 0 {
		t.Fatalf("refused scalar persisted material: %d %v", refusedMaterial, err)
	}
	var documentID, savedDownloadPath, savedProfileID string
	var savedBytes []byte
	for _, mode := range []string{"escrow_only", "exclude"} {
		t.Run(mode, func(t *testing.T) {
			input := map[string]any{"enrolmentId": "33333333-3333-4333-8333-333333333333", "displayName": "Historical FileVault", "profileIdentifier": "app.example.historical-filevault", "payload": map[string]any{"mode": mode, "location": "IT"}}
			if documentID != "" {
				input["documentId"] = documentID
			}
			body, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			saved := send(enabled, http.MethodPost, "/api/v1/mdm/profile-editors/filevault", string(body), "historical-filevault-"+mode)
			if saved.Code != http.StatusAccepted {
				t.Fatalf("persist=%d %s", saved.Code, saved.Body.String())
			}
			var result profiles.FileVaultEditorSaveResponse
			if err := json.Unmarshal(saved.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			documentID = result.Document.ID
			documentPath := "/api/v1/mdm/profile-editors/filevault/" + documentID
			view := send(enabled, http.MethodGet, documentPath, "", "")
			var shown struct {
				Document profiles.FileVaultEditorDocument `json:"document"`
			}
			if view.Code != http.StatusOK || json.Unmarshal(view.Body.Bytes(), &shown) != nil || shown.Document.RevisionID != result.Document.RevisionID || shown.Document.ProfileID != result.Document.ProfileID {
				t.Fatalf("editor did not resolve the saved FileVault revision: HTTP %d", view.Code)
			}
			downloadPath := documentPath + "/revisions/" + shown.Document.RevisionID + "/mobileconfig"
			download := send(enabled, http.MethodGet, downloadPath, "", "")
			if mode == "exclude" {
				if download.Code != http.StatusNotFound || download.Header().Get("Content-Disposition") != "" {
					t.Errorf("FileVault exclusion returned HTTP %d, want 404 without an attachment", download.Code)
				}
			} else {
				savedDownloadPath = downloadPath
				savedProfileID = result.Document.ProfileID
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, result.Document.ProfileID).Scan(&savedBytes); err != nil {
					t.Fatal("could not read saved FileVault fixture bytes")
				}
				if download.Code != http.StatusOK || download.Header().Get("Content-Type") != "application/x-apple-aspen-config" ||
					download.Header().Get("Content-Disposition") != `attachment; filename="profile-Historical-FileVault.mobileconfig"` || !bytes.Equal(download.Body.Bytes(), savedBytes) {
					t.Errorf("FileVault download returned HTTP %d or wrong bytes or headers", download.Code)
				}
				// The same immutable profile bytes without this revision's certificate role are not enough.
				unboundRevision := uuid.New()
				tag, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind,filevault_display_name)
					SELECT $1, document_id, profile_id, canonical_payload, editor_kind, filevault_display_name FROM mdm_profile_document_revisions WHERE id=$2`, unboundRevision, shown.Document.RevisionID)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("could not seed the revision without a certificate role")
				}
				unbound := send(enabled, http.MethodGet, documentPath+"/revisions/"+unboundRevision.String()+"/mobileconfig", "", "")
				if unbound.Code != http.StatusNotFound || unbound.Header().Get("Content-Disposition") != "" {
					t.Errorf("FileVault revision without a certificate role returned HTTP %d, want 404 without an attachment", unbound.Code)
				}
			}
			unavailable := send(disabled, http.MethodGet, downloadPath, "", "")
			if unavailable.Code != http.StatusNotFound || unavailable.Header().Get("Content-Disposition") != "" {
				t.Errorf("disabled FileVault download returned HTTP %d, want 404 without an attachment", unavailable.Code)
			}
			list := send(disabled, http.MethodGet, actualList, "", "")
			if list.Code != http.StatusOK {
				t.Fatalf("disabled list=%d %s", list.Code, list.Body.String())
			}
			var response struct {
				Deliveries []map[string]any `json:"deliveries"`
			}
			if err := json.Unmarshal(list.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if len(response.Deliveries) != 1 {
				t.Fatalf("missing persisted delivery: %s", list.Body.String())
			}
			delivery := response.Deliveries[0]
			if delivery["source"] != "editor_filevault" || delivery["documentId"] != documentID || delivery["layerAssignmentId"] != result.Assignment.LayerAssignmentID {
				t.Fatalf("wrong persisted delivery: %s", list.Body.String())
			}
			if (delivery["profileId"] == nil) != (mode == "exclude") || (delivery["profileUuid"] == nil) != (mode == "exclude") {
				t.Fatalf("wrong exclusion projection: %s", list.Body.String())
			}
			if err := validateLayerResponse(t, document, listPath, "get", "200", list.Body.Bytes()); err != nil {
				t.Errorf("disabled persisted %s response violates published schema: %v", mode, err)
			}
			if mode == "exclude" {
				for _, field := range []string{"documentId", "layerAssignmentId", "layerRevision"} {
					value := delivery[field]
					delete(delivery, field)
					invalid, err := json.Marshal(response)
					if err != nil {
						t.Fatal(err)
					}
					if err := validateLayerResponse(t, document, listPath, "get", "200", invalid); err == nil {
						t.Errorf("exclude without %s accepted", field)
					}
					delivery[field] = value
				}
				delivery["source"] = "raw_upload"
				invalid, err := json.Marshal(response)
				if err != nil {
					t.Fatal(err)
				}
				if err := validateLayerResponse(t, document, listPath, "get", "200", invalid); err == nil {
					t.Error("non-FileVault null profile accepted")
				}
				delivery["source"] = "editor_filevault"
			}
			blocked := send(disabled, http.MethodPost, "/api/v1/mdm/profile-editors/filevault", string(body), "disabled-filevault-save")
			if blocked.Code != http.StatusNotFound {
				t.Fatalf("disabled save=%d", blocked.Code)
			}
			request := makeRequest(http.MethodGet, actualList, nil)
			request.Header.Del("X-CSRF-Token")
			refusal := httptest.NewRecorder()
			disabled.ServeHTTP(refusal, request)
			if refusal.Code != http.StatusUnauthorized {
				t.Fatalf("list without CSRF=%d", refusal.Code)
			}
		})
	}
	if savedDownloadPath != "" {
		historical := send(enabled, http.MethodGet, savedDownloadPath, "", "")
		if historical.Code != http.StatusOK || !bytes.Equal(historical.Body.Bytes(), savedBytes) {
			t.Errorf("FileVault download after exclusion returned HTTP %d or did not preserve the older revision bytes", historical.Code)
		}
		detailPath := "/api/v1/mdm/profiles/revisions/" + savedProfileID + "/mobileconfig"
		detail := send(enabled, http.MethodGet, detailPath, "", "")
		if detail.Code != http.StatusOK || !bytes.Equal(detail.Body.Bytes(), savedBytes) {
			t.Errorf("FileVault saved attachment from detail: HTTP %d, want the older revision", detail.Code)
		}
		if detailDisabled := send(disabled, http.MethodGet, detailPath, "", ""); detailDisabled.Code != http.StatusNotFound {
			t.Errorf("FileVault detail did not preserve the editor availability boundary: HTTP %d", detailDisabled.Code)
		}

		// The editor created the actual saved bytes and its certificate binding.
		// Seed only an older dispatch receipt; exclude is still the latest save.
		const enrolment = "33333333-3333-4333-8333-333333333333"
		command, delivery := uuid.New(), uuid.New()
		body, err := plist.Marshal(map[string]any{"CommandUUID": command.String(), "Command": map[string]any{"RequestType": "InstallProfile", "Payload": savedBytes}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `WITH stored AS (
 INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES($1,$2,'InstallProfile',$3,now()+interval '1 day') RETURNING id
), queued AS (
 INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts)
 SELECT gen_random_uuid(),$4,id,1,'acknowledged',now(),1 FROM stored RETURNING command_id
)
INSERT INTO mdm_profile_deliveries(id,profile_id,enrolment_id,command_uuid,source)
SELECT $5,$6,$4,$2,'editor_filevault' FROM queued`, command, command.String(), body, enrolment, delivery, savedProfileID); err != nil {
			t.Fatalf("seed FileVault dispatch: %v", err)
		}
		dispatched := send(enabled, http.MethodGet, actualList+"/deliveries/"+delivery.String()+"/mobileconfig", "", "")
		if dispatched.Code != http.StatusOK || !bytes.Equal(dispatched.Body.Bytes(), savedBytes) {
			t.Errorf("FileVault dispatch with its exact escrow certificate: HTTP %d, want byte-identical download", dispatched.Code)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for name := range schemas {
		if len(name) >= len("MDMFileVault") && name[:len("MDMFileVault")] == "MDMFileVault" {
			t.Errorf("disabled optional schema advertised: %s", name)
		}
	}
	fields := schemas["MDMProfileDelivery"].(map[string]any)["properties"].(map[string]any)
	sources := fields["source"].(map[string]any)["enum"].([]any)
	for _, want := range []string{"raw_upload", "editor_pppc", "editor_sysext", "editor_filevault", "layer_compiled"} {
		found := false
		for _, value := range sources {
			found = found || value == want
		}
		if !found {
			t.Errorf("shared schema lost source %s", want)
		}
	}
}

func TestFileVaultDuplicateDraftContainsOnlyEditableSettings(t *testing.T) {
	t.Parallel()
	h, certificateID, makeRouter, send, _ := fileVaultEditorHTTPFixture(t, true)
	router := makeRouter(true)
	const enrolment = "33333333-3333-4333-8333-333333333333"
	const name = "Synthetic FileVault duplicate source"
	const identifier = "app.example.filevault-duplicate"
	const body = `{"enrolmentId":"` + enrolment + `","displayName":"` + name + `","profileIdentifier":"` + identifier + `","payload":{"mode":"enforce","location":"Example help desk","deferForceAtUserLoginMaxBypassAttempts":2,"deferDontAskAtUserLogout":true,"showRecoveryKey":true}}`
	response := send(router, http.MethodPost, "/api/v1/mdm/profile-editors/filevault", body, "filevault-duplicate-source")
	if response.Code != http.StatusAccepted {
		t.Fatalf("FileVault source save status=%d, want 202", response.Code)
	}
	var saved profiles.FileVaultEditorSaveResponse
	if json.Unmarshal(response.Body.Bytes(), &saved) != nil {
		t.Fatal("could not decode the FileVault source save")
	}
	doc, assignment := saved.Document, saved.Assignment
	if assignment.Source != "editor_filevault" || assignment.DocumentID != doc.ID || assignment.ProfileID != doc.ProfileID || doc.EnrolmentID != enrolment || doc.EscrowEpoch != 1 {
		t.Fatal("save did not bind the typed document, profile and assignment to the fixture target and escrow epoch")
	}
	identities := map[string]string{
		"enrolment": doc.EnrolmentID, "layer assignment": assignment.LayerAssignmentID,
		"document": doc.ID, "revision": doc.RevisionID, "profile": doc.ProfileID, "profile payload": doc.ProfileUUID,
		"certificate payload": doc.CertificateUUID, "escrow payload": doc.EscrowUUID, "enable payload": doc.EnableUUID,
		"escrow key row": certificateID.String(),
	}
	for label, id := range identities {
		if parsed, err := uuid.Parse(id); err != nil || parsed == uuid.Nil {
			t.Fatalf("fixture did not populate the %s UUID", label)
		}
	}
	// Give the source a real schedule row without starting a rotation worker.
	tag, err := h.ApplicationPool().Exec(context.Background(), `INSERT INTO mdm_filevault_rotation_schedules(document_id,interval_months,set_by_user_id,set_at)
		SELECT $1,3,user_id,clock_timestamp() FROM access_assignments WHERE role='owner'`, doc.ID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("could not attach the synthetic rotation schedule to the source document")
	}

	draft := send(router, http.MethodGet, "/api/v1/mdm/builder/profile-drafts/"+doc.ProfileID, "", "")
	if draft.Code != http.StatusOK {
		t.Fatalf("profile draft after successful FileVault save status=%d, want 200", draft.Code)
	}
	if draft.Header().Get("Cache-Control") != "no-store" {
		t.Error("FileVault duplicate draft must be no-store")
	}
	for label, id := range identities {
		if strings.Contains(draft.Body.String(), id) {
			t.Errorf("duplicate draft exposed the source %s UUID", label)
		}
	}
	var certificate []byte
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT certificate_der FROM mdm_filevault_escrow_keys WHERE id=$1`, certificateID).Scan(&certificate); err != nil {
		t.Fatal("could not read the synthetic escrow certificate")
	}
	for _, value := range []string{identifier, "Synthetic FileVault escrow", base64.StdEncoding.EncodeToString(certificate)} {
		if strings.Contains(draft.Body.String(), value) {
			t.Error("duplicate draft exposed the source profile identifier or certificate material")
		}
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(draft.Body.Bytes(), &fields) != nil || len(fields) != 3 || string(fields["kind"]) != `"filevault"` || string(fields["name"]) != `"`+name+`"` {
		t.Fatal("duplicate draft must be a closed kind, name and payload object")
	}
	var payload map[string]any
	want := map[string]any{
		"mode": "enforce", "location": "Example help desk", "deferForceAtUserLoginMaxBypassAttempts": float64(2),
		"deferDontAskAtUserLogout": true, "showRecoveryKey": true,
	}
	if json.Unmarshal(fields["payload"], &payload) != nil || !reflect.DeepEqual(payload, want) {
		t.Fatal("duplicate payload must contain exactly the saved editable settings, without source or rotation fields")
	}
}

func TestFileVaultOpenAPIProductionAvailability(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{false, true} {
		for _, poolPresent := range []bool{false, true} {
			for _, editor := range []bool{false, true} {
				t.Run(fmt.Sprintf("escrow=%t/pool=%t/editor=%t", enabled, poolPresent, editor), func(t *testing.T) {
					_, _, _, h := productionSystemExtensionsEditorRouter(t, "owner")
					validator, err := profiles.NewValidator(1 << 20)
					if err != nil {
						t.Fatal(err)
					}
					service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
					if err != nil {
						t.Fatal(err)
					}
					config := &httpapi.MDMProfileRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20, FileVaultEscrowEnabled: enabled}
					if !editor {
						config.Service = fileVaultUploadOnlyService{service}
					}
					if poolPresent {
						config.FileVaultPool = h.ApplicationPool()
					}
					router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "filevault-test", Ready: mdmProfileOpenAPIReadiness{}, MDMProfiles: config})
					if err != nil {
						t.Fatal(err)
					}
					response := httptest.NewRecorder()
					router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
					var doc struct {
						Paths map[string]map[string]json.RawMessage `json:"paths"`
					}
					if err := json.Unmarshal(response.Body.Bytes(), &doc); err != nil {
						t.Fatal(err)
					}
					for _, route := range []struct {
						path, actual, method string
						available            bool
					}{
						{"/api/v1/mdm/profile-editors/filevault/schema", "/api/v1/mdm/profile-editors/filevault/schema", "get", enabled && editor},
						{"/api/v1/mdm/profile-editors/filevault/{documentId}", "/api/v1/mdm/profile-editors/filevault/33333333-3333-4333-8333-333333333333", "get", enabled && editor},
						{"/api/v1/mdm/profile-editors/filevault", "/api/v1/mdm/profile-editors/filevault", "post", enabled && editor},
						{"/api/v1/mdm/filevault/enrolments/{enrolmentId}/anomalies", "/api/v1/mdm/filevault/enrolments/33333333-3333-4333-8333-333333333333/anomalies", "get", enabled && editor},
						{"/api/v1/mdm/filevault/devices/{deviceChannelId}/anomalies/{anomalyAuditId}/resolve", "/api/v1/mdm/filevault/devices/test/anomalies/33333333-3333-4333-8333-333333333333/resolve", "post", enabled && poolPresent},
						{"/api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/rotations", "/api/v1/mdm/filevault/devices/test/recovery-key/rotations", "post", enabled && poolPresent},
						{"/api/v1/mdm/profile-editors/filevault/{documentId}/rotation-schedule", "/api/v1/mdm/profile-editors/filevault/33333333-3333-4333-8333-333333333333/rotation-schedule", "put", enabled && editor},
					} {
						_, advertised := doc.Paths[route.path][route.method]
						res := httptest.NewRecorder()
						router.ServeHTTP(res, httptest.NewRequest(map[string]string{"get": http.MethodGet, "post": http.MethodPost, "put": http.MethodPut}[route.method], route.actual, nil))
						mounted := res.Code != http.StatusNotFound
						if advertised != route.available || mounted != route.available {
							t.Errorf("%s advertised=%t mounted=%t status=%d want=%t", route.path, advertised, mounted, res.Code, route.available)
						}
						if route.available && res.Code >= 200 && res.Code < 300 {
							t.Errorf("unauthenticated route succeeded: %s", route.path)
						}
					}
					var custody int
					if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_filevault_prk_escrow)+(SELECT count(*) FROM mdm_profile_documents)+(SELECT count(*) FROM audit_events)`).Scan(&custody); err != nil || custody != 0 {
						t.Fatalf("unauthorized custody effects=%d err=%v", custody, err)
					}
				})
			}
		}
	}
}
