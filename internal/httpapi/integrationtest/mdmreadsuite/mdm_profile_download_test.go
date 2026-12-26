package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestStoredMDMProfileDownloadHTTP(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := productionSystemExtensionsEditorRouter(t, "auditor")
	pool := h.ApplicationPool()
	const enrolment = "33333333-3333-4333-8333-333333333333"
	const profileType = "com.apple.TCC.configuration-profile-policy"
	const compiledIdentifier = "com.brewmdm.layer.pppc"
	// Preserve non-canonical whitespace and a different final newline to catch
	// parsing and reserialisation. Nothing is sent to a device in this fixture.
	withDoctype := strings.Replace(layerHTTPProfile, "?><plist", "?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist", 1)
	raw := []byte(strings.ReplaceAll(strings.ReplaceAll(withDoctype, "com.example.layer-http", compiledIdentifier), "HTTP profile", "Fixture Privacy") + "\n\n")
	mismatched := append(bytes.Clone(raw), '\n')
	unknownField := []byte(strings.Replace(string(raw), "<key>Identifier</key>", "<key>UnexpectedSetting</key><string>Synthetic marker</string><key>Identifier</key>", 1))
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), query, args...); err != nil {
			t.Fatal("could not seed profile delivery fixture")
		}
	}
	seed := func(position int, source, identifier, name, requestType, payloadType string, sent bool, stored, commandPayload []byte, recordedDigest ...[sha256.Size]byte) (uuid.UUID, uuid.UUID) {
		t.Helper()
		profile, delivery, command := uuid.New(), uuid.New(), uuid.New()
		commandUUID := uuid.NewString()
		digest := sha256.Sum256(stored)
		if len(recordedDigest) != 0 {
			digest = recordedDigest[0]
		}
		body, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": requestType, "Payload": commandPayload}})
		if err != nil {
			t.Fatal("could not encode command fixture")
		}
		exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES ($1,$2,$3,$4,$5,$6,ARRAY[$7::text],$8)`, profile, identifier, uuid.New(), name, stored, digest[:], payloadType, source)
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '1 day')`, command, commandUUID, requestType, body)
		exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) VALUES ($1,$2,$3,$4,CASE WHEN $5::boolean THEN 'acknowledged' ELSE 'queued' END,CASE WHEN $5 THEN clock_timestamp() END,CASE WHEN $5 THEN 1 ELSE 0 END)`, uuid.New(), enrolment, command, position, sent)
		exec(`INSERT INTO mdm_profile_deliveries(id,profile_id,enrolment_id,command_uuid,source) VALUES ($1,$2,$3,$4,CASE WHEN $5 IN ('raw_upload','editor_filevault') THEN $5 ELSE 'layer_compiled' END)`, delivery, profile, enrolment, commandUUID, source)
		return profile, delivery
	}
	profile, sent := seed(1, "layer_compiled", compiledIdentifier, "../機密:/ 設定\r\n", "InstallProfile", profileType, true, raw, raw)
	_, queued := seed(2, "layer_compiled", compiledIdentifier, "Queued", "InstallProfile", profileType, false, raw, raw)
	_, declarative := seed(3, "layer_compiled", compiledIdentifier, "Declarative", "DeclarativeManagement", profileType, true, raw, raw)
	_, different := seed(4, "layer_compiled", compiledIdentifier, "Different", "InstallProfile", profileType, true, raw, mismatched)
	_, missing := seed(17, "layer_compiled", compiledIdentifier, "Missing", "InstallProfile", profileType, true, raw, []byte{})
	unknownOrigin := []byte(strings.ReplaceAll(string(raw), compiledIdentifier, "com.example.raw"))
	upload, uploadDelivery := seed(5, "raw_upload", "com.example.raw", "Uploaded", "InstallProfile", profileType, true, unknownOrigin, unknownOrigin)
	// A credential-named key at any depth refuses the upload, by key name.
	withSecret := []byte(strings.Replace(string(unknownOrigin), "<key>Identifier</key>", "<key>SharedSecret</key><string>Synthetic marker</string><key>Identifier</key>", 1))
	secretProfile, secretUpload := seed(8, "raw_upload", "com.example.raw", "Uploaded secret", "InstallProfile", profileType, true, withSecret, withSecret)
	// The stored command can contain the original template even after the
	// queue expanded it for the device. It is not historical byte evidence.
	template := []byte(strings.Replace(string(unknownOrigin), "Fixture Privacy", "Fixture {{serial_number}}", 1))
	_, templated := seed(18, "raw_upload", "com.example.raw", "Template", "InstallProfile", profileType, true, template, template)
	envelopeSecret := []byte(strings.Replace(string(unknownOrigin), "<key>PayloadContent</key>", "<key>SharedSecret</key><string>Synthetic marker</string><key>PayloadContent</key>", 1))
	_, secretEnvelope := seed(19, "raw_upload", "com.example.raw", "Envelope secret", "InstallProfile", profileType, true, envelopeSecret, envelopeSecret)

	// The uploaded attachment must not include bytes the settings reader never
	// sees. Use the same inert source and matching command for every refusal.
	opaque := func(payload string) []byte {
		return []byte(strings.Replace(string(unknownOrigin), "<key>Identifier</key>", payload+"<key>Identifier</key>", 1))
	}
	inline := opaque("<key>Nested</key><dict><key>PayloadType</key><string>com.apple.declarations</string><key>Declarations</key><array><string>" +
		base64.StdEncoding.EncodeToString([]byte(`{"Payload":{"Password":"Synthetic marker"}}`)) + "</string></array></dict>")
	type unavailableProfile struct{ profile, delivery uuid.UUID }
	var unavailable []unavailableProfile
	for i, body := range [][]byte{
		append(bytes.Clone(unknownOrigin), []byte("<!-- Synthetic marker -->\n")...),
		opaque("<key>Blob</key><data>" + base64.StdEncoding.EncodeToString([]byte("Synthetic marker")) + "</data>"),
		inline,
		opaque("<key>Nested</key><dict><key>PayloadType</key><string>com.apple.mdm</string></dict>"),
	} {
		stored, delivery := seed(20+i, "raw_upload", "com.example.raw", "Fixture unavailable", "InstallProfile", profileType, true, body, body)
		unavailable = append(unavailable, unavailableProfile{stored, delivery})
	}
	corrupt, corruptDelivery := seed(24, "raw_upload", "com.example.raw", "Fixture corrupt", "InstallProfile", profileType, true, unknownOrigin, unknownOrigin, sha256.Sum256(mismatched))
	unavailable = append(unavailable, unavailableProfile{corrupt, corruptDelivery})
	_, unknown := seed(6, "layer_compiled", compiledIdentifier, "Unknown", "InstallProfile", profileType, true, unknownField, unknownField)
	acmeRaw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.acme",
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Fixture ACME",
		"PayloadContent": []map[string]any{{
			"PayloadType": "com.apple.security.acme", "PayloadVersion": 1, "PayloadIdentifier": "com.example.acme.payload",
			"PayloadUUID": uuid.NewString(), "ClientIdentifier": "synthetic-code", "DirectoryURL": "https://acme.example.test/dir",
		}},
	})
	if err != nil {
		t.Fatal("could not encode ACME fixture")
	}
	_, acmeUpload := seed(9, "raw_upload", "com.example.acme", "Uploaded ACME", "InstallProfile", "com.apple.security.acme", true, acmeRaw, acmeRaw)
	const extensionType = "com.apple.system-extension-policy"
	const extensionID = "com.example.extension-policy"
	extensionRaw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": extensionID,
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Fixture extension policy",
		"PayloadContent": []map[string]any{{
			"PayloadType": extensionType, "PayloadVersion": 1, "PayloadIdentifier": extensionID + ".payload",
			"PayloadUUID": uuid.NewString(), "AllowedTeamIdentifiers": []string{"TEAMFIXTURE"},
		}},
	})
	if err != nil {
		t.Fatal("could not encode system extensions fixture")
	}
	extension, extensionDelivery := seed(7, "editor_sysext", extensionID, "Fixture extension policy", "InstallProfile", extensionType, true, extensionRaw, extensionRaw)
	// FileVault editor saves and compiled layer profiles other than privacy are
	// served on the same credential-key rule as uploads.
	const vaultType = "com.apple.MCX.FileVault2"
	vaultProfile := func(identifier string, extra map[string]any) []byte {
		payload := map[string]any{"PayloadType": vaultType, "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload", "PayloadUUID": uuid.NewString(), "Enable": "On", "Defer": true}
		for key, value := range extra {
			payload[key] = value
		}
		out, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Fixture FileVault", "PayloadContent": []map[string]any{payload}})
		if err != nil {
			t.Fatal("could not encode FileVault fixture")
		}
		return out
	}
	vaultRaw := vaultProfile("com.example.fixture-filevault", nil)
	vaultProfileID, vaultDelivery := seed(13, "editor_filevault", "com.example.fixture-filevault", "Fixture FileVault", "InstallProfile", vaultType, true, vaultRaw, vaultRaw)
	layerVaultRaw := vaultProfile("com.example.fixture-layer-filevault", nil)
	layerVaultProfileID, layerVaultDelivery := seed(14, "layer_compiled", "com.example.fixture-layer-filevault", "Fixture layer FileVault", "InstallProfile", vaultType, true, layerVaultRaw, layerVaultRaw)
	vaultSecret := vaultProfile("com.example.fixture-filevault-secret", map[string]any{"RecoveryPassphrase": "Synthetic marker"})
	_, vaultSecretDelivery := seed(15, "editor_filevault", "com.example.fixture-filevault-secret", "Fixture FileVault secret", "InstallProfile", vaultType, true, vaultSecret, vaultSecret)
	layerSecret := vaultProfile("com.example.fixture-layer-secret", map[string]any{"ClientSecret": "Synthetic marker"})
	_, layerSecretDelivery := seed(16, "layer_compiled", "com.example.fixture-layer-secret", "Fixture layer secret", "InstallProfile", vaultType, true, layerSecret, layerSecret)
	path := func(target string, delivery uuid.UUID) string {
		return "/api/v1/mdm/profiles/enrolments/" + target + "/deliveries/" + delivery.String() + "/mobileconfig"
	}
	get := func(target string, credentials bool) *httptest.ResponseRecorder {
		var req *http.Request
		if credentials {
			req = ownerLogRequestWithCredentials(http.MethodGet, target, nil, token, csrf)
		} else {
			req = httptest.NewRequest(http.MethodGet, target, nil)
		}
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	response := get(path(enrolment, sent), true)
	if response.Code != http.StatusOK {
		t.Fatalf("sent profile download: HTTP %d, want 200", response.Code)
	}
	if !bytes.Equal(response.Body.Bytes(), raw) {
		t.Fatal("download differs from the stored InstallProfile payload")
	}
	disposition := response.Header().Get("Content-Disposition")
	kind, params, err := mime.ParseMediaType(disposition)
	if err != nil || kind != "attachment" || params["filename"] != "profile-機密-設定.mobileconfig" {
		t.Error("download lost the profile display name")
	}
	if !strings.HasPrefix(disposition, `attachment; filename="profile.mobileconfig"; filename*=`) {
		t.Error("download lacked a safe ASCII fallback filename")
	}
	for header, value := range map[string]string{
		"Content-Type": "application/x-apple-aspen-config", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
	} {
		if response.Header().Get(header) != value {
			t.Errorf("download has incorrect %s", header)
		}
	}
	uploadResponse := get(path(enrolment, uploadDelivery), true)
	if uploadResponse.Code != http.StatusOK || !bytes.Equal(uploadResponse.Body.Bytes(), unknownOrigin) {
		t.Fatal("credential-free upload did not download its exact stored bytes")
	}
	extensionResponse := get(path(enrolment, extensionDelivery), true)
	if extensionResponse.Code != http.StatusOK || !bytes.Equal(extensionResponse.Body.Bytes(), extensionRaw) {
		t.Fatal("system extensions download did not return the exact stored InstallProfile bytes")
	}
	for name, want := range map[uuid.UUID][]byte{vaultDelivery: vaultRaw, layerVaultDelivery: layerVaultRaw} {
		res := get(path(enrolment, name), true)
		if res.Code != http.StatusOK || !bytes.Equal(res.Body.Bytes(), want) {
			t.Fatal("credential-free FileVault profile did not download its exact stored bytes")
		}
	}
	list := get("/api/v1/mdm/profiles/enrolments/"+enrolment, true)
	var projection struct {
		Deliveries []struct {
			ID                uuid.UUID `json:"id"`
			DownloadAvailable bool      `json:"downloadAvailable"`
		} `json:"deliveries"`
	}
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &projection) != nil {
		t.Fatal("could not read fixture delivery list")
	}
	eligible := map[uuid.UUID]bool{}
	for _, delivery := range projection.Deliveries {
		eligible[delivery.ID] = delivery.DownloadAvailable
	}
	for _, id := range []uuid.UUID{sent, extensionDelivery, uploadDelivery, vaultDelivery, layerVaultDelivery} {
		if !eligible[id] {
			t.Error("delivery list hid an eligible exact dispatch")
		}
	}
	for _, record := range unavailable {
		if eligible[record.delivery] {
			t.Error("non-settings content or corrupt bytes advertised for download")
		}
		res := get(path(enrolment, record.delivery), true)
		if res.Code != http.StatusNotFound {
			t.Errorf("delivery with non-settings content or corrupt bytes: HTTP %d, want 404", res.Code)
		}
		if res.Header().Get("Cache-Control") != "no-store" {
			t.Error("delivery refusal must not be cached")
		}
		if res.Header().Get("Content-Disposition") != "" {
			t.Error("delivery refusal included an attachment disposition")
		}
		// Mounted HTTP errors carry standard metadata. Accept only the generic
		// not-found envelope, so no profile data or reason for refusal can escape.
		var failure map[string]any
		requestID := res.Header().Get("X-Request-ID")
		if res.Header().Get("Content-Type") != "application/json" ||
			json.Unmarshal(res.Body.Bytes(), &failure) != nil || len(failure) != 4 ||
			failure["error"] != "not-found" || failure["cause"] != "The requested resource was not found." ||
			failure["retryable"] != false || requestID == "" || failure["requestId"] != requestID {
			t.Error("delivery refusal did not contain only the generic not-found error envelope")
		}
	}
	for name, id := range map[string]uuid.UUID{
		"queued": queued, "declarative": declarative, "missing command bytes": missing, "different command bytes": different,
		"unrecognised field": unknown, "delivery-time template": templated, "envelope secret": secretEnvelope,
		"upload secret": secretUpload, "FileVault secret": vaultSecretDelivery, "compiled layer secret": layerSecretDelivery,
	} {
		if eligible[id] {
			t.Errorf("delivery list advertised unavailable bytes: %s", name)
		}
	}
	for _, tc := range []struct {
		name, target string
		credentials  bool
		status       int
	}{
		{"session required", path(enrolment, sent), false, 401},
		{"other enrolment", path(uuid.NewString(), sent), true, 404},
		{"not sent", path(enrolment, queued), true, 404},
		{"not InstallProfile", path(enrolment, declarative), true, 404},
		{"missing payload", path(enrolment, missing), true, 404},
		{"not exact", path(enrolment, different), true, 404},
		{"template expanded at dispatch", path(enrolment, templated), true, 404},
		{"secret in envelope", path(enrolment, secretEnvelope), true, 404},
		{"upload with a credential key", path(enrolment, secretUpload), true, 404},
		{"upload with an ACME issuance code", path(enrolment, acmeUpload), true, 404},
		{"FileVault with a credential key", path(enrolment, vaultSecretDelivery), true, 404},
		{"compiled layer with a credential key", path(enrolment, layerSecretDelivery), true, 404},
		{"unrecognised field", path(enrolment, unknown), true, 404},
		{"query refused", path(enrolment, sent) + "?variant=other", true, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := get(tc.target, tc.credentials)
			if res.Code != tc.status || res.Header().Get("Content-Disposition") != "" || strings.Contains(res.Body.String(), "Synthetic marker") || bytes.Contains(res.Body.Bytes(), raw) {
				t.Errorf("download refusal: HTTP %d, want %d without attachment or profile values", res.Code, tc.status)
			}
		})
	}
	digest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token)
	var count, distinct int
	var attributed, exact bool
	err = pool.QueryRow(t.Context(), `SELECT count(*), count(DISTINCT e.subject_id),
		coalesce(bool_and(e.actor_user_id = s.user_id AND e.actor_device_id IS NULL),false),
		coalesce(bool_and(e.event_type='mdm.profile.downloaded' AND d.delivery_id IS NOT NULL AND e.data = jsonb_build_object('schemaVersion',1,'source','delivery','signed',false,
			'profileId',e.subject_id,'enrolmentId',$2::uuid,'deliveryId',d.delivery_id,'sessionId',s.id)),false)
	FROM audit_events e CROSS JOIN sessions s
	LEFT JOIN unnest($3::uuid[], $4::uuid[]) d(profile_id,delivery_id) ON d.profile_id=e.subject_id
	WHERE s.token_digest=$1 AND e.event_type IN ('mdm.profile.downloaded','export.downloaded')`,
		digest[:], enrolment, []uuid.UUID{profile, extension, upload, vaultProfileID, layerVaultProfileID},
		[]uuid.UUID{sent, extensionDelivery, uploadDelivery, vaultDelivery, layerVaultDelivery}).Scan(&count, &distinct, &attributed, &exact)
	if err != nil || count != 5 || distinct != 5 || !attributed || !exact {
		t.Errorf("expected one attributed download per revision with only delivery metadata, got %d rows: %v", count, err)
	}

	t.Run("admin access follows the exact dispatch and current scope", func(t *testing.T) {
		changeRole := func(role string) {
			t.Helper()
			if _, err := h.MigrationPool().Exec(t.Context(), `UPDATE access_assignments SET role=$1 WHERE user_id=(SELECT user_id FROM sessions WHERE token_digest=$2)`, role, digest[:]); err != nil {
				t.Fatal("set fixture role")
			}
		}
		changeRole("admin")
		defer changeRole("auditor")
		list := get("/api/v1/mdm/profiles/enrolments/"+enrolment, true)
		projection.Deliveries = nil
		if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &projection) != nil || strings.Contains(list.Body.String(), "Synthetic marker") {
			t.Fatal("expected only delivery metadata for admin")
		}
		available := map[uuid.UUID]bool{}
		for _, d := range projection.Deliveries {
			available[d.ID] = d.DownloadAvailable
		}
		for id, want := range map[uuid.UUID][]byte{
			secretUpload: withSecret, acmeUpload: acmeRaw, secretEnvelope: envelopeSecret,
			vaultSecretDelivery: vaultSecret, layerSecretDelivery: layerSecret, unknown: unknownField,
		} {
			res := get(path(enrolment, id), true)
			if !available[id] || res.Code != http.StatusOK || !bytes.Equal(res.Body.Bytes(), want) || res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("Content-Disposition") == "" {
				t.Errorf("admin dispatch %s: listed %t, HTTP %d, want exact no-store attachment", id, available[id], res.Code)
			}
		}
		refuse := func(target string) {
			t.Helper()
			res := get(target, true)
			if res.Code != http.StatusNotFound || res.Header().Get("Content-Disposition") != "" || strings.Contains(res.Body.String(), "Synthetic marker") {
				t.Errorf("admin refusal: HTTP %d, want 404 without attachment", res.Code)
			}
		}
		for _, id := range []uuid.UUID{queued, declarative, missing, different, templated, corruptDelivery} {
			if available[id] {
				t.Error("admin list advertised unverified dispatch")
			}
			refuse(path(enrolment, id))
		}
		refuse(path(uuid.NewString(), secretUpload))
		refuse("/api/v1/mdm/profiles/revisions/" + secretProfile.String() + "/mobileconfig")
		owner := uuid.New()
		exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
		// Use a grant that can reveal the same secret with and without a group limit.
		role := uuid.New()
		exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
			VALUES($1,'Delivery reader',1,$2,now(),$2,now())`, role, owner)
		exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read'),($1,'operations.read'),($1,'device-secrets.reveal')`, role)
		exec(`UPDATE access_assignments SET role='custom',custom_role_id=$1 WHERE user_id=(SELECT user_id FROM sessions WHERE token_digest=$2)`, role, digest[:])
		defer exec(`UPDATE access_assignments SET role='admin',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL WHERE custom_role_id=$1`, role)
		exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$1,set_at=clock_timestamp() WHERE custom_role_id=$2`, owner, role)
		refuse(path(enrolment, secretUpload))
		if err := pool.QueryRow(t.Context(), `SELECT count(*),bool_and(e.actor_user_id=s.user_id AND e.data=jsonb_build_object('schemaVersion',1,'source','delivery','signed',false,
			'profileId',$2::uuid,'enrolmentId',$3::uuid,'deliveryId',$4::uuid,'sessionId',s.id))
			FROM audit_events e CROSS JOIN sessions s WHERE s.token_digest=$1 AND e.subject_id=$2 AND e.event_type='mdm.profile.downloaded'`,
			digest[:], secretProfile, enrolment, secretUpload).Scan(&count, &exact); err != nil || count != 1 || !exact {
			t.Error("expected one attributed admin download with metadata only")
		}
		exec(`UPDATE access_assignments SET limited=false,set_by_user_id=NULL,set_at=NULL WHERE custom_role_id=$1`, role)
		if res := get(path(enrolment, secretUpload), true); res.Code != http.StatusOK || !bytes.Equal(res.Body.Bytes(), withSecret) {
			t.Fatalf("fleet-wide custom reader download = %d, want exact attachment", res.Code)
		}
	})

	t.Run("agent access follows each credential's device secrets grant", func(t *testing.T) {
		validator, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		service, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
		if err != nil {
			t.Fatal(err)
		}
		owner := uuid.New()
		exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
		testdb.EnsureIdentity(t.Context(), t, pool, owner)
		for _, full := range []bool{true, false} {
			credential, use := uuid.New(), uuid.New()
			scopes := []string{"agent:operations"}
			if full {
				scopes = append(scopes, "agent:device-secrets")
			}
			keyDigest := sha256.Sum256(credential[:])
			exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'profile download fixture',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, credential, keyDigest[:], owner)
			exec(`INSERT INTO api_token_scopes(token_id,scope) SELECT $1,unnest($2::text[])`, credential, scopes)
			// The use event records the route scope. Extra grants belong to the credential.
			exec(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'profile-download',clock_timestamp())`, use, owner, credential)
			actor := auth.Session{UserID: owner.String(), AgentGrant: &auth.AgentGrant{TokenID: credential, UseID: use, Capability: authz.OperationsRead}}
			download, err := service.DownloadDelivery(t.Context(), actor, enrolment, secretUpload.String())
			if !full {
				if !errors.Is(err, profiles.ErrNotFound) || len(download.Bytes) != 0 {
					t.Error("operations-only credential inherited device secrets access")
				}
				continue
			}
			if err != nil || !bytes.Equal(download.Bytes, withSecret) {
				t.Error("full agent did not receive exact dispatch")
			}
			if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile.downloaded' AND actor_user_id=$1 AND subject_id=$2 AND data=jsonb_build_object(
				'schemaVersion',1,'source','delivery','signed',false,'profileId',$2::uuid,'enrolmentId',$3::uuid,'deliveryId',$4::uuid,'agentCredentialId',$5::uuid,'agentUseId',$6::uuid)`,
				owner, secretProfile, enrolment, secretUpload, credential, use).Scan(&count); err != nil || count != 1 {
				t.Error("expected one attributed agent download with metadata only")
			}
		}
	})

	t.Run("configuration detail attachment", func(t *testing.T) {
		saved := func(id uuid.UUID) string { return "/api/v1/mdm/profiles/revisions/" + id.String() + "/mobileconfig" }
		target := saved(upload)
		res := get(target, true)
		if res.Code != http.StatusOK || !bytes.Equal(res.Body.Bytes(), unknownOrigin) ||
			res.Header().Get("Content-Disposition") != `attachment; filename="profile-Uploaded.mobileconfig"` ||
			res.Header().Get("Content-Type") != "application/x-apple-aspen-config" || res.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("saved attachment: HTTP %d, want exact stored authoring bytes and no-store attachment", res.Code)
		}
		checkRefusal := func(target string, authenticated bool, want int) {
			t.Helper()
			refused := get(target, authenticated)
			if refused.Code != want || refused.Header().Get("Content-Disposition") != "" || bytes.Contains(refused.Body.Bytes(), unknownOrigin) || strings.Contains(refused.Body.String(), "Synthetic marker") {
				t.Errorf("saved attachment refusal: HTTP %d, want %d without bytes", refused.Code, want)
			}
		}
		checkRefusal(target, false, http.StatusUnauthorized)
		checkRefusal(target+"?variant=signed", true, http.StatusBadRequest)
		checkRefusal(saved(secretProfile), true, http.StatusNotFound)
		for _, record := range unavailable {
			checkRefusal(saved(record.profile), true, http.StatusNotFound)
		}
		checkRefusal(saved(uuid.New()), true, http.StatusNotFound)

		// Break only the download audit insert; the route must not send an
		// attachment if it cannot commit the matching audit event.
		migrate := func(query string, args ...any) {
			t.Helper()
			if _, err := h.MigrationPool().Exec(t.Context(), query, args...); err != nil {
				t.Fatalf("set up download control: %v", err)
			}
		}
		migrate(`ALTER TABLE audit_events ADD CONSTRAINT fixture_refuse_download_audit CHECK (event_type <> 'mdm.profile.downloaded') NOT VALID`)
		checkRefusal(target, true, http.StatusServiceUnavailable)
		migrate(`ALTER TABLE audit_events DROP CONSTRAINT fixture_refuse_download_audit`)

		// Keep the same authenticated session and fleet-read authority but
		// remove the permission that reads operational profile settings.
		role := uuid.New()
		migrate(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
SELECT $1,'Profile metadata reader',1,user_id,now(),user_id,now() FROM sessions WHERE token_digest=$2`, role, digest[:])
		migrate(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read')`, role)
		migrate(`UPDATE access_assignments SET role='custom',custom_role_id=$1 WHERE user_id=(SELECT user_id FROM sessions WHERE token_digest=$2)`, role, digest[:])
		checkRefusal(target, true, http.StatusForbidden)
		checkRefusal(path(enrolment, sent), true, http.StatusForbidden)

		if err := pool.QueryRow(t.Context(), `SELECT count(*),coalesce(bool_and(e.actor_user_id=s.user_id AND e.actor_device_id IS NULL
AND e.subject_id=$2 AND e.data=jsonb_build_object('schemaVersion',1,'profileId',$2::uuid,'source','profile','signed',false,'sessionId',s.id)),false)
FROM audit_events e CROSS JOIN sessions s WHERE s.token_digest=$1 AND e.event_type='mdm.profile.downloaded' AND e.data->>'source'='profile'`,
			digest[:], upload).Scan(&count, &exact); err != nil || count != 1 || !exact {
			t.Errorf("want one exact attributed authoring audit and no refusal audits, got %d: %v", count, err)
		}
	})
}

func TestRawMDMProfileDeliveryReusingEditorRevisionIsNotDownloadable(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := productionSystemExtensionsEditorRouter(t, "admin")
	pool := h.ApplicationPool()
	ctx := t.Context()
	const editorEnrolment = "33333333-3333-4333-8333-333333333333"
	const rawEnrolment = "44444444-4444-4444-8444-444444444444"
	const marker = "com.example.fixture-download-app"
	if _, err := pool.Exec(ctx, `WITH device AS (
  INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version)
  VALUES('raw-http-device','macos','Mac','macOS','15.0') RETURNING device_channel_id
), enrolment AS (
  INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
  SELECT $1,device_channel_id,device_channel_id,'device','com.apple.mgmt.test','magic','aa',true,1 FROM device RETURNING id
)
INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) SELECT id,8191 FROM enrolment`, rawEnrolment); err != nil {
		t.Fatalf("seed second synthetic enrolment: %v", err)
	}
	request := func(method, path, body, key string) *httptest.ResponseRecorder {
		var payload *bytes.Buffer
		if method == http.MethodPost {
			payload = bytes.NewBufferString(body)
		}
		req := ownerLogRequestWithCredentials(method, path, payload, token, csrf)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", ownerEnrollmentTestOrigin)
			req.Header.Set("Idempotency-Key", key)
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	type deliveryProjection struct {
		ID                uuid.UUID       `json:"id"`
		ProfileID         uuid.UUID       `json:"profileId"`
		Source            string          `json:"source"`
		DownloadAvailable json.RawMessage `json:"downloadAvailable"`
	}
	editor := request(http.MethodPost, "/api/v1/mdm/profile-editors/pppc", `{"enrolmentId":"`+editorEnrolment+`","displayName":"Fixture privacy","profileIdentifier":"com.example.fixture-privacy","payload":{"Services":{"AddressBook":[{"Identifier":"`+marker+`","IdentifierType":"bundleID","CodeRequirement":"identifier `+marker+`","Authorization":"Allow"}]}}}`, "download-editor-fixture")
	var saved struct{ Assignment deliveryProjection }
	if editor.Code != http.StatusAccepted || json.Unmarshal(editor.Body.Bytes(), &saved) != nil || saved.Assignment.ID == uuid.Nil || saved.Assignment.ProfileID == uuid.Nil || saved.Assignment.Source != "editor_pppc" {
		t.Fatalf("could not save typed editor delivery: HTTP %d", editor.Code)
	}
	var raw []byte
	if err := pool.QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1 AND source='editor_pppc'`, saved.Assignment.ProfileID).Scan(&raw); err != nil || !bytes.Contains(raw, []byte(marker)) {
		t.Fatal("could not read the editor's exact stored profile bytes")
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	// A different target lets the normal upload writer reuse the byte-identical
	// profile row without taking over the editor's assignment.
	upload := request(http.MethodPost, "/api/v1/mdm/profiles", `{"enrolmentId":"`+rawEnrolment+`","profile":"`+encoded+`"}`, "download-raw-fixture")
	var uploaded deliveryProjection
	if upload.Code != http.StatusAccepted || json.Unmarshal(upload.Body.Bytes(), &uploaded) != nil || uploaded.ID == uuid.Nil || uploaded.ID == saved.Assignment.ID || uploaded.ProfileID != saved.Assignment.ProfileID || uploaded.Source != "raw_upload" {
		t.Fatalf("raw upload did not create a separate delivery reusing the editor profile: HTTP %d", upload.Code)
	}
	const listPath = "/api/v1/mdm/profiles/enrolments/"
	var assignment uuid.UUID
	var revision int64
	if err := pool.QueryRow(ctx, `SELECT o.assignment_id,o.generation FROM mdm_profile_command_ownership o JOIN mdm_profile_deliveries d ON d.command_uuid=o.command_uuid WHERE d.id=$1 AND o.profile_id=d.profile_id`, uploaded.ID).Scan(&assignment, &revision); err != nil {
		t.Fatalf("missing upload queue ownership: %v", err)
	}
	assignmentPath := func(enrolment string, generation int64) string {
		return listPath + enrolment + "/assignments/" + assignment.String() + "/revisions/" + strconv.FormatInt(generation, 10) + "/profiles/" + uploaded.ProfileID.String() + "/mobileconfig"
	}
	target := assignmentPath(rawEnrolment, revision)
	refuseAssignment := func(path string) {
		t.Helper()
		res := request(http.MethodGet, path, "", "")
		if res.Code != http.StatusNotFound || res.Header().Get("Content-Disposition") != "" || bytes.Contains(res.Body.Bytes(), raw) {
			t.Errorf("expected unavailable assignment without attachment, got HTTP %d", res.Code)
		}
	}
	refuseAssignment(target)
	// Only dispatch timing is simulated. Both delivery rows and their matching
	// InstallProfile commands were written by the mounted authoring routes.
	updated, err := pool.Exec(ctx, `UPDATE mdm_enrolment_queue q SET state='acknowledged',sent_at=clock_timestamp(),attempts=1
FROM mdm_commands c JOIN mdm_profile_deliveries d ON d.command_uuid=c.command_uuid
WHERE q.command_id=c.id AND q.enrolment_id=d.enrolment_id AND q.state='queued' AND c.request_type='InstallProfile'
AND d.profile_id=$1 AND ((d.id=$2 AND d.source='editor_pppc') OR (d.id=$3 AND d.source='raw_upload'))`, saved.Assignment.ProfileID, saved.Assignment.ID, uploaded.ID)
	if err != nil || updated.RowsAffected() != 2 {
		t.Fatalf("could not mark both stored InstallProfile commands sent: %v", err)
	}
	downloadPath := func(enrolment string, delivery uuid.UUID) string {
		return listPath + enrolment + "/deliveries/" + delivery.String() + "/mobileconfig"
	}
	positive := request(http.MethodGet, downloadPath(editorEnrolment, saved.Assignment.ID), "", "")
	if positive.Code != http.StatusOK || !bytes.Equal(positive.Body.Bytes(), raw) || positive.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("matched editor download did not return its exact no-store content: HTTP %d", positive.Code)
	}

	list := request(http.MethodGet, listPath+rawEnrolment, "", "")
	refused := request(http.MethodGet, downloadPath(rawEnrolment, uploaded.ID), "", "")
	var projection struct{ Deliveries []deliveryProjection }
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &projection) != nil || len(projection.Deliveries) != 1 || projection.Deliveries[0].ID != uploaded.ID || projection.Deliveries[0].ProfileID != saved.Assignment.ProfileID || projection.Deliveries[0].Source != "raw_upload" {
		t.Errorf("raw delivery metadata did not remain visible: HTTP %d", list.Code)
	} else if projection.Deliveries[0].DownloadAvailable != nil {
		t.Error("raw delivery reusing an editor revision advertised download availability")
	}
	var failure struct{ Error string }
	if refused.Code != http.StatusNotFound || json.Unmarshal(refused.Body.Bytes(), &failure) != nil || failure.Error != "not-found" || refused.Header().Get("Content-Disposition") != "" || refused.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("raw delivery download: HTTP %d, want no-store 404 without attachment", refused.Code)
	}
	for _, response := range []*httptest.ResponseRecorder{list, refused} {
		if strings.Contains(response.Body.String(), marker) || strings.Contains(response.Body.String(), encoded) || bytes.Contains(response.Body.Bytes(), raw) {
			t.Error("raw delivery response leaked profile content")
		}
	}
	// The refused download must not append a second download event for the shared
	// profile. The existing download test pins attribution and value-free data.
	var exports int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile.downloaded'`).Scan(&exports); err != nil || exports != 1 {
		t.Errorf("expected only the matched editor download audit, got %d: %v", exports, err)
	}

	t.Run("sent assignment is independently verifiable", func(t *testing.T) {
		var history struct {
			AssignmentDownloads []struct {
				AssignmentID, ProfileID uuid.UUID
				Revision                int64
				DisplayName             string
			}
		}
		if json.Unmarshal(list.Body.Bytes(), &history) != nil || len(history.AssignmentDownloads) != 1 {
			t.Fatal("expected exactly one assignment download for the sent raw upload")
		}
		entry := history.AssignmentDownloads[0]
		if entry.AssignmentID != assignment || entry.Revision != revision || entry.ProfileID != uploaded.ProfileID || entry.DisplayName != "Fixture privacy" {
			t.Fatal("assignment metadata does not match the dispatch")
		}
		if editorList := request(http.MethodGet, listPath+editorEnrolment, "", ""); editorList.Code != http.StatusOK || strings.Contains(editorList.Body.String(), "assignmentDownloads") {
			t.Error("expected the editor delivery alone without a duplicate assignment action")
		}
		refuseAssignment(assignmentPath(editorEnrolment, revision))
		refuseAssignment(assignmentPath(rawEnrolment, revision+1))
		file := request(http.MethodGet, target, "", "")
		if file.Code != http.StatusOK || !bytes.Equal(file.Body.Bytes(), raw) || file.Header().Get("Cache-Control") != "no-store" || file.Header().Get("Content-Type") != "application/x-apple-aspen-config" || file.Header().Get("Content-Disposition") != `attachment; filename="profile-Fixture-privacy.mobileconfig"` {
			t.Fatalf("expected exact sent assignment attachment, got HTTP %d", file.Code)
		}
		digest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token)
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events e JOIN sessions s ON s.user_id=e.actor_user_id
WHERE s.token_digest=$1 AND e.event_type='mdm.profile.downloaded' AND e.subject_id=$2 AND e.data=jsonb_build_object(
'schemaVersion',1,'profileId',$2::uuid,'source','assignment_revision','signed',false,'sessionId',s.id,'assignmentId',$3::uuid,'revision',$4::bigint)`, digest[:], uploaded.ProfileID, assignment, revision).Scan(&exports); err != nil || exports != 1 {
			t.Error("expected one attributed assignment audit with metadata only")
		}
	})

	t.Run("library action uses the stored authoring revision", func(t *testing.T) {
		library := request(http.MethodGet, "/api/v1/mdm/builder/library", "", "")
		var result struct {
			Items []struct {
				Kind, EditorKind string
				RevisionID       uuid.UUID
			}
		}
		if library.Code != http.StatusOK || json.Unmarshal(library.Body.Bytes(), &result) != nil {
			t.Fatalf("read configuration library: HTTP %d", library.Code)
		}
		for _, item := range result.Items {
			if item.Kind != "profile" || item.EditorKind != "pppc" || item.RevisionID != saved.Assignment.ProfileID {
				continue
			}
			file := request(http.MethodGet, "/api/v1/mdm/profiles/revisions/"+item.RevisionID.String()+"/mobileconfig", "", "")
			if file.Code != http.StatusOK || !bytes.Equal(file.Body.Bytes(), raw) ||
				file.Header().Get("Content-Type") != "application/x-apple-aspen-config" ||
				file.Header().Get("Content-Disposition") != `attachment; filename="profile-Fixture-privacy.mobileconfig"` ||
				file.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("download privacy profile from the configuration library: HTTP %d, want the exact authoring bytes as an attachment", file.Code)
			}
			return
		}
		t.Fatal("the configuration library did not expose the saved editor revision")
	})
	t.Run("assignment access requires current authority and intact command", func(t *testing.T) {
		digest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token)
		for _, role := range []string{"auditor", "admin"} {
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role=$1 WHERE user_id=(SELECT user_id FROM sessions WHERE token_digest=$2)`, role, digest[:]); err != nil {
				t.Fatal(err)
			}
			if role == "auditor" {
				refuseAssignment(target)
			}
		}
		if tag, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_commands SET raw_payload=$1 WHERE command_uuid=(SELECT command_uuid FROM mdm_profile_deliveries WHERE id=$2)`, []byte("<plist/>"), uploaded.ID); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("replace command: %v", err)
		}
		refuseAssignment(target)
	})
}
