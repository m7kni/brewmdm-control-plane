package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/micromdm/plist"
)

func fileVaultServingEnvironment(issuer, environment string) map[string]string {
	values := servingEnvironment(issuer)
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = environment
	values["BREWMDM_MDM_ENABLED"] = "true"
	values["BREWMDM_MDM_TOPIC"] = "com.apple.mgmt.example"
	values["BREWMDM_MDM_PUSH_SECRET_REFERENCE"] = "secret://push/example"
	values["BREWMDM_MDM_PUSH_SECRET_VERSION"] = "1"
	values["BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE"] = "secret://scep/example"
	values["BREWMDM_MDM_SCEP_CA_SECRET_VERSION"] = "1"
	values["BREWMDM_MDM_ASSET_ORIGIN"] = "https://assets.example.test"
	return values
}

// Use serving configuration and the OIDC router, not a hand-set escrow flag.
// MDM ships the browser reveal and scoped approval route without reviving
// the retired switch or mounting the old passkey ceremony.
func TestFileVaultRevealRuntimeFollowsProductionConfiguration(t *testing.T) {
	pool, custody := &pgxpool.Pool{}, &brewcrypto.InstanceDEKManager{}
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	const recoveryKey = "/api/v1/mdm/filevault/devices/reveal-runtime/recovery-key/"
	const revealPattern = "/api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal"
	for _, environment := range []string{"production", "test"} {
		for _, retired := range []string{"", "true", "false"} {
			values := fileVaultServingEnvironment("https://identity.example.test", environment)
			if retired != "" {
				values["BREWMDM_MDM_FILEVAULT_ESCROW_ENABLED"] = retired
			}
			process, _, err := loadServingConfiguration(environmentLookup(values))
			if err != nil || process.MDM == nil {
				t.Fatalf("%s configuration with retired switch %q = %v, MDM %t", environment, retired, err, process.MDM != nil)
			}
			routes, err := newOIDCFileVaultRevealRuntime(process, pool, custody)
			if err != nil || routes == nil {
				t.Fatalf("%s reveal runtime with retired switch %q = %v, %v; want mounted", environment, retired, routes, err)
			}
			if routes, err := newOIDCFileVaultRevealRuntime(process, pool, nil); routes != nil || err == nil {
				t.Fatal("managed reveal must refuse startup without custody")
			}
			router, err := httpapi.NewRouter(httpapi.RouterConfig{
				ReleaseVersion: process.ReleaseVersion, Ready: readyStub{}, OIDCSessionAuthority: true, MDMFileVaultReveal: routes,
				APITokens: &httpapi.APITokenRoutesConfig{Sessions: auth.NewStore(pool), Service: tokens, ExpectedOrigin: process.PublicOrigin},
			})
			if err != nil {
				t.Fatal(err)
			}
			for leaf, want := range map[string]int{"reveal": http.StatusUnauthorized, "reveal-challenge": http.StatusNotFound} {
				request := httptest.NewRequest(http.MethodPost, process.PublicOrigin+recoveryKey+leaf, strings.NewReader(`{"reasonCode":"device_recovery"}`))
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", process.PublicOrigin)
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "cors")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				if got := response.Code; got != want {
					t.Errorf("%s sessionless %s with retired switch %q = %d, want %d", environment, leaf, retired, got, want)
				}
			}
			spec := httptest.NewRecorder()
			router.ServeHTTP(spec, httptest.NewRequest(http.MethodGet, process.PublicOrigin+"/api/v1/openapi.json", nil))
			var document struct {
				Paths map[string]json.RawMessage `json:"paths"`
				Agent map[string]string          `json:"x-agent-credential-operations"`
			}
			if spec.Code != http.StatusOK || json.Unmarshal(spec.Body.Bytes(), &document) != nil || document.Paths[revealPattern] == nil || document.Paths[revealPattern+"-challenge"] != nil {
				t.Fatal("OpenAPI must describe the reason-only reveal without a legacy challenge")
			}
			const approvalPattern = "/api/v1/mdm/enrolments/{enrolmentId}/filevault/reveal-approval"
			if document.Agent["POST "+revealPattern] != "device-secrets.reveal" || document.Paths[approvalPattern] == nil || document.Agent["POST "+approvalPattern] != "" {
				t.Fatalf("%s: expected scoped reveal and browser-only approval", environment)
			}
			request := httptest.NewRequest(http.MethodPost, process.PublicOrigin+recoveryKey+"reveal", strings.NewReader(`{"reasonCode":"device_recovery"}`))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Basic synthetic-placeholder")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Errorf("%s invalid presentation = %d, want 401 before custody", environment, response.Code)
			}
			process.MDM = nil
			if routes, err := newOIDCFileVaultRevealRuntime(process, nil, nil); routes != nil || err != nil {
				t.Fatal("bootstrap-only host must not mount FileVault reveal")
			}
		}
	}
}

func TestProductionFileVaultRevealUsesSameSessionProviderConfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, h, idp, fileVaultServingEnvironment(idp.server.URL, "production"))
	owner := console.signIn(oidcOnlySubject)
	const (
		channel = "SYNTHETIC-FILEVAULT-CURRENT"
		marker  = "synthetic disclosure marker, not a recovery key"
		body    = `{"reasonCode":"device_recovery"}`
	)
	exec := func(query string, parameters ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, parameters...); err != nil {
			t.Fatalf("prepare synthetic custody: %v", err)
		}
	}
	enrolment, generation, command, recipient, escrow := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.1',$2)`, channel, generation)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, enrolment, channel)
	payload, err := plist.Marshal(map[string]any{"CommandUUID": command.String(), "Command": map[string]any{"RequestType": "SecurityInfo"}})
	if err != nil {
		t.Fatal(err)
	}
	// Seed custody, not ingress. An inert marker cannot be used to unlock a Mac.
	sealed, err := console.waveFour.mdmCustody.SealMDMFileVaultPRK(ctx, escrow.String(), channel, 1, []byte(marker))
	if err != nil {
		t.Fatal("seal synthetic disclosure marker")
	}
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 day')`, command, command.String(), payload)
	exec(`INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',$2,$3,1,1,$4,$5,$6)`, recipient, []byte{1}, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 12), []byte{4}, bytes.Repeat([]byte{5}, 16))
	exec(`INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state,source_authentication_generation) VALUES($1,$2,$3,1,'security_info',$4,$5,$6,1,1,$7,$8,$9,'current',$10)`, escrow, channel, enrolment, command, recipient, bytes.Repeat([]byte{6}, 32), sealed.Nonce, sealed.Ciphertext, sealed.Tag, generation)
	exec(`INSERT INTO mdm_filevault_status(device_channel_id,enrolment_id,state,current_escrow_id) VALUES($1,$2,'escrowed_verified',$3)`, channel, enrolment, escrow)

	locator := func(account consoleAccount) string {
		t.Helper()
		response := console.browserRequest(account, http.MethodGet, "/api/v1/mdm/enrolments/"+enrolment.String(), "")
		var detail struct {
			FileVaultReveal struct {
				DeviceChannelID string `json:"deviceChannelId"`
			} `json:"fileVaultReveal"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &detail) != nil || strings.Contains(response.Body.String(), marker) {
			t.Fatalf("enrolment detail = %d; want a value-free 200", response.Code)
		}
		return detail.FileVaultReveal.DeviceChannelID
	}
	device := locator(owner)
	if device != channel {
		t.Fatal("production enrolment detail did not offer its channel locator")
	}
	path := "/api/v1/mdm/filevault/devices/" + device + "/recovery-key/reveal"
	refuse := func(account consoleAccount, code string) {
		t.Helper()
		response := console.browserRequest(account, http.MethodPost, path, body)
		var failure struct {
			Error string `json:"error"`
		}
		if response.Code != http.StatusForbidden || json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Error != code || strings.Contains(response.Body.String(), marker) {
			t.Fatalf("reveal refusal = %d; want 403 %s and no disclosure", response.Code, code)
		}
	}
	if status := console.call(owner, http.MethodPost, "/api/v1/session/step-up/end", "{}", nil); status != http.StatusOK {
		t.Fatalf("end initial elevation: %d", status)
	}
	refuse(owner, "step-up-required")
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	response := console.browserRequest(owner, http.MethodPost, path, body)
	var opened filevault.RevealedKey
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &opened) != nil || opened.DeviceChannelID != channel || opened.RecoveryKey != marker || opened.PRKGeneration != 1 || opened.PreviousRecoveryKey != nil || opened.PreviousGeneration != nil {
		t.Fatalf("same-session reveal = %d; want uncached current synthetic marker only", response.Code)
	}
	const jit = `{"jitEnabled":true,"expectedRevision":1,"providerAssignmentRestricted":true}`
	if status := console.call(owner, http.MethodPut, "/api/v1/oidc/admission", jit, nil); status != http.StatusOK {
		t.Fatalf("enable JIT for fixture Auditor: %d", status)
	}
	auditor := console.signIn("unassigned-subject")
	if locator(auditor) != "" {
		t.Fatal("an Auditor got a reveal locator")
	}
	refuse(auditor, "forbidden")
	var total, exact int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE subject_id=$1
 AND actor_user_id=(SELECT user_id FROM oidc_identities WHERE subject=$2)
 AND data=jsonb_build_object('schemaVersion',1,'prkGeneration',1,'fallbackGeneration',NULL,'reasonCode','device_recovery'))
 FROM audit_events WHERE event_type='mdm.filevault.prk-revealed'`, filevault.AuditSubject(channel), oidcOnlySubject).Scan(&total, &exact)
	if err != nil || total != 1 || exact != 1 {
		t.Fatal("expected exactly one committed value-free disclosure audit")
	}
}
