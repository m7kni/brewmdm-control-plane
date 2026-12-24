package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/scriptwork"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestServingManagedScriptReadiness(t *testing.T) {
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool, migration := h.ApplicationPool(), h.MigrationPool()
	if err := appschema.BindPublicOrigin(ctx, migration, firstOwnerOrigin); err != nil {
		t.Fatal(err)
	}
	idp := newFixtureIdentityProvider(t)
	console := startFirstOwnerConsole(ctx, t, h, idp, servingEnvironment(idp.server.URL))
	process := servingOriginFixtureConfig(t, migration, splitDeviceOrigin)
	wrapping := sha256.Sum256([]byte("serving script work"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, wrapping[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(pool, keys, audit.NewPostgresAppender())
	routes := httpapi.RouterConfig{
		ReleaseVersion: "fixture", Ready: readyStub{}, BrowserSessions: auth.NewStore(pool, audit.NewPostgresAppender()),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AgentManagedScripts: &httpapi.AgentManagedScriptRoutesConfig{
			Authority: httpapi.NewAgentSessionAuthorizer(pool), Service: managedscript.NewIngress(pool),
		},
		AgentScriptWork: &httpapi.AgentScriptWorkRoutesConfig{
			Authority: httpapi.NewAgentSessionAuthorizer(pool), Root: policyService, Service: scriptwork.NewService(pool, policyService),
		},
	}
	server, bound, err := bindAndAssembleServingServer(ctx, process, pool, routes, console.waveFour.oidcOnlyServices, servingPortalSources{}, nil)
	if err != nil || bound != splitDeviceOrigin {
		t.Fatalf("assemble device-bound server: %v, origin %q", err, bound)
	}
	// The device origin serves all four routes, and the console origin answers as it
	// does for the agent's other session routes. Only the policy key, which is
	// public, needs no session, and there is none before the first policy.
	for _, route := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/agent/v1/policy/root", http.StatusServiceUnavailable}, {http.MethodGet, "/agent/v1/scripts/work", http.StatusUnauthorized},
		{http.MethodPost, "/agent/v1/scripts/runs", http.StatusUnauthorized}, {http.MethodPut, "/agent/v1/scripts/status", http.StatusUnauthorized},
	} {
		for _, origin := range []string{bound, firstOwnerOrigin} {
			body := io.Reader(http.NoBody)
			if route.method != http.MethodGet {
				body = bytes.NewReader([]byte("{}"))
			}
			request := httptest.NewRequestWithContext(ctx, route.method, origin+route.path, body)
			if route.method != http.MethodGet {
				request.Header.Set("Content-Type", "application/json")
			}
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if response.Code != route.want {
				t.Fatalf("%s %s%s = %d, want %d", route.method, origin, route.path, response.Code, route.want)
			}
		}
	}
	var instance uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	device, key, challenge, session := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seed := func(sql string, args ...any) {
		t.Helper()
		if tag, err := pool.Exec(ctx, sql, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("seed synthetic Mac: %v, rows %d", err, tag.RowsAffected())
		}
	}
	seed(`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES ($1,'Script readiness Mac','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, device, uuid.New())
	seed(`INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at)
		VALUES ($1,$2,1,$3,'active',clock_timestamp())`, key, device, bytes.Repeat([]byte{4}, 65))
	seed(`INSERT INTO device_enrollment_claims
		(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,
		 endpoint_update_variant,device_identity_custody,status,created_at,expires_at)
		SELECT gen_random_uuid(),device_id,id,sha256(uuid_send(id)),sha256(uuid_send(device_id)),public_key,sha256(public_key),
		 'Script readiness Mac','test','system-keychain-root-helper/v1','approved',clock_timestamp(),clock_timestamp()+interval '1 hour'
		FROM device_keys WHERE id=$1`, key)
	seed(`INSERT INTO managed_script_readiness (device_id,instance_id) VALUES ($1,$2)`, device, instance)
	seed(`INSERT INTO device_authentication_challenges
		(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
		VALUES ($1,$2,$3,sha256(uuid_send($1)),sha256(uuid_send($3)),'device-session','consumed',
		 clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`, challenge, device, key)
	material := sha256.Sum256(session[:])
	digest := sha256.Sum256(material[:])
	seed(`INSERT INTO device_sessions
		(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES ($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`,
		session, device, key, challenge, digest[:])

	generation := uuid.NewString()
	post := func(fields map[string]string, want string) map[string]string {
		t.Helper()
		fields["instanceId"], fields["deviceId"], fields["bindingGeneration"] = instance.String(), device.String(), generation
		body, err := json.Marshal(map[string]map[string]string{"scriptReadiness": fields})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, bound+"/agent/v1/scripts/results", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(material[:]))
		if fields["operation"] == "acknowledge" {
			other := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+"/agent/v1/scripts/results", bytes.NewReader(body))
			other.Header = req.Header.Clone()
			denied := httptest.NewRecorder()
			server.Handler.ServeHTTP(denied, other)
			if denied.Code != http.StatusNotFound || denied.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("console host acknowledgement status = %d, want 404 with no-store", denied.Code)
			}
			// The original device-host request must still consume this exact fence.
		}
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, req)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s status = %d, want 200 with no-store", fields["operation"], response.Code)
		}
		var result map[string]map[string]string
		if json.Unmarshal(response.Body.Bytes(), &result) != nil || result["scriptReadiness"]["state"] != want {
			t.Fatalf("%s did not return %s", fields["operation"], want)
		}
		return result["scriptReadiness"]
	}
	pending := post(map[string]string{"operation": "inspect"}, "pending")
	publication := uuid.NewString()
	post(map[string]string{"operation": "acknowledge", "inspectionId": pending["inspectionId"], "publicationId": publication}, "eligible")
	if post(map[string]string{"operation": "inspect"}, "eligible")["publicationId"] != publication {
		t.Fatal("a fresh inspection did not recover the committed publication")
	}

	// Once there is a key, anyone can read its public half. The address is the one
	// Macs are bound to, whichever origin answers, because a runner keeps the key
	// only if that is the address it was given.
	signing, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := signing.PublicKey().Bytes()
	fingerprint := sha256.Sum256(publicKey)
	seed(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		VALUES (1,$1,$2,$3,1,$4,$5,$6,'active',clock_timestamp())`, instance, publicKey, fingerprint[:], make([]byte, 12), make([]byte, 32), make([]byte, 16))
	seed(`UPDATE policy_state SET active_signing_epoch=1 WHERE singleton`)
	for _, origin := range []string{bound, firstOwnerOrigin} {
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, httptest.NewRequestWithContext(ctx, http.MethodGet, origin+"/agent/v1/policy/root", http.NoBody))
		root, err := protocol.DecodePolicyRootV1(response.Body.Bytes())
		if response.Code != http.StatusOK || err != nil {
			t.Fatalf("policy root at %s = %d, %v", origin, response.Code, err)
		}
		if root.InstanceID != instance.String() || root.Origin != bound || root.SigningKeyEpoch != 1 || root.PublicKey != base64.RawURLEncoding.EncodeToString(publicKey) {
			t.Fatalf("policy root at %s = %+v", origin, root)
		}
	}
}
