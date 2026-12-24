package endpoint_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func readInteractiveSelection(t *testing.T, f *preauthorizedEnrollmentFixture, claim string, secret []byte, body string, deviceOrigin bool, want int) []byte {
	t.Helper()
	config, err := httpapi.NewAgentRoutesConfig(f.harness.ApplicationPool(), audit.NewPostgresAppender(), testEnrollmentPolicyRecorder(), "https://control.example.test")
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	const device = "https://device.example.test"
	gated, err := httpapi.ComposeDeviceHostGate(router, device, device)
	if err != nil {
		t.Fatal(err)
	}
	origin := config.PublicOrigin
	if deviceOrigin {
		origin = device
	}
	req := httptest.NewRequest(http.MethodPost, origin+"/agent/v1/enrollment/reader-selection", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("BrewMDM-Claim-Id", claim)
	req.Header.Set("Authorization", "BrewMDM-Claim "+base64.RawURLEncoding.EncodeToString(secret))
	resp := httptest.NewRecorder()
	gated.ServeHTTP(resp, req)
	if resp.Code != want {
		t.Fatalf("interactive reader selection: got %d, want %d", resp.Code, want)
	}
	if resp.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable selection response")
	}
	if want == http.StatusNoContent && resp.Body.Len() != 0 {
		t.Fatal("ordinary selection returned a body")
	}
	return resp.Body.Bytes()
}

func TestInteractiveReaderSelectionHTTP(t *testing.T) {
	t.Parallel()
	f := newPreauthorizedEnrollmentFixture(t)
	ctx := t.Context()
	pool := f.harness.ApplicationPool()
	claim := uuid.NewString()
	secret := bytes.Repeat([]byte{0x37}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	digest := sha256.Sum256(secret)
	if _, err := pool.Exec(ctx, `INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,endpoint_update_variant,device_identity_custody,status,key_possession_verified_at,created_at,expires_at)
 VALUES($1,gen_random_uuid(),gen_random_uuid(),$2,sha256(uuid_send($1)),$3,sha256($3::bytea),'Ordinary fixture','test','system-keychain-root-helper/v1','approved',now(),now()-interval '1 minute',now()+interval '1 hour')`, claim, digest[:], bytes.Repeat([]byte{0x04}, 65)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO device_enrollment_approvals(receipt_id,claim_id,owner_user_id,decision,decided_at,idempotency_digest,request_fingerprint) VALUES(gen_random_uuid(),$1,$2,'approved',now(),sha256(uuid_send($1)),sha256('ordinary'::bytea))`, claim, f.session.UserID); err != nil {
		t.Fatal(err)
	}
	readInteractiveSelection(t, f, claim, secret, "{}", false, 204)
	readInteractiveSelection(t, f, claim, secret, "{}", true, 404)
	readInteractiveSelection(t, f, claim, secret, `{"hint":true}`, false, 400)
	readInteractiveSelection(t, f, claim, secret, "null", false, 400)
	readInteractiveSelection(t, f, claim, make([]byte, len(secret)), "{}", false, 401)
	if _, err := pool.Exec(ctx, `UPDATE device_enrollment_claims SET expires_at=now()-interval '1 second' WHERE id=$1`, claim); err != nil {
		t.Fatal(err)
	}
	readInteractiveSelection(t, f, claim, secret, "{}", false, 403)
}
