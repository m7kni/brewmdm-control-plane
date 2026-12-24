package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The device page says whether a Mac can run scripts, from what its runner last
// recorded. A read-only token sees the state and its time, and no detail.
func TestDeviceDetailReadsScriptReadiness(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 50)
	fleet, wrongScope := f.mint("fleet:read"), f.mint("policy:read")
	at := time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC)
	device := seedReadScopeDeviceWithClaim(f.ctx, t, f.h, f.owner.UserID, "Synthetic Mac", "macos", "/opt/homebrew", "consumed", at)
	linux := seedReadScopeDeviceWithClaim(f.ctx, t, f.h, f.owner.UserID, "Synthetic Linux", "linux", "/home/linuxbrew/.linuxbrew", "consumed", at)
	exec := func(sql string, args ...any) {
		t.Helper()
		if result, err := f.h.ApplicationPool().Exec(f.ctx, sql, args...); err != nil || result.RowsAffected() != 1 {
			t.Fatalf("seed runner status: %v, %v", result, err)
		}
	}
	expect := func(what, id, wantBrowser, wantScoped string) {
		t.Helper()
		for view, response := range map[string]*httptest.ResponseRecorder{
			"browser": f.serve(f.browserRequest(http.MethodGet, "/api/v1/devices/"+id, nil)),
			"scoped":  f.get("/api/v1/devices/"+id, fleet),
		} {
			var detail struct {
				ID        string          `json:"id"`
				Readiness json.RawMessage `json:"scriptReadiness"`
			}
			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &detail) != nil || detail.ID != id {
				t.Fatalf("%s detail = %d %s", view, response.Code, response.Body)
			}
			want := wantBrowser
			if view == "scoped" {
				want = wantScoped
			}
			if string(detail.Readiness) != want {
				t.Errorf("%s in the %s view = %s, want %s", what, view, detail.Readiness, want)
			}
		}
	}
	const unable = `{"state":"agent-update-needed","reportedAt":null,"runnerVersion":null,"waitingForRoom":0,"waitingForUser":0,"clockBehind":false,"droppedResults":0,"lastRefusal":null,"signingHold":null}`
	const unableScoped = `{"state":"agent-update-needed","reportedAt":null,"signingHold":null}`
	expect("a Linux device", linux, "null", "null")
	expect("a Mac that never asked", device, unable, unableScoped)
	// Asking for work is not enough: the runner has to report.
	exec(`INSERT INTO script_work_devices(device_id,last_requested_at) VALUES($1,$2)`, device, at)
	expect("a Mac with no runner", device, unable, unableScoped)

	// The server has a policy key, and the runner reports that it holds it.
	publicKey := make([]byte, 65)
	fingerprint := sha256.Sum256(publicKey)
	ready := strings.Replace(runnerStatus, `"trustState":"ready"`, `"trustState":"ready","keyEpoch":1,"keyFingerprint":"`+base64.RawURLEncoding.EncodeToString(fingerprint[:])+`","pinned":false`, 1)
	exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1::bytea,sha256($1::bytea),1,$2,$3,$4,'active',now() FROM brewmdm_instance_identity WHERE singleton`, publicKey, make([]byte, 12), make([]byte, 32), make([]byte, 16))
	exec(`UPDATE policy_state SET active_signing_epoch=1 WHERE singleton`)
	exec(`UPDATE script_work_devices SET status=$2::text::jsonb,status_at=$3 WHERE device_id=$1`, device, ready, at)
	expect("a ready Mac", device, `{"state":"ready","reportedAt":"2026-11-01T12:00:00Z","runnerVersion":"0.9.0","waitingForRoom":0,"waitingForUser":0,"clockBehind":false,"droppedResults":0,"lastRefusal":null,"signingHold":null}`,
		`{"state":"ready","reportedAt":"2026-11-01T12:00:00Z","signingHold":null}`)

	waiting := func(reason string) string { return `{"entryId":"` + uuid.NewString() + `","reason":"` + reason + `"}` }
	exec(`UPDATE script_work_devices SET status=$2::text::jsonb WHERE device_id=$1`, device,
		`{"schemaVersion":1,"runnerVersion":"0.9.1","trustState":"server-not-trusted","keyEpoch":9,"keyFingerprint":"`+strings.Repeat("A", 43)+`","pinned":true,"issuedAtFloor":5,"waiting":[`+waiting("no-signed-in-user")+","+waiting("clock-behind")+`],"droppedResults":2,"lastRefusal":"expired"}`)
	exec(`INSERT INTO script_work_documents(id,device_id,issued_at,expires_at,signed_at,signing_key_epoch,device_key_sha256,content_digest,payload_digest,left_out,payload,signature)
		VALUES(gen_random_uuid(),$1,$2::timestamptz,$2::timestamptz+interval '1 day',$2::timestamptz,1,sha256('key'),sha256('content'),sha256('payload'),ARRAY[gen_random_uuid(),gen_random_uuid(),gen_random_uuid()],'payload','signature')`, device, at)
	expect("a Mac with waiting scripts", device, `{"state":"server-not-trusted","reportedAt":"2026-11-01T12:00:00Z","runnerVersion":"0.9.1","waitingForRoom":3,"waitingForUser":1,"clockBehind":true,"droppedResults":2,"lastRefusal":"expired","signingHold":"key-unknown"}`,
		`{"state":"server-not-trusted","reportedAt":"2026-11-01T12:00:00Z","signingHold":"key-unknown"}`)

	for view, list := range map[string]*httptest.ResponseRecorder{
		"browser": f.serve(f.browserRequest(http.MethodGet, "/api/v1/devices", nil)),
		"scoped":  f.get("/api/v1/devices", fleet),
	} {
		if list.Code != http.StatusOK || strings.Contains(list.Body.String(), "scriptReadiness") {
			t.Fatalf("%s fleet list status %d; readiness must be detail only", view, list.Code)
		}
	}
	for _, check := range []struct {
		request *http.Request
		status  int
	}{
		{bearerRequest(http.MethodGet, "/api/v1/devices/"+device, wrongScope), http.StatusForbidden},
		{f.browserRequest(http.MethodGet, "/api/v1/devices/"+device+"?cursor=unexpected", nil), http.StatusBadRequest},
	} {
		response := f.serve(check.request)
		if response.Code != check.status || strings.Contains(response.Body.String(), "scriptReadiness") {
			t.Fatalf("refused detail status %d; readiness must not bypass route admission", response.Code)
		}
	}
}
