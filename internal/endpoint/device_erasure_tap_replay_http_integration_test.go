package endpoint_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/tap"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestSharedTapReplayOmitsErasedDevice(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	owner, _ := seedFirstOIDCHTTPActor(t, fixture, "owner")
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		generation, now, err := auth.LockLiveIdentityProviderSessionTx(ctx, tx, owner.userID, owner.sessionID, owner.identityID)
		if err != nil {
			return err
		}
		return auth.RecordIdentityProviderStepUpTx(ctx, tx, owner.userID, owner.sessionID, owner.identityID, generation, now)
	}); err != nil {
		t.Fatalf("record synthetic OIDC step-up: %v", err)
	}

	const name = "Synthetic tap target"
	erasedID, survivorID := uuid.NewString(), uuid.NewString()
	seedTapReplayTargets(t, fixture, owner.userID, erasedID, survivorID, name)
	appender := audit.NewPostgresAppender()
	tapAudit, err := tap.NewPostgresAuditRecorder(appender)
	if err != nil {
		t.Fatal(err)
	}
	taps, err := tap.NewAuthoringService(tap.NewStore(pool, tapAudit, 4), groups.NewService(pool, groups.Limits{}))
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: erasureHTTPReady{}, OIDCSessionAuthority: true,
		BrowserSessions: sessions,
		// Match the live rollup erasure fixture: the router mounts startup-bound
		// sign-in, but these requests use the already-minted OIDC Owner session.
		OIDC: &oidc.HTTPRoutesConfig{
			Sessions: sessions, ExpectedOrigin: erasureHTTPTestOrigin,
			Configuration:  oidc.NewPostgresHTTPConfiguration(pool),
			Authentication: new(oidc.StartupBoundAuthenticationFactory),
		},
		OwnerRetirement: &httpapi.OwnerRetirementRoutesConfig{
			Sessions: sessions, Service: device.NewOwnerRetirementService(pool, appender, command.NewStore(pool, appender), 4),
			ExpectedOrigin: erasureHTTPTestOrigin, MaximumDevices: 4,
		},
		DeviceErasure: &httpapi.DeviceErasureRoutesConfig{
			Sessions: sessions, Service: device.NewErasureService(pool, appender), ExpectedOrigin: erasureHTTPTestOrigin,
		},
		Taps: &httpapi.TapRoutesConfig{
			Sessions: sessions, Reads: ownerread.NewService(pool, 10, 8192), Operations: taps,
			ExpectedOrigin: erasureHTTPTestOrigin, IngressBytes: 4096, MaximumTargets: 4, ResponseBytes: 8192,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, body, key string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", erasureHTTPTestOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		csrf := base64.RawURLEncoding.EncodeToString(owner.csrf)
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(owner.token), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("POST %s: HTTP %d, want %d: %s", path, w.Code, status, w.Body.String())
		}
		return w
	}
	type tapResponse struct {
		ID       string                                    `json:"operationId"`
		Targets  []protocol.OperationTargetSnapshotEntryV1 `json:"targets"`
		Replayed bool                                      `json:"replayed"`
	}
	decode := func(w *httptest.ResponseRecorder) tapResponse {
		t.Helper()
		var result tapResponse
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	const tapPath = "/api/v1/tap-operations"
	const tapKey = "synthetic-shared-tap-erasure"
	body := `{"schemaVersion":1,"tap":{"name":"fixture/tools","gitRemoteURL":"https://git.example.com/fixture/tools.git"},"targetEndpointIds":["` + erasedID + `","` + survivorID + `"]}`
	created := decode(post(tapPath, body, tapKey, http.StatusCreated))
	if created.ID == "" || created.Replayed || len(created.Targets) != 2 {
		t.Fatal("the shared tap command was not authored for both devices")
	}
	bindings := make(map[string]protocol.OperationTargetSnapshotEntryV1)
	for _, target := range created.Targets {
		bindings[target.TargetBinding.EndpointID] = target
	}
	erased := bindings[erasedID].TargetBinding
	if erased.DeviceKeyID == "" || erased.DeviceKeyFingerprint == "" || bindings[survivorID].TargetBinding.EndpointID != survivorID {
		t.Fatal("the shared command did not contain both device bindings")
	}
	post("/api/v1/device-retirements", `{"deviceIds":["`+erasedID+`"]}`, "synthetic-tap-target-retirement", http.StatusOK)
	retired := decode(post(tapPath, body, tapKey, http.StatusCreated))
	if retired.ID != created.ID || !retired.Replayed || !reflect.DeepEqual(retired.Targets, created.Targets) {
		t.Fatal("retirement alone changed the shared tap replay")
	}

	readShared := func() (string, string) {
		t.Helper()
		var operation, survivingTarget string
		if err := pool.QueryRow(ctx, `SELECT to_jsonb(o)::text,to_jsonb(t)::text
			FROM tap_operations o JOIN tap_operation_targets t ON t.operation_id=o.id
			WHERE o.id=$1 AND t.endpoint_id=$2`, created.ID, survivorID).Scan(&operation, &survivingTarget); err != nil {
			t.Fatal(err)
		}
		return operation, survivingTarget
	}
	beforeOperation, beforeSurvivor := readShared()
	post("/api/v1/devices/"+erasedID+"/erase", `{"confirmDeviceName":"`+name+`"}`, "", http.StatusOK)
	var erasureCommitted bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_events WHERE event_type='device.erased' AND subject_id=$1)
		AND NOT EXISTS (SELECT 1 FROM tap_operation_targets WHERE operation_id=$2 AND endpoint_id=$1)`, erasedID, created.ID).Scan(&erasureCommitted); err != nil || !erasureCommitted {
		t.Fatalf("erasure did not remove the saved tap target and record the audit fact: %v", err)
	}
	if operation, survivor := readShared(); operation != beforeOperation || survivor != beforeSurvivor {
		t.Fatal("erasure changed the original request evidence or the surviving tap target")
	}

	w := post(tapPath, body, tapKey, http.StatusCreated)
	for _, value := range []string{erasedID, erased.DeviceKeyID, erased.DeviceKeyFingerprint} {
		if bytes.Contains(w.Body.Bytes(), []byte(value)) {
			t.Fatal("shared tap replay disclosed the erased device binding")
		}
	}
	replayed := decode(w)
	if replayed.ID != created.ID || !replayed.Replayed || len(replayed.Targets) != 1 || !reflect.DeepEqual(replayed.Targets[0], bindings[survivorID]) {
		t.Fatal("shared tap replay did not preserve exactly the surviving device binding")
	}
}

func seedTapReplayTargets(t *testing.T, fixture *preauthorizedEnrollmentFixture, ownerID uuid.UUID, target, survivor, name string) {
	t.Helper()
	ctx := t.Context()
	db := fixture.harness.MigrationPool()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`,
		publicKey, fixedDigest(0xc2), make([]byte, 12), make([]byte, 32), make([]byte, 16))
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,1,$2,clock_timestamp(),1,$3,$4)`, uuid.New(), ownerID, []byte("{}"), fixedDigest(0xc3))
	exec(`UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)
	for id, label := range map[string]string{target: name, survivor: "Synthetic tap survivor"} {
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, id, label, ownerID)
		exec(`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
			VALUES($1,$2,1,$3,'active',clock_timestamp())`, uuid.New(), id, []byte(uuid.NewString()))
		exec(`INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
			VALUES($1,1,1,1,clock_timestamp(),$2,$3,$4,$5)`, id, fixedDigest(0xc4), fixedDigest(0xc5), []byte("fixture-transport"), fixedDigest(0xc6))
	}
}
