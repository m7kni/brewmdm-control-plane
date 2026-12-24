package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestManagedScriptReadinessMountedPostgresPublicationLifecycle(t *testing.T) {
	t.Parallel()
	f := newMountedReadinessPostgresFixture(t)
	inspect := map[string]string{"operation": "inspect"}
	pendingFence := f.expect(t, inspect, map[string]string{"state": "pending"}, true)

	publication := uuid.NewString()
	ack := map[string]string{"operation": "acknowledge", "inspectionId": pendingFence, "publicationId": publication}
	eligible := map[string]string{"state": "eligible", "publicationId": publication}
	f.expect(t, ack, eligible, false)
	first := f.read(t)
	if first.publication != publication || first.acknowledgedAt == nil || first.refusedAt != nil || first.reason != "" || first.hasFence {
		t.Fatal("first acknowledgement did not commit the publication and consume its inspection")
	}

	// An identical acknowledgement is not a second success. The consumed
	// fence yields the masked conflict and leaves the committed row unchanged.
	assertReadinessMaskedFailure(t, f.handler, f.request(t, ack), http.StatusConflict, "invalid-state")
	if f.read(t).snapshot != first.snapshot {
		t.Fatal("duplicate acknowledgement changed the readiness row")
	}

	eligibleFence := f.expect(t, inspect, eligible, true)
	if eligibleFence == pendingFence {
		t.Fatal("eligible inspection did not issue a new fence")
	}
	terminal := map[string]string{"state": "refused", "reason": "history-invalid"}
	f.expect(t, map[string]string{
		"operation": "acknowledge", "inspectionId": eligibleFence, "publicationId": uuid.NewString(),
	}, terminal, false)
	refused := f.read(t)
	if refused.publication != publication || refused.acknowledgedAt == nil || !refused.acknowledgedAt.Equal(*first.acknowledgedAt) ||
		refused.refusedAt == nil || refused.reason != "history-invalid" || refused.hasFence {
		t.Fatal("publication mismatch did not retain the first publication and commit the terminal refusal")
	}
	f.expect(t, inspect, terminal, false)
	f.expect(t, map[string]string{"operation": "refuse", "reason": "history-missing"}, terminal, false)
	if f.read(t).snapshot != refused.snapshot {
		t.Fatal("a later inspection or refusal rewrote the terminal row")
	}

	// End the idle window between requests, with no in-flight request or
	// authority override. The ordinary expired session must no longer inspect.
	if tag, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE device_sessions
		SET idle_expires_at = clock_timestamp() WHERE id = $1`, f.session); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("end synthetic session idle window: %v", err)
	}
	assertReadinessMaskedFailure(t, f.handler, f.request(t, inspect), http.StatusUnauthorized, "unauthorized")
	if f.read(t).snapshot != refused.snapshot {
		t.Fatal("the ended session changed the terminal row")
	}
}

type mountedReadinessPostgresFixture struct {
	h                            *testdb.Harness
	handler                      http.Handler
	instance, device, generation uuid.UUID
	session                      uuid.UUID
	bearer                       string
}

func newMountedReadinessPostgresFixture(t *testing.T) mountedReadinessPostgresFixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load readiness fixture schema: %v", err)
	}
	f := mountedReadinessPostgresFixture{
		h: testdb.StartWithSchema(t, source), device: uuid.New(), generation: uuid.New(), session: uuid.New(),
	}
	ctx := t.Context()
	if err := f.h.MigrationPool().QueryRow(ctx, `UPDATE brewmdm_instance_identity SET agent_origin=$1
		WHERE singleton RETURNING instance_id`, readinessOrigin).Scan(&f.instance); err != nil {
		t.Fatalf("bind synthetic instance origin: %v", err)
	}
	pool := f.h.ApplicationPool()
	seed := func(label, sql string, args ...any) {
		t.Helper()
		if tag, err := pool.Exec(ctx, sql, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("seed %s: expected one row, got %d: %v", label, tag.RowsAffected(), err)
		}
	}
	key, challenge := uuid.New(), uuid.New()
	seed("endpoint", `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES ($1,'Readiness fixture Mac','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, f.device, uuid.New())
	seed("device key", `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at)
		VALUES ($1,$2,1,$3,'active',clock_timestamp())`, key, f.device, bytes.Repeat([]byte{0x04}, 65))
	seed("approved claim", `INSERT INTO device_enrollment_claims
		(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,
		 endpoint_update_variant,device_identity_custody,status,created_at,expires_at)
		SELECT gen_random_uuid(),device_id,id,sha256(uuid_send(id)),sha256(uuid_send(device_id)),public_key,sha256(public_key),
		 'Readiness fixture Mac','test','system-keychain-root-helper/v1','approved',clock_timestamp(),clock_timestamp()+interval '1 hour'
		FROM device_keys WHERE id=$1`, key)
	seed("pending readiness row", `INSERT INTO managed_script_readiness (device_id,instance_id) VALUES ($1,$2)`, f.device, f.instance)
	seed("consumed device challenge", `INSERT INTO device_authentication_challenges
		(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
		VALUES ($1,$2,$3,sha256(uuid_send($1)),sha256(uuid_send($3)),'device-session','consumed',
		 clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`, challenge, f.device, key)
	material := sha256.Sum256([]byte("synthetic readiness HTTP session " + f.session.String()))
	digest := sha256.Sum256(material[:])
	f.bearer = base64.RawURLEncoding.EncodeToString(material[:])
	seed("active device session", `INSERT INTO device_sessions
		(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES ($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`,
		f.session, f.device, key, challenge, digest[:])
	ingress := managedscript.NewIngress(pool)
	f.handler = mountScriptReadinessFixture(t, ingress, ingress, NewAgentSessionAuthorizer(pool))
	return f
}

func (f mountedReadinessPostgresFixture) wire(fields map[string]string) map[string]string {
	wire := maps.Clone(fields)
	wire["instanceId"], wire["deviceId"], wire["bindingGeneration"] = f.instance.String(), f.device.String(), f.generation.String()
	return wire
}

func (f mountedReadinessPostgresFixture) request(t *testing.T, fields map[string]string) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]map[string]string{"scriptReadiness": f.wire(fields)})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, readinessOrigin+agentManagedScriptResultsPath, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+f.bearer)
	return request
}

func (f mountedReadinessPostgresFixture) expect(t *testing.T, fields, want map[string]string, expectFence bool) string {
	t.Helper()
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, f.request(t, fields))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s status = %d, want 200 with no-store", fields["operation"], response.Code)
	}
	var payload map[string]map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal("expected a closed readiness response")
	}
	got, expected := payload["scriptReadiness"], f.wire(want)
	fence := got["inspectionId"]
	if expectFence {
		if id, err := uuid.Parse(fence); err != nil || id == uuid.Nil || id.String() != fence {
			t.Fatal("expected a canonical nonzero inspection ID")
		}
		expected["inspectionId"] = fence
	}
	if len(payload) != 1 || !maps.Equal(got, expected) {
		t.Fatalf("%s did not return the closed %s disposition", fields["operation"], want["state"])
	}
	return fence
}

type mountedReadinessRow struct {
	publication, reason, snapshot string
	acknowledgedAt, refusedAt     *time.Time
	hasFence                      bool
}

func (f mountedReadinessPostgresFixture) read(t *testing.T) mountedReadinessRow {
	t.Helper()
	var row mountedReadinessRow
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT COALESCE(publication_id::text,''), COALESCE(reason,''),
		to_jsonb(r)::text, first_acknowledged_at, refused_at, inspection_digest IS NOT NULL
		FROM managed_script_readiness AS r WHERE device_id=$1 AND instance_id=$2`, f.device, f.instance).
		Scan(&row.publication, &row.reason, &row.snapshot, &row.acknowledgedAt, &row.refusedAt, &row.hasFence); err != nil {
		t.Fatalf("read committed readiness row: %v", err)
	}
	return row
}
