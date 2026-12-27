package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A console send through the mounted route, the persisted browser session and
// the real notice service writes its audit fact in the queue transaction, and
// a refused audit insert leaves no message behind (#1575).
func TestCompanionNoticeSendRouteAuditsInTheQueueTransaction(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner); err != nil {
		t.Fatal(err)
	}
	identity := testdb.EnsureIdentity(ctx, t, pool, owner)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, owner, identity, rand.Reader)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clear(minted.Credentials.SessionToken)
		clear(minted.Credentials.CSRFToken)
	})
	mac := uuid.New()
	key, challenge := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(mac.String()))
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
VALUES ($1,'Notice Mac','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, []any{mac, owner}},
		{`INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,'key','active',clock_timestamp())`, []any{key, mac}},
		{`INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
VALUES ($1,$2,$3,'challenge','body','device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge, mac, key}},
		{`INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES (gen_random_uuid(),$1,$2,$3,$4,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{mac, key, challenge, digest[:]}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatal(err)
		}
	}
	service, err := devicemessage.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountCompanionNoticeRoutes(router, CompanionNoticeRoutesConfig{
		PublicOrigin: ownerEnrollmentTestOrigin, AgentOrigin: "https://device.example.test",
		Sessions: auth.NewStore(pool), Sender: service,
		Agent: AgentNoticeRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: &agentNoticeFake{}},
	}); err != nil {
		t.Fatal(err)
	}
	send := func(idempotencyKey string) *httptest.ResponseRecorder {
		t.Helper()
		req := ownerEnrollmentRequest(http.MethodPost, ownerEnrollmentTestOrigin+"/api/v1/device-messages/device/"+mac.String(),
			`{"title":"Maintenance","body":"Synthetic notice for the audit proof."}`, minted.Credentials.SessionToken, minted.Credentials.CSRFToken)
		req.Header.Set("Idempotency-Key", idempotencyKey)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	w := send("notice-audit-route-key")
	if w.Code != http.StatusCreated {
		t.Fatalf("send = %d %s", w.Code, w.Body)
	}
	var sent devicemessage.SendResult
	if err := json.Unmarshal(w.Body.Bytes(), &sent); err != nil {
		t.Fatal(err)
	}
	var events, sameTransaction int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE a.xmin = m.xmin
		AND a.actor_user_id = $2 AND a.actor_device_id IS NULL
		AND a.data = jsonb_build_object('schemaVersion',1,'targetKind','device','targetId',$3::uuid))
		FROM audit_events a JOIN device_messages m ON m.id = a.subject_id
		WHERE a.event_type = 'device-message.sent' AND a.subject_id = $1`, uuid.MustParse(sent.ID), owner, mac).Scan(&events, &sameTransaction); err != nil {
		t.Fatal(err)
	}
	if events != 1 || sameTransaction != 1 {
		t.Fatalf("send %s wrote %d canonical audit events (%d in the queue transaction with the expected facts), want exactly one", sent.ID, events, sameTransaction)
	}

	if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE audit_events ADD CONSTRAINT refuse_route_notice_audit
		CHECK (event_type <> 'device-message.sent') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	if w := send("notice-audit-refused-key"); w.Code < 500 {
		t.Fatalf("send with refused audit = %d %s, want a dependency failure", w.Code, w.Body)
	}
	var messages, recipients, audits int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_messages), (SELECT count(*) FROM device_message_recipients),
		(SELECT count(*) FROM audit_events WHERE event_type = 'device-message.sent')`).Scan(&messages, &recipients, &audits); err != nil {
		t.Fatal(err)
	}
	if messages != 1 || recipients != 1 || audits != 1 {
		t.Fatalf("after refused audit: %d messages, %d recipients, %d send events; want the first send only", messages, recipients, audits)
	}
}
