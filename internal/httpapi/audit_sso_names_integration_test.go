package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAuditSSOActorNamesMountedPostgres(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startQ1SchemaHarness(t)
	pool := h.ApplicationPool()
	reader, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	token, csrf := bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)
	td, cd := profileRemovalHTTPDigest("brewmdm.session-token/v1", token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE sessions SET token_digest=$2, csrf_digest=$3 WHERE id=$1`, reader.ID, td[:], cd[:])

	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x71}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}

	const email = "audit-fixture@example.test"
	const eventType = "user.authenticated"
	type actorFixture struct {
		user, identity, event string
	}
	seed := func(stored *string, claims string) actorFixture {
		t.Helper()
		actor := actorFixture{user: uuid.NewString(), event: uuid.NewString()}
		exec(`INSERT INTO users(id,state,display_name,display_name_source,display_name_updated_at)
VALUES($1,'active',$2,CASE WHEN $2::text IS NOT NULL THEN 'scim' END,
       CASE WHEN $2::text IS NOT NULL THEN clock_timestamp() END)`, actor.user, stored)
		actor.identity = testdb.EnsureIdentity(ctx, t, pool, actor.user).String()
		if claims != "" {
			binding := brewcrypto.OIDCDisplayContext{UserID: actor.user, IdentityID: actor.identity}
			if err := pool.QueryRow(ctx, `SELECT connection_id::text, issuer, subject FROM oidc_identities WHERE id=$1`, actor.identity).
				Scan(&binding.ConnectionID, &binding.Issuer, &binding.Subject); err != nil {
				t.Fatal(err)
			}
			if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
				sealed, err := factory.SealOIDCDisplayInTx(ctx, tx, binding, []byte(claims))
				if err != nil {
					return err
				}
				_, err = tx.Exec(ctx, `INSERT INTO oidc_display_snapshots(oidc_identity_id,user_id,nonce,ciphertext,tag) VALUES($1,$2,$3,$4,$5)`, actor.identity, actor.user, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		exec(`INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$3,clock_timestamp(),'{}')`, actor.event, eventType, actor.user)
		return actor
	}
	const signInName = "Fixture Sign-In Person"
	person := seed(nil, `{"name":"`+signInName+`","email":"`+email+`","emailVerified":true}`)
	storedName := "Fixture Directory Person"
	mixed := seed(&storedName, `{"name":"Fixture Old Alias","email":null,"emailVerified":null}`)
	missing := seed(nil, "")
	nameless := seed(nil, `{"name":null,"email":"`+email+`","emailVerified":true}`)
	removed := seed(nil, `{"name":"Fixture Removed Person"}`)
	exec(`UPDATE users SET state='disabled', disabled_at=clock_timestamp(), removed_at=clock_timestamp() WHERE id=$1`, removed.user)

	auditService, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	// The comparator runs this fixture before the new projection is wired.
	if configure, ok := any(auditService).(interface {
		SetSSOProfileCustody(*brewcrypto.TxCipherFactory) error
	}); ok {
		if err := configure.SetSSOProfileCustody(factory); err != nil {
			t.Fatal(err)
		}
	}
	sessions, err := NewReportBrowserSessions(auth.NewStore(pool), pool)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: auditService, ExpectedOrigin: ownerOperationTestOrigin}); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, status int) []byte {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, ownerOperationRequest(method, path, body, token, csrf).WithContext(ctx))
		if response.Code != status {
			t.Fatalf("%s %s: HTTP %d, want %d", method, path, response.Code, status)
		}
		if status < 300 && response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("protected Audit response is cacheable")
		}
		data := response.Body.Bytes()
		if bytes.Contains(data, []byte(email)) {
			t.Fatal("Audit response included a sign-in email")
		}
		return data
	}
	const timelinePath = "/api/v1/audit-events/timeline"
	const peoplePath = "/api/v1/audit-events/people"
	timeline := func(query url.Values) auditexport.TimelinePage {
		t.Helper()
		var page auditexport.TimelinePage
		if err := json.Unmarshal(request(http.MethodGet, timelinePath+"?"+query.Encode(), "", http.StatusOK), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	people := func(search string) []auditexport.PersonOption {
		t.Helper()
		var page struct{ Items []auditexport.PersonOption }
		query := url.Values{"q": {search}}
		if err := json.Unmarshal(request(http.MethodGet, peoplePath+"?"+query.Encode(), "", http.StatusOK), &page); err != nil {
			t.Fatal(err)
		}
		return page.Items
	}
	assertName := func(actor actorFixture, got auditexport.TimelineEvent, want string) {
		t.Helper()
		if got.ActorUserName != want || got.ActorUserID == nil || *got.ActorUserID != actor.user {
			t.Errorf("unexpected actor display: name present = %t, matched expected name = %t, matched actor = %t", got.ActorUserName != "", got.ActorUserName == want, got.ActorUserID != nil && *got.ActorUserID == actor.user)
		}
	}
	page := timeline(url.Values{"eventNames": {eventType}})
	events := make(map[string]auditexport.TimelineEvent)
	for _, event := range page.Items {
		events[event.ID] = event
	}
	assertName(person, events[person.event], signInName)
	assertName(mixed, events[mixed.event], storedName)
	assertName(missing, events[missing.event], "")
	assertName(nameless, events[nameless.event], "")
	assertName(removed, events[removed.event], "")
	if t.Failed() {
		t.FailNow()
	}

	match := people("sIgN-iN pErS")
	if len(match) != 1 || match[0] != (auditexport.PersonOption{ID: person.user, Name: signInName}) {
		t.Fatal("partial, case-insensitive sign-in name search did not find the actor")
	}
	filtered := timeline(url.Values{"eventNames": {eventType}, "actor": {match[0].ID}})
	if len(filtered.Items) != 1 || filtered.Items[0].ID != person.event {
		t.Fatal("selected actor did not filter the event timeline")
	}
	for _, name := range []string{"Old Alias", "Removed Person", "@example.test"} {
		if len(people(name)) != 0 {
			t.Fatal("people search matched an alias, removed identity or email")
		}
	}
	if exact := people(person.user); len(exact) != 1 || exact[0].Name != signInName {
		t.Fatal("exact actor ID was not labelled with the sign-in name")
	}

	export, err := json.Marshal(map[string]any{
		"format": "json",
		"scope": auditexport.Scope{
			EventTypes: []string{eventType}, ActorID: person.user, WindowToken: filtered.WindowToken,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	artifact := request(http.MethodPost, "/api/v1/audit-events/export", string(export), http.StatusCreated)
	if !bytes.Contains(artifact, []byte(person.event)) || bytes.Contains(artifact, []byte(signInName)) {
		t.Fatal("audit export did not return the event without its browser-only sign-in name")
	}
	var retained bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE strpos(data::text,$1)>0) OR EXISTS(SELECT 1 FROM users WHERE display_name=$1)`, signInName).Scan(&retained); err != nil || retained {
		t.Fatal("the database contains a new plain-text copy of the sign-in name")
	}

	exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, reader.UserID)
	exact := timeline(url.Values{"eventId": {person.event}})
	if len(exact.Items) != 1 {
		t.Fatal("Auditor did not receive the event by ID")
	}
	assertName(person, exact.Items[0], signInName)
	if len(people("Sign-In Pers")) != 1 {
		t.Fatal("Auditor did not receive the matching actor")
	}
	if _, err := h.AdminPool().Exec(ctx, `DELETE FROM oidc_identities WHERE id=$1`, person.identity); err != nil {
		t.Fatal(err)
	}
	exact = timeline(url.Values{"eventId": {person.event}})
	if len(exact.Items) != 1 {
		t.Fatal("event disappeared when the identity was deleted")
	}
	assertName(person, exact.Items[0], "")
	if len(people("Sign-In Pers")) != 0 {
		t.Fatal("people search retained a deleted identity's name")
	}

	exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, reader.UserID)
	for _, path := range []string{timelinePath + "?eventId=" + person.event, peoplePath + "?q=Fixture"} {
		if data := request(http.MethodGet, path, "", http.StatusUnauthorized); strings.Contains(string(data), person.event) {
			t.Fatal("unauthorised browser received the event")
		}
	}
}
