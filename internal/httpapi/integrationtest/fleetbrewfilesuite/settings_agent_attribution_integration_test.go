package fleetbrewfilesuite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticscontrol"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket/buckettest"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// Log status only: responses to write probes may contain configuration values.
func requireSettingsWriteStatus(t *testing.T, control string, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("%s: got HTTP %d, want %d", control, w.Code, want)
	}
}

func TestSettingsAgentAttributionUserOrigin(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, cfg *httpapi.RouterConfig) {
		sessions, err := httpapi.NewReportBrowserSessions(kit.sessions, kit.pool)
		if err != nil {
			t.Fatal(err)
		}
		cfg.CommandAnalyticsControl = &httpapi.CommandAnalyticsControlRoutesConfig{Sessions: sessions, Service: commandanalyticscontrol.NewService(kit.pool), ExpectedOrigin: agentKitOrigin}
	})
	const path = "/api/v1/command-analytics/user-origin/control"
	const event = "command-analytics.user-origin.control-updated"
	if _, err := kit.pool.Exec(kit.ctx, `UPDATE command_analytics_user_origin_control SET enabled=false WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	requireSettingsWriteStatus(t, "browser enables control", kit.console(http.MethodPut, path, `{"enabled":true}`, ""), http.StatusNoContent)
	device := kit.device()
	for _, seed := range []string{
		`INSERT INTO command_analytics_user_origin_statuses(device_id,status,accepted_at) VALUES($1,'available',clock_timestamp())`,
		`INSERT INTO command_analytics_user_origin_windows(device_id,window_started_at,window_ended_at,truncated,accepted_at) VALUES($1,'2026-08-14T10:00:00Z','2026-08-14T10:05:00Z',false,clock_timestamp())`,
		`INSERT INTO command_analytics_user_origin_counters(device_id,window_started_at,window_ended_at,subcommand,argument_shape,invocation_count,last_run_at) VALUES($1,'2026-08-14T10:00:00Z','2026-08-14T10:05:00Z','install','none',1,'2026-08-14T10:04:00Z')`,
	} {
		if _, err := kit.pool.Exec(kit.ctx, seed, device); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"bearer disables user-origin collection", "bearer repeats disable"} {
		requireSettingsWriteStatus(t, name, kit.bearer(kit.grant.Secret, http.MethodPut, path, `{"enabled":false}`, ""), http.StatusNoContent)
		kit.domainEvent("PUT "+path, event, "")
	}
	requireSettingsWriteStatus(t, "invalid bearer body", kit.bearer(kit.grant.Secret, http.MethodPut, path, `{"enabled":true,"extra":false}`, ""), http.StatusBadRequest)
	requireSettingsWriteStatus(t, "null is not explicit disable", kit.bearer(kit.grant.Secret, http.MethodPut, path, `{"enabled":null}`, ""), http.StatusBadRequest)
	var enabled bool
	var retained int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT enabled,
(SELECT count(*) FROM command_analytics_user_origin_statuses) + (SELECT count(*) FROM command_analytics_user_origin_counters) + (SELECT count(*) FROM command_analytics_user_origin_windows)
FROM command_analytics_user_origin_control WHERE singleton`).Scan(&enabled, &retained); err != nil || enabled || retained != 0 {
		t.Fatalf("bearer did not disable and clear user-origin analytics: enabled=%t, retained=%d, %v", enabled, retained, err)
	}
	var browser, agent, noisy int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*) FILTER (WHERE data=$3::jsonb AND d.use_event_id IS NULL),
count(*) FILTER (WHERE data='{"schemaVersion":1}'::jsonb AND d.use_event_id IS NOT NULL),
count(*) FILTER (WHERE a.actor_user_id<>$2 OR a.subject_id IS NOT NULL)
FROM audit_events a LEFT JOIN api_agent_domain_events d ON d.event_id=a.id WHERE a.event_type=$1`, event, kit.owner.UserID, fmt.Sprintf(`{"schemaVersion":1,"sessionId":%q}`, kit.owner.ID)).Scan(&browser, &agent, &noisy); err != nil || browser != 1 || agent != 2 || noisy != 0 {
		t.Fatalf("control evidence: browser=%d, agent=%d, misattributed=%d, %v", browser, agent, noisy, err)
	}
}

func TestSettingsAgentAttributionOutboundMail(t *testing.T) {
	t.Parallel()
	senderCreations := 0
	kit := newAgentKit(t, func(kit *agentKit, cfg *httpapi.RouterConfig) {
		key := sha256.Sum256([]byte("settings-agent mail fixture"))
		cipher, err := endpointsecret.NewAESGCMCipher(agentParityDEK{key: key[:]}, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		mail, _, _, err := runtimesettings.LoadOutboundMail(kit.ctx, kit.pool, cipher, func(email.Config) (email.Sender, error) {
			senderCreations++
			return nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg.RuntimeSettings = &httpapi.RuntimeSettingsRoutesConfig{Sessions: kit.sessions, Service: runtimesettings.NewStore(kit.pool, runtimesettings.Shipped), Features: func(context.Context) []runtimesettings.FeatureStatus { return nil }, OutboundMail: mail, ExpectedOrigin: agentKitOrigin}
	})
	const path = "/api/v1/settings/outbound-mail"
	t.Cleanup(func() {
		if senderCreations != 1 {
			t.Errorf("sender constructed %d times, want only the startup stub", senderCreations)
		}
	})
	credential := uuid.NewString()
	const address = "sender@example.test"
	connection := func(expected int) string {
		return fmt.Sprintf(`{"connection":{"transport":"cloudflare-api","fromAddress":%q,"fromName":"Fixture reports","accountId":"0123456789abcdef","credential":%q},"expectedRevision":%d}`, address, credential, expected)
	}
	requireSettingsWriteStatus(t, "fresh browser saves the same connection", kit.console(http.MethodPut, path, connection(0), ""), http.StatusOK)
	if _, err := kit.pool.Exec(kit.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, kit.owner.ID); err != nil {
		t.Fatal(err)
	}
	requireSettingsWriteStatus(t, "stale browser still needs step-up", kit.console(http.MethodPut, path, connection(1), ""), http.StatusForbidden)
	response := kit.bearer(kit.grant.Secret, http.MethodPut, path, connection(1), "")
	requireSettingsWriteStatus(t, "bearer saves encrypted connection without browser step-up", response, http.StatusOK)
	if strings.Contains(response.Body.String(), credential) {
		t.Fatal("save response disclosed the fixture credential")
	}
	use := kit.lastUse("PUT " + path)
	kit.domainEvent("PUT "+path, "settings.runtime.changed", "")
	var storedUse *uuid.UUID
	var session *uuid.UUID
	var owner string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT updated_by_user_id::text,updated_by_session_id,agent_use_id FROM runtime_settings WHERE key='mail.connection' AND revision=2`).Scan(&owner, &session, &storedUse); err != nil || owner != kit.owner.UserID || session != nil || storedUse == nil || *storedUse != use {
		t.Fatalf("mail setting missing exact Owner and credential use: %v", err)
	}
	var closed, sealed bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT a.data = jsonb_build_object('schemaVersion',1,'key','mail.connection','revision',2,'before','configured','after','configured'),
jsonb_typeof(s.value->0)='object' AND s.value->0 ? 'Ciphertext' AND s.value->1='null'::jsonb AND strpos(s.value::text,$2)=0 AND strpos(s.value::text,$3)=0
FROM audit_events a JOIN api_agent_domain_events d ON d.event_id=a.id JOIN runtime_settings s ON s.key='mail.connection' WHERE d.use_event_id=$1`, use, credential, address).Scan(&closed, &sealed); err != nil || !closed || !sealed {
		t.Fatalf("mail audit does not have the closed presence-only shape: %v", err)
	}
	requireSettingsWriteStatus(t, "stale retry", kit.bearer(kit.grant.Secret, http.MethodPut, path, connection(1), ""), http.StatusConflict)
	staleUse := kit.lastUse("PUT " + path)
	var staleAudited bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT EXISTS(SELECT 1 FROM api_agent_domain_events WHERE use_event_id=$1)`, staleUse).Scan(&staleAudited); err != nil || staleUse == use || staleAudited {
		t.Fatalf("stale mail save did not stay separate from the committed change: %v", err)
	}
	if _, err := kit.pool.Exec(kit.ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, kit.owner.ID); err != nil {
		t.Fatal(err)
	}
	requireSettingsWriteStatus(t, "browser disconnect replaces agent evidence", kit.console(http.MethodPut, path, `{"connection":null,"expectedRevision":2}`, ""), http.StatusOK)
	if err := kit.pool.QueryRow(kit.ctx, `SELECT updated_by_session_id,agent_use_id FROM runtime_settings WHERE key='mail.connection' AND revision=3`).Scan(&session, &storedUse); err != nil || session == nil || session.String() != kit.owner.ID || storedUse != nil {
		t.Fatalf("subsequent browser mail change must not inherit the credential use: %v", err)
	}
}

func TestSettingsPackageStorage(t *testing.T) {
	t.Parallel()
	server := buckettest.Start(t)
	cipher := func() endpointsecret.Cipher {
		key := sha256.Sum256([]byte("settings package storage fixture"))
		cipher, err := endpointsecret.NewAESGCMCipher(agentParityDEK{key: key[:]}, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return cipher
	}()
	kit := newAgentKit(t, func(kit *agentKit, cfg *httpapi.RouterConfig) {
		storage, bucket, err := runtimesettings.LoadPackageStorage(kit.ctx, kit.pool, cipher)
		if err != nil || bucket != nil {
			t.Fatalf("new deployment has bucket %v, %v", bucket, err)
		}
		cfg.RuntimeSettings = &httpapi.RuntimeSettingsRoutesConfig{Sessions: kit.sessions, Service: runtimesettings.NewStore(kit.pool, runtimesettings.Shipped), Features: func(context.Context) []runtimesettings.FeatureStatus { return nil }, PackageStorage: storage, ExpectedOrigin: agentKitOrigin}
	})
	const path = "/api/v1/settings/package-storage"
	connection := server.Connection("packages")
	body := func(expected int, name string) string {
		connection := connection
		connection.Bucket = name
		raw, err := json.Marshal(map[string]any{"expectedRevision": expected, "connection": connection})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	read := func(control string, response *httptest.ResponseRecorder) runtimesettings.PackageStorageView {
		t.Helper()
		requireSettingsWriteStatus(t, control, response, http.StatusOK)
		if strings.Contains(response.Body.String(), connection.SecretAccessKey) || strings.Contains(response.Body.String(), "secretAccessKey") {
			t.Fatalf("%s: the answer carries the secret key", control)
		}
		var view runtimesettings.PackageStorageView
		kit.decode(response, &view)
		return view
	}
	if view := read("read a new deployment", kit.console(http.MethodGet, path, "", "")); view != (runtimesettings.PackageStorageView{Location: "directory"}) {
		t.Fatalf("new deployment = %+v", view)
	}

	server.Refuse(true)
	refused := kit.console(http.MethodPut, path, body(0, "packages"), "")
	requireSettingsWriteStatus(t, "bucket that fails its test", refused, http.StatusUnprocessableEntity)
	server.Refuse(false)
	requireSettingsWriteStatus(t, "plain HTTP to another host", kit.console(http.MethodPut, path, `{"expectedRevision":0,"connection":{"endpoint":"http://storage.example.test","region":"auto","bucket":"packages","prefix":"","accessKeyId":"a","secretAccessKey":"b"}}`, ""), http.StatusBadRequest)
	if view := read("read after two refusals", kit.console(http.MethodGet, path, "", "")); view.Revision != 0 {
		t.Fatalf("a refused bucket was saved: %+v", view)
	}

	view := read("browser saves a bucket", kit.console(http.MethodPut, path, body(0, "packages"), ""))
	if view.Revision != 1 || view.Location != "bucket" || view.Bucket != "packages" || !view.RestartPending || len(server.Names()) != 0 {
		t.Fatalf("saved bucket = %+v, objects left by the test %v", view, server.Names())
	}
	requireSettingsWriteStatus(t, "stale revision", kit.console(http.MethodPut, path, body(0, "packages"), ""), http.StatusConflict)
	if _, err := kit.pool.Exec(kit.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, kit.owner.ID); err != nil {
		t.Fatal(err)
	}
	served := server.Stored()
	requireSettingsWriteStatus(t, "stale browser needs step-up", kit.console(http.MethodPut, path, body(1, "packages"), ""), http.StatusForbidden)
	if server.Stored() != served {
		t.Fatal("a refused caller made the server contact the bucket")
	}
	if view := read("credential saves without step-up", kit.bearer(kit.grant.Secret, http.MethodPut, path, body(1, "elsewhere"), "")); view.Revision != 2 || view.Bucket != "elsewhere" {
		t.Fatalf("bucket saved by the credential = %+v", view)
	}
	use := kit.lastUse("PUT " + path)
	kit.domainEvent("PUT "+path, "settings.runtime.changed", "")
	var closed, sealed bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT a.data = jsonb_build_object('schemaVersion',1,'key','packages.storage','revision',2),
s.value->0 ? 'Ciphertext' AND strpos(s.value::text,$2)=0 AND strpos(s.value::text,$3)=0 AND s.agent_use_id=$1
FROM audit_events a JOIN api_agent_domain_events d ON d.event_id=a.id JOIN runtime_settings s ON s.key='packages.storage' WHERE d.use_event_id=$1`, use, connection.SecretAccessKey, connection.AccessKeyID).Scan(&closed, &sealed); err != nil || !closed || !sealed {
		t.Fatalf("stored bucket: closed audit %t, sealed %t, %v", closed, sealed, err)
	}
	if view := read("read the change", kit.bearer(kit.grant.Secret, http.MethodGet, path, "", "")); view.Bucket != "elsewhere" || !view.RestartPending {
		t.Fatalf("read by the credential = %+v", view)
	}

	// The next start opens exactly the saved connection.
	restarted, saved, err := runtimesettings.LoadPackageStorage(kit.ctx, kit.pool, cipher)
	want := connection
	want.Bucket = "elsewhere"
	if err != nil || restarted == nil || saved == nil || *saved != want {
		t.Fatalf("the saved connection does not load whole: %v", err)
	}
	if view := read("return to the directories", kit.bearer(kit.grant.Secret, http.MethodPut, path, `{"expectedRevision":2,"connection":null}`, "")); view.Location != "directory" || view.Endpoint != "" || view.AccessKeyID != "" {
		t.Fatalf("after disconnecting = %+v", view)
	}
}

func TestSettingsAgentAttributionRuntimeRevision(t *testing.T) {
	t.Parallel()
	var service *runtimesettings.Store
	kit := newAgentKit(t, func(kit *agentKit, cfg *httpapi.RouterConfig) {
		service = runtimesettings.NewStore(kit.pool, runtimesettings.Shipped)
		cfg.RuntimeSettings = &httpapi.RuntimeSettingsRoutesConfig{Sessions: kit.sessions, Service: service, Features: func(context.Context) []runtimesettings.FeatureStatus { return nil }, ExpectedOrigin: agentKitOrigin}
	})
	const key = "organisation.displayName"
	const path = "/api/v1/settings/runtime/" + key
	const name = "Fixture agent organisation"
	requireSettingsWriteStatus(t, "browser records an initial explicit value", kit.console(http.MethodPut, path, `{"value":"Fixture browser organisation","expectedRevision":0}`, ""), http.StatusOK)
	var before time.Time
	if err := kit.pool.QueryRow(kit.ctx, "SELECT clock_timestamp()").Scan(&before); err != nil {
		t.Fatal(err)
	}
	body := `{"value":"` + name + `","expectedRevision":1}`
	requireSettingsWriteStatus(t, "bearer records a new value", kit.bearer(kit.grant.Secret, http.MethodPut, path, body, ""), http.StatusOK)
	const route = "PUT /api/v1/settings/runtime/{key}"
	use := kit.lastUse(route)
	kit.domainEvent(route, "settings.runtime.changed", "")
	var incident string
	var changedAt time.Time
	var clean bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT e.id::text, e.occurred_at, e.data=jsonb_build_object('schemaVersion',1,'key',$2::text,'revision',2)
AND s.updated_by_session_id IS NULL AND s.updated_by_user_id=e.actor_user_id AND s.agent_use_id=d.use_event_id
AND s.revision=2 AND s.value=to_jsonb($3::text)
AND (SELECT count(*)=1 AND bool_and(o.payload=jsonb_build_object('auditEventId',e.id)) FROM outbox_events o
     WHERE o.topic='audit.event-recorded' AND o.payload->>'auditEventId'=e.id::text)
FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id JOIN runtime_settings s ON s.key=$2 WHERE d.use_event_id=$1`, use, key, name).Scan(&incident, &changedAt, &clean); err != nil || !clean {
		t.Fatalf("runtime setting audit or outbox is not value-free or linked to its writer: %v", err)
	}
	auditView, err := auditexport.NewService(kit.pool)
	if err != nil {
		t.Fatal(err)
	}
	page, err := auditView.Timeline(kit.ctx, auditexport.TimelineQuery{EventID: incident})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != incident || page.Items[0].Changes != nil {
		t.Fatalf("the ordinary audit timeline must show the fact without its private changes: %v", err)
	}
	artifact, err := auditView.Export(kit.ctx, kit.owner.UserID, auditexport.Scope{From: &before, EventTypes: []string{"settings.runtime.changed"}}, auditexport.JSON)
	if err != nil || artifact.RowCount != 1 || !strings.Contains(string(artifact.Content), incident) || strings.Contains(string(artifact.Content), name) {
		t.Fatalf("ordinary audit export did not retain the fact without its private value: %v", err)
	}
	tx, err := kit.pool.BeginTx(kit.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(kit.ctx) }()
	original, err := runtimesettings.OrganisationDisplayName.Get(kit.ctx, service.InTxAt(tx, before))
	if err != nil || original != "Fixture browser organisation" {
		t.Fatalf("historical policy did not read the prior browser value: %v", err)
	}
	if err := tx.Commit(kit.ctx); err != nil {
		t.Fatal(err)
	}
	history := kit.console(http.MethodGet, path+"/history", "", "")
	requireSettingsWriteStatus(t, "browser history keeps before and after", history, http.StatusOK)
	var decoded struct {
		Entries []runtimesettings.HistoryEntry
	}
	if json.Unmarshal(history.Body.Bytes(), &decoded) != nil {
		t.Fatal("invalid settings history response")
	}
	if len(decoded.Entries) != 2 || string(decoded.Entries[0].Before) != `"Fixture browser organisation"` || string(decoded.Entries[0].After) != `"`+name+`"` {
		t.Fatal("agent update is missing the before and after images in settings history")
	}
	requireSettingsWriteStatus(t, "stale replay", kit.bearer(kit.grant.Secret, http.MethodPut, path, body, ""), http.StatusConflict)
	requireSettingsWriteStatus(t, "invalid value", kit.bearer(kit.grant.Secret, http.MethodPut, path, `{"value":7,"expectedRevision":2}`, ""), http.StatusBadRequest)
	requireSettingsWriteStatus(t, "bearer reset", kit.bearer(kit.grant.Secret, http.MethodPut, path, `{"reset":true,"expectedRevision":2}`, ""), http.StatusOK)
	kit.domainEvent(route, "settings.runtime.changed", "")
	var rev int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT revision FROM runtime_settings WHERE key=$1`, key).Scan(&rev); err != nil || rev != 3 {
		t.Fatalf("reset did not advance just one revision: %d, %v", rev, err)
	}
	response := kit.console(http.MethodGet, path+"/history", "", "")
	requireSettingsWriteStatus(t, "browser reads the agent reset in history", response, http.StatusOK)
	if json.Unmarshal(response.Body.Bytes(), &decoded) != nil || len(decoded.Entries) != 3 || decoded.Entries[0].Revision != 3 ||
		!decoded.Entries[0].AfterFollowsDefault || string(decoded.Entries[0].Before) != `"`+name+`"` {
		t.Fatal("settings history lost the agent reset or preceding value")
	}
	checkPast := func(want string, wantErr error) {
		t.Helper()
		tx, err := kit.pool.BeginTx(kit.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(kit.ctx) }()
		value, err := runtimesettings.OrganisationDisplayName.Get(kit.ctx, service.InTxAt(tx, changedAt))
		if !errors.Is(err, wantErr) || (wantErr == nil && value != want) {
			t.Fatalf("incorrect time-relative Settings read: %v, want %v", err, wantErr)
		}
	}
	checkPast(name, nil)
	// This is a Settings store only. No signer or outbound client is mounted.
	const signingPath = "/api/v1/settings/runtime/mdm.push.signingEndpoint"
	const signingBody = `{"value":"https://signing.example.test/sign","expectedRevision":0}`
	if _, err := kit.pool.Exec(kit.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, kit.owner.ID); err != nil {
		t.Fatal(err)
	}
	requireSettingsWriteStatus(t, "signing endpoint still requires browser confirmation", kit.console(http.MethodPut, signingPath, signingBody, ""), http.StatusForbidden)
	requireSettingsWriteStatus(t, "exact Owner grant may write the signing endpoint", kit.bearer(kit.grant.Secret, http.MethodPut, signingPath, signingBody, ""), http.StatusOK)
	kit.domainEvent(route, "settings.runtime.changed", "")

	if _, err := kit.pool.Exec(kit.ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, kit.owner.ID); err != nil {
		t.Fatal(err)
	}
	kit.revoke()
	requireSettingsWriteStatus(t, "revoked grant", kit.bearer(kit.grant.Secret, http.MethodPut, path, `{"reset":true,"expectedRevision":3}`, ""), http.StatusUnauthorized)
}

// Creating a webhook secret needs a person who may change settings and has
// confirmed recently. An agent credential acts with its issuer's authority, and
// only for as long as the issuer has it.
func TestSettingsAgentAttributionGitWebhook(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, cfg *httpapi.RouterConfig) {
		key := sha256.Sum256([]byte("settings-agent webhook fixture"))
		cipher, err := endpointsecret.NewAESGCMCipher(agentParityDEK{key: key[:]}, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cfg.RuntimeSettings = &httpapi.RuntimeSettingsRoutesConfig{Sessions: kit.sessions, Service: runtimesettings.NewStore(kit.pool, runtimesettings.Shipped), Features: func(context.Context) []runtimesettings.FeatureStatus { return nil }, GitCredential: runtimesettings.NewGitCredential(kit.pool, cipher), ExpectedOrigin: agentKitOrigin}
	})
	const path = "/api/v1/settings/git-webhook"
	create := func(revision int) string { return fmt.Sprintf(`{"expectedRevision":%d,"enabled":true}`, revision) }
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := kit.pool.Exec(kit.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// saved is the revision of the stored secret, or 0 when there is none.
	saved := func(want int) {
		t.Helper()
		var got int
		if err := kit.pool.QueryRow(kit.ctx, `SELECT coalesce(max(revision),0) FROM runtime_settings WHERE key='fleet.git.webhook'`).Scan(&got); err != nil || got != want {
			t.Fatalf("webhook revision %d, want %d: %v", got, want, err)
		}
	}

	for _, role := range []authz.Role{authz.Operator, authz.Auditor} {
		person := consoleKitForRole(kit, role)
		requireSettingsWriteStatus(t, string(role)+" creates a secret", person.console(http.MethodPut, path, create(0), ""), http.StatusForbidden)
	}
	admin := consoleKitForRole(kit, authz.Admin)
	exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=ANY($1::uuid[])`, []string{kit.owner.ID, admin.owner.ID})
	requireSettingsWriteStatus(t, "Owner without recent confirmation", kit.console(http.MethodPut, path, create(0), ""), http.StatusForbidden)
	requireSettingsWriteStatus(t, "Admin without recent confirmation", admin.console(http.MethodPut, path, create(0), ""), http.StatusForbidden)
	saved(0)

	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, admin.owner.ID)
	requireSettingsWriteStatus(t, "Admin with recent confirmation", admin.console(http.MethodPut, path, create(0), ""), http.StatusOK)
	saved(1)

	// The issuing Owner's own session is still not confirmed here.
	requireSettingsWriteStatus(t, "agent credential of an Owner", kit.bearer(kit.grant.Secret, http.MethodPut, path, create(1), ""), http.StatusOK)
	saved(2)
	use := kit.lastUse("PUT " + path)
	kit.domainEvent("PUT "+path, "settings.runtime.changed", "")
	var attributed bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT updated_by_user_id::text=$1 AND updated_by_session_id IS NULL AND agent_use_id=$2 FROM runtime_settings WHERE key='fleet.git.webhook'`, kit.owner.UserID, use).Scan(&attributed); err != nil || !attributed {
		t.Fatalf("the secret is not attributed to the Owner and the credential's use: %v", err)
	}

	exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, kit.owner.UserID)
	if got := kit.bearer(kit.grant.Secret, http.MethodPut, path, create(2), "").Code; got != http.StatusForbidden && got != http.StatusUnauthorized {
		t.Fatalf("agent credential whose issuer lost the right got HTTP %d, want a refusal", got)
	}
	saved(2)
}
