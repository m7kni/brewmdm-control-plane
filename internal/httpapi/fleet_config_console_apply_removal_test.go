package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// A person who applies from the console takes a device out of a group: the
// group's app is removed once, under their name, or nothing changes when they
// may not remove it.
func TestConsoleApplyRemovesAppsFromLeavingDevices(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := f.h.MigrationPool().Exec(f.ctx, query, args...)
		must(err)
	}
	const adam, bundle = "123456", "com.example.studio-app"
	unit := uuid.New()
	exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-console-removal','{}')`, unit)
	exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,$2,clock_timestamp())`, adam, bundle)
	queue := command.NewPostgresQueue(pool)
	// phone enrols a device that has the app installed by management.
	phone := func(serial string) uuid.UUID {
		t.Helper()
		id, channel := uuid.New(), "console-removal-"+uuid.NewString()
		exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) VALUES($1,'iOS','18.4','ios','iPhone',$2,$3)`, channel, uuid.New(), serial)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, id, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
		must(pgx.BeginFunc(f.ctx, pool, func(tx pgx.Tx) error {
			scope, err := mdm.LockTargetMutationScope(f.ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				return err
			}
			queueID, err := command.QueueManagedAppInstall(f.ctx, tx, scope, id, json.RawMessage(`{"iTunesStoreID":123456}`), time.Now().UTC())
			if err != nil {
				return err
			}
			_, err = tx.Exec(f.ctx, `INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,queue_id,queued_at,queued_authentication_generation)
 SELECT gen_random_uuid(),$1,$2,'STDQ',$3,$4,$5,clock_timestamp(),authentication_generation FROM mdm_devices WHERE device_channel_id=$6`, unit, adam, id, serial, queueID, channel)
			return err
		}))
		reply, err := queue.ReportAndNext(f.ctx, id, command.Result{Status: "Idle"})
		must(err)
		if reply.Command == nil || reply.Command.RequestType != "InstallApplication" {
			t.Fatalf("install fixture command = %+v", reply.Command)
		}
		_, err = queue.ReportAndNext(f.ctx, id, command.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID})
		must(err)
		return id
	}
	leaver, kept := phone("EXAMPLE-PHONE-1"), phone("EXAMPLE-PHONE-2")

	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json": "[]", "environments/preprod/groups.json": "[]", "environments/prod/groups.json": "[]",
	}}
	studio := func(serials ...string) {
		t.Helper()
		raw, err := json.Marshal([]any{map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "StaticGroup", "key": "studio", "desiredState": "present", "spec": map[string]any{"name": "Studio", "serialNumbers": serials}}})
		must(err)
		source.files["base/static-groups.json"] = string(raw)
	}
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"preprod"`} {
		exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New())
	}

	admin := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Admin)
	f.router = f.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.gitTransport = source
		config.FleetConfig.Sessions = ownerWaveTwoSessionsStub{admin}
		config.APITokens = &APITokenRoutesConfig{Service: f.tokens, Sessions: ownerWaveTwoSessionsStub{admin}, ExpectedOrigin: config.FleetConfig.ExpectedOrigin}
	})
	cookie := func(fill byte, size uint64) string {
		return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, int(size))) // #nosec G115 -- small fixed protocol sizes.
	}
	sessionCookie, csrf := cookie(1, browserauth.BrowserAuthGeneralSessionTokenBytes), cookie(2, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	browser := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: sessionCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- the double-submit cookie is browser-readable.
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Origin", "https://console.example.test")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
	}
	// plan prepares the saved repository's plan and returns what apply takes.
	plan := func() ([]byte, string) {
		t.Helper()
		response := f.post("plan", f.plan.Secret, "", []byte(`{"source":"connection"}`), nil)
		if response.Code != http.StatusOK {
			t.Fatalf("plan=%d %s", response.Code, response.Body)
		}
		var reviewed struct {
			Bundle struct {
				Root  json.RawMessage `json:"root"`
				Files json.RawMessage `json:"files"`
			} `json:"bundle"`
			Plan struct {
				PlanDigest     string          `json:"planDigest"`
				BundleDigest   string          `json:"bundleDigest"`
				SourceRevision string          `json:"sourceRevision"`
				ExpiresAt      string          `json:"expiresAt"`
				Entries        json.RawMessage `json:"entries"`
			} `json:"plan"`
		}
		must(json.Unmarshal(response.Body.Bytes(), &reviewed))
		body, err := json.Marshal(map[string]any{"root": reviewed.Bundle.Root, "files": reviewed.Bundle.Files, "planDigest": reviewed.Plan.PlanDigest, "bundleDigest": reviewed.Plan.BundleDigest, "sourceRevision": reviewed.Plan.SourceRevision, "expiresAt": reviewed.Plan.ExpiresAt})
		must(err)
		return body, string(reviewed.Plan.Entries)
	}
	apply := func(key string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		return f.post("git-apply", "", key, body, browser)
	}
	// removals counts a device's uninstall checks, and removalEvents the audit
	// events for them that name the Admin and no credential use.
	removals := func(enrolment uuid.UUID) (n int) {
		t.Helper()
		must(pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.queue_id WHERE q.enrolment_id=$1 AND a.bundle_identifier=$2`, enrolment, bundle).Scan(&n))
		return n
	}
	removalEvents := func(enrolment uuid.UUID) (n int) {
		t.Helper()
		must(pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events e WHERE e.event_type='mdm.remote-operation.requested' AND e.data->>'command'='RemoveApplication'
AND e.subject_id=$1 AND e.actor_user_id=$2 AND NOT EXISTS(SELECT 1 FROM api_agent_domain_events link WHERE link.event_id=e.id)`, enrolment, admin.UserID).Scan(&n))
		return n
	}

	studio("EXAMPLE-PHONE-1", "EXAMPLE-PHONE-2")
	body, _ := plan()
	if response := apply("console-removal-create-1", body); response.Code != http.StatusOK {
		t.Fatalf("create=%d %s", response.Code, response.Body)
	}
	var group uuid.UUID
	must(pool.QueryRow(f.ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key='studio' AND resource_class='group'`).Scan(&group))
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unassign) VALUES(gen_random_uuid(),$1,$2,'STDQ',$3,$4,clock_timestamp(),true)`, unit, adam, group, f.owner.UserID)

	studio("EXAMPLE-PHONE-2")
	body, entries := plan()
	if !strings.Contains(entries, `"appRemovals":[{"bundleIdentifier":"`+bundle+`","serialNumbers":["EXAMPLE-PHONE-1"]}]`) {
		t.Fatalf("the plan does not name the app and the device: %s", entries)
	}

	// A move from Admin to a group-limited Operator must stop this
	// session from applying the reviewed removal.
	exec(`UPDATE access_assignments SET role='operator',limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, admin.UserID, f.owner.UserID)
	exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, admin.UserID, group)
	before := f.witness("")
	requireApplyError(t, apply("console-removal-limited1", body), http.StatusForbidden, "forbidden")
	if after := f.witness(""); after != before {
		t.Fatal("a refused apply changed stored state")
	}
	if n := removals(leaver); n != 0 {
		t.Fatalf("a refused apply queued %d removals", n)
	}
	exec(`WITH restored AS (UPDATE access_assignments SET role='admin',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL WHERE user_id=$1 RETURNING id)
		DELETE FROM access_assignment_groups WHERE assignment_id IN (SELECT id FROM restored)`, admin.UserID)

	for range 2 {
		if response := apply("console-removal-allowed1", body); response.Code != http.StatusOK {
			t.Fatalf("apply=%d %s", response.Code, response.Body)
		}
		if queued, named := removals(leaver), removalEvents(leaver); queued != 1 || named != 1 {
			t.Fatalf("queued=%d named=%d, want one each", queued, named)
		}
	}
	if n := removals(kept); n != 0 {
		t.Fatalf("a device that stayed lost the app: %d", n)
	}
}
