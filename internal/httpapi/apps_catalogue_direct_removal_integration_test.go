package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestAppsCatalogueDirectWithdrawalRequiresConfirmedManagedRemoval(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	user, owner, sid := uuid.New(), uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec(`WITH people AS (INSERT INTO users(id,state) VALUES($1,'active'),($2,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,CASE WHEN id=$1 THEN 'admin' ELSE 'owner' END,false FROM people`, user, owner)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	testdb.EnsureIdentity(ctx, t, h.MigrationPool(), owner)
	removalRole := seedProfileScopeCustomRole(ctx, t, h.ApplicationPool(), owner.String(), "Scoped removals", authz.FleetRead, authz.DeviceDestructive, authz.DeviceGroupsRead, authz.DeviceGroupsManage, authz.OperationsRead, authz.OperationsCreate, authz.SoftwareManage)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pool := h.ApplicationPool()
	service, err := appsbooks.NewCatalogueService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	groupService := groups.NewService(pool, groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes,
		ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: limits.PageItems})
	var afterScopeRead func()
	lookup := removalScopeLookup(func(ctx context.Context, token []byte, op auth.Operation, targets ...devicescope.Target) (devicescope.Verdict, error) {
		verdict, err := sessions.DeviceGroupScope(ctx, token, op, targets...)
		if err == nil && !verdict.Restricted && afterScopeRead != nil {
			after := afterScopeRead
			afterScopeRead = nil
			after()
		}
		return verdict, err
	})
	router, err := NewRouter(RouterConfig{ReleaseVersion: "fixture-withdrawal", Ready: adeComposeReadiness{}, BrowserSessions: sessions, BrowserOrigin: "https://console.example.test", DeviceGroupScopes: lookup,
		AppsCatalogue: &AppsCatalogueRoutesConfig{Sessions: sessions, Service: service, Assignments: service, Removals: service, ExpectedOrigin: "https://console.example.test", Limits: limits},
		DeviceGroups: &DeviceGroupRoutesConfig{Sessions: sessions, Service: groupService, ExpectedOrigin: "https://console.example.test", IngressBytes: limits.ResponseBytes, CursorUTF8Bytes: limits.CursorUTF8Bytes,
			ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: limits.PageItems}})
	if err != nil {
		t.Fatal(err)
	}
	unit := appsbooks.Unit{ID: uuid.NewString(), UID: "fixture-withdrawal-library", MdmInfo: appsbooks.MdmInfo{ID: "fixture-service", Name: "BrewMDM", Metadata: "fixture-instance"}}
	const adam = "123456"
	const bundle = "com.example.withdrawn-app"
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := appsbooks.RegisterUnitTx(ctx, tx, unit); err != nil {
			return err
		}
		yes := true
		page := appsCatalogueCapturedPage(unit, true, time.Now().UTC().Add(-time.Minute))
		page.Size = 1
		page.UnlimitedAssets = []appsbooks.AssetDetails{{AdamID: adam, PricingParam: "STDQ", ProductType: "App", DeviceAssignable: &yes, Revocable: &yes, SupportedPlatforms: []string{"iOS"}}}
		_, err := appsbooks.RecordAssetsPageTx(ctx, tx, page)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,$2,clock_timestamp())`, adam, bundle)
	const assignments = "/api/v1/mdm/apps-catalogue/assignments"
	const removals = "/api/v1/mdm/apps-catalogue/removals/"
	readOption := func(t *testing.T, enrolment uuid.UUID, want bool) {
		t.Helper()
		url := fmt.Sprintf("%s/devices?unitId=%s&adamId=%s&pricingParam=STDQ&enrolmentId=%s", assignments, unit.ID, adam, enrolment)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, url))
		var page struct {
			Devices []struct {
				EnrolmentID      uuid.UUID
				RemoveOnUnassign *bool
			}
		}
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &page) != nil || len(page.Devices) != 1 || page.Devices[0].EnrolmentID != enrolment || page.Devices[0].RemoveOnUnassign == nil || *page.Devices[0].RemoveOnUnassign != want {
			t.Fatalf("incorrect direct removal option: HTTP %d %s", res.Code, res.Body)
		}
	}
	put := func(t *testing.T, enrolment uuid.UUID, assigned bool, extra string, want int) []byte {
		t.Helper()
		body := fmt.Sprintf(`{"unitId":%q,"adamId":%q,"pricingParam":"STDQ","enrolmentId":%q,"assigned":%t%s}`, unit.ID, adam, enrolment, assigned, extra)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, libraryGroupWrite(http.MethodPut, assignments, body))
		if res.Code != want {
			t.Fatalf("direct assignment HTTP %d, want %d: %s", res.Code, want, res.Body)
		}
		return res.Body.Bytes()
	}
	queue := command.NewPostgresQueue(pool)
	poll := func(t *testing.T, id uuid.UUID, input command.Result) command.Reply {
		t.Helper()
		reply, err := queue.ReportAndNext(ctx, id, input)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	prepare := func(t *testing.T, name string) (uuid.UUID, string) {
		t.Helper()
		id, generation := uuid.New(), uuid.New()
		channel := "fixture-ipad-" + name
		exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) VALUES($1,'iOS','18.4','ios','iPad',$2,$1)`, channel, generation)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, id, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
		return id, channel
	}
	t.Run("atomic group configuration", func(t *testing.T) {
		device, _ := prepare(t, "configuration")
		group, decl, rev := uuid.New(), uuid.New(), uuid.New()
		if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Fixture configuration',1,$2,clock_timestamp(),clock_timestamp())`, group, user); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Fixture configuration',decode(repeat('01',32),'hex'),$2,clock_timestamp())`, group, user)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
		exec(`INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,nonce,ciphertext,tag) VALUES($1,1,$2,decode(repeat('01',12),'hex'),'x',decode(repeat('02',16),'hex'))`, bundle, user)
		exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'asset','com.apple.asset.credential.certificate','com.example.fixture.anchor')`, decl)
		saveRevision := func(decl, id uuid.UUID) {
			exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,jsonb_build_object('Reference',jsonb_build_object('DataURL',$3::text)))`, id, decl, "https://example.test/"+id.String())
			exec(`INSERT INTO mdm_declaration_asset_revisions(revision_id,declaration_id,content_type,content,content_length,content_sha256,content_key_version) VALUES($1,$2,'application/pem','x',1,sha256('x'::bytea),1)`, id, decl)
			exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, id, decl)
		}
		saveRevision(decl, rev)
		write := func(extra string, want int) {
			t.Helper()
			res := httptest.NewRecorder()
			body := fmt.Sprintf(`{"unitId":%q,"adamId":%q,"pricingParam":"STDQ","groupIds":[%q]%s}`, unit.ID, adam, group, extra)
			router.ServeHTTP(res, libraryGroupWrite(http.MethodPut, assignments, body))
			if res.Code != want {
				t.Fatalf("configuration PUT HTTP %d, want %d", res.Code, want)
			}
		}
		selection := fmt.Sprintf(`,"installMode":"optional","groupConfigurations":[{"groupId":%q,"configuration":{"bundleIdentifier":%q,"revision":1,"assigned":true},"credentialRefs":[{"kind":"certificate","identifier":"anchor","declarationId":%q,"revisionId":%q}]}]`, group, bundle, decl, rev)
		write(selection, http.StatusConflict) // No existing asset coverage. Neither intent may commit.
		var writes int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_app_config_assignments)+(SELECT count(*) FROM mdm_apps_books_group_assignments)+(SELECT count(*) FROM audit_events WHERE event_type='mdm.app-configuration.assigned')`).Scan(&writes); err != nil || writes != 0 {
			t.Fatalf("failed assignment left %d writes: %v", writes, err)
		}
		exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), decl, device)
		write(strings.Replace(selection, `"certificate"`, `"password"`, 1), http.StatusConflict)
		write(strings.Replace(selection, `"revision":1`, `"revision":2`, 1), http.StatusConflict)
		write(strings.Replace(selection, `"kind":`, `"value":"invalid","kind":`, 1), http.StatusBadRequest)
		afterScopeRead = func() {
			exec(`UPDATE access_assignments SET role='custom',custom_role_id=$3,limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, user, owner, removalRole)
		}
		write(selection, http.StatusForbidden)
		exec(`WITH restored AS (UPDATE access_assignments SET role='admin',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL WHERE user_id=$1 RETURNING id)
		DELETE FROM access_assignment_groups WHERE assignment_id IN (SELECT id FROM restored)`, user)
		write(selection, http.StatusNoContent)
		// audited requires this many assignment events so far, this many of
		// them saying that credential references changed.
		audited := func(events, references int) {
			t.Helper()
			var all, flagged, leaked int
			if err := pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE data->'after'->'credentialReferencesChanged'='true'::jsonb),
 count(*) FILTER (WHERE data::text LIKE '%anchor%' OR data::text LIKE '%'||$1||'%' OR data::text LIKE '%'||$2||'%')
 FROM audit_events WHERE event_type LIKE 'mdm.apps-books.assignment-%'`, decl.String(), bundle).Scan(&all, &flagged, &leaked); err != nil || all != events || flagged != references || leaked != 0 {
				t.Fatalf("%d assignment events, %d naming a reference change and %d holding a reference, want %d, %d and none: %v", all, flagged, leaked, events, references, err)
			}
		}
		audited(1, 1)
		type savedGroup struct {
			AssignmentID, InstallMode string
			Configuration             struct {
				AssignmentID, BundleIdentifier string
				Revision                       int
				Assigned                       bool
			}
			CredentialRefs []struct{ Identifier, Kind, DeclarationID, RevisionID string }
		}
		read := func() savedGroup {
			t.Helper()
			res := httptest.NewRecorder()
			router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, assignments+"?includeConfiguration=true"))
			var out struct {
				Items []struct{ Groups []savedGroup }
			}
			if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil || len(out.Items) != 1 || len(out.Items[0].Groups) != 1 {
				t.Fatalf("configuration GET HTTP %d or wrong group count", res.Code)
			}
			return out.Items[0].Groups[0]
		}
		got := read()
		if got.AssignmentID == "" || got.InstallMode != "optional" || !got.Configuration.Assigned || got.Configuration.AssignmentID == "" || got.Configuration.BundleIdentifier != bundle || got.Configuration.Revision != 1 || len(got.CredentialRefs) != 1 || got.CredentialRefs[0].Identifier != "anchor" || got.CredentialRefs[0].Kind != "certificate" || got.CredentialRefs[0].DeclarationID != decl.String() || got.CredentialRefs[0].RevisionID != rev.String() {
			t.Fatal("saved configuration or credential reference missing")
		}
		write(selection, http.StatusConflict)
		// Saving the same references again changes nothing.
		write(fmt.Sprintf(`,"groupConfigurations":[{"groupId":%q,"assignmentId":%q,"credentialRefs":[{"kind":"certificate","identifier":"anchor","declarationId":%q,"revisionId":%q}]}]`, group, got.AssignmentID, decl, rev), http.StatusNoContent)
		audited(1, 1)
		write(`,"installMode":"required"`, http.StatusNoContent)
		audited(2, 1)
		kept := read()
		if kept.AssignmentID == got.AssignmentID || kept.InstallMode != "required" || kept.Configuration != got.Configuration || len(kept.CredentialRefs) != 1 || kept.CredentialRefs[0] != got.CredentialRefs[0] {
			t.Fatal("mode edit did not preserve omitted choices")
		}
		exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, user)
		for _, query := range []string{"", "?includeConfiguration=true"} {
			res := httptest.NewRecorder()
			router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, assignments+query))
			if query == "" && res.Code != 200 || query != "" && res.Code != 403 || bytes.Contains(res.Body.Bytes(), []byte(decl.String())) || bytes.Contains(res.Body.Bytes(), []byte(bundle)) {
				t.Fatal("fleet read exposed configuration or lost ordinary access")
			}
		}
		write(selection, http.StatusForbidden)
		exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, user)
		// An overlapping group cannot select a different certificate for the same slot.
		other, second, secondRev := uuid.New(), uuid.New(), uuid.New()
		if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Fixture overlap',1,$2,clock_timestamp(),clock_timestamp())`, other, user); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Fixture overlap',decode(repeat('01',32),'hex'),$2,clock_timestamp())`, other, user)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, other, device)
		exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'asset','com.apple.asset.credential.certificate','com.example.fixture.second')`, second)
		saveRevision(second, secondRev)
		exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), second, device)
		overlap := httptest.NewRecorder()
		router.ServeHTTP(overlap, libraryGroupWrite(http.MethodPut, assignments, fmt.Sprintf(`{"unitId":%q,"adamId":%q,"pricingParam":"STDQ","groupIds":[%q,%q],"groupConfigurations":[{"groupId":%q,"credentialRefs":[{"kind":"certificate","identifier":"anchor","declarationId":%q,"revisionId":%q}]}]}`, unit.ID, adam, group, other, other, second, secondRev)))
		if overlap.Code != http.StatusConflict || read().AssignmentID != kept.AssignmentID {
			t.Fatal("overlapping credential conflict did not roll back")
		}
		saveRevision(decl, uuid.New())
		stale := strings.Replace(selection, `"configuration":`, fmt.Sprintf(`"assignmentId":%q,"configuration":`, kept.AssignmentID), 1)
		stale = strings.Replace(stale, `"assigned":true`, fmt.Sprintf(`"assigned":false,"assignmentId":%q`, kept.Configuration.AssignmentID), 1)
		write(stale, http.StatusConflict)
		if unchanged := read(); unchanged.Configuration != got.Configuration || unchanged.AssignmentID != kept.AssignmentID {
			t.Fatal("stale asset changed coverage")
		}
		clearSelection := fmt.Sprintf(`,"groupConfigurations":[{"groupId":%q,"assignmentId":%q,"configuration":{"bundleIdentifier":%q,"revision":1,"assigned":false,"assignmentId":%q},"credentialRefs":[]}]`, group, kept.AssignmentID, bundle, kept.Configuration.AssignmentID)
		write(strings.Replace(clearSelection, kept.Configuration.AssignmentID, uuid.NewString(), 1), http.StatusConflict)
		write(clearSelection, http.StatusNoContent)
		audited(3, 2)
		if cleared := read(); cleared.Configuration.Assigned || len(cleared.CredentialRefs) != 0 || cleared.AssignmentID == kept.AssignmentID {
			t.Fatal("explicit clear did not retire the selection")
		}
		// A separately assigned policy must outlive install withdrawal.
		independent := uuid.New()
		exec(`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,clock_timestamp())`, independent, bundle, group, user)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, libraryGroupWrite(http.MethodPut, assignments, fmt.Sprintf(`{"unitId":%q,"adamId":%q,"pricingParam":"STDQ","groupIds":[]}`, unit.ID, adam)))
		if res.Code != 204 {
			t.Fatalf("withdrawal HTTP %d", res.Code)
		}
		var active bool
		if err := pool.QueryRow(ctx, `SELECT removed_at IS NULL FROM mdm_app_config_assignments WHERE id=$1`, independent).Scan(&active); err != nil || !active {
			t.Fatal("independent configuration was withdrawn")
		}
	})
	install := func(t *testing.T, id uuid.UUID, channel string) {
		t.Helper()
		// Record the command-route delivery seam with the real queue and settle
		// its acknowledgement. The app's current management is still unknown.
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				return err
			}
			queueID, err := command.QueueManagedAppInstall(ctx, tx, scope, id, json.RawMessage(`{"iTunesStoreID":123456,"Options":{"PurchaseMethod":1}}`), time.Now().UTC())
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,queue_id,queued_at,queued_authentication_generation)
 SELECT gen_random_uuid(),$1,$2,'STDQ',$3,$4,$5,clock_timestamp(),authentication_generation FROM mdm_devices WHERE device_channel_id=$4`, unit.ID, adam, id, channel, queueID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		reply := poll(t, id, command.Result{Status: "Idle"})
		if reply.Command == nil || reply.Command.RequestType != "InstallApplication" {
			t.Fatalf("expected installation fixture command: %+v", reply.Command)
		}
		poll(t, id, command.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID})
	}
	preview := func(t *testing.T, id uuid.UUID) string {
		t.Helper()
		var review struct {
			Confirmation     string
			EnrolmentID      uuid.UUID
			BundleIdentifier string
		}
		body := put(t, id, false, `,"previewRemoval":true`, http.StatusOK)
		if err := json.Unmarshal(body, &review); err != nil || review.Confirmation == "" || review.EnrolmentID != id || review.BundleIdentifier != bundle {
			t.Fatalf("incorrect removal review: %s (%v)", body, err)
		}
		return fmt.Sprintf(`,"confirmation":%q`, review.Confirmation)
	}
	for _, tc := range []struct{ name, observed, outcome string }{
		{"managed", "Managed", "acknowledged"},
		{"unmanaged", "UserInstalledApp", "not-confirmed-managed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, channel := prepare(t, tc.name)
			put(t, id, true, `,"removeOnUnassign":true`, http.StatusNoContent)
			readOption(t, id, true)
			put(t, id, false, `,"previewRemoval":true`, http.StatusConflict)
			install(t, id, channel)
			confirm := preview(t, id)
			if tc.name == "managed" {
				exec(`UPDATE access_assignments SET role='custom',custom_role_id=$3,limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, user, owner, removalRole)
				put(t, id, false, confirm, http.StatusForbidden)
				exec(`WITH restored AS (UPDATE access_assignments SET role='admin',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL WHERE user_id=$1 RETURNING id)
		DELETE FROM access_assignment_groups WHERE assignment_id IN (SELECT id FROM restored)`, user)
				exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, user)
				put(t, id, false, `,"previewRemoval":true`, http.StatusForbidden)
				put(t, id, false, confirm, http.StatusForbidden)
				exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, user)

				// A real group still covers this exact app, even though this
				// direct withdrawal already had a review before the group edit.
				group, kept := uuid.New(), uuid.New()
				if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
					if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Fixture kept coverage',1,$2,clock_timestamp(),clock_timestamp())`, group, user); err != nil {
						return err
					}
					_, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Fixture kept coverage',decode(repeat('01',32),'hex'),$2,clock_timestamp())`, group, user)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, id)
				exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,'STDQ',$4,$5,clock_timestamp())`, kept, unit.ID, adam, group, user)
				if body := put(t, id, false, `,"previewRemoval":true`, http.StatusConflict); !bytes.Contains(body, []byte(group.String())) {
					t.Fatalf("withdrawal preview did not identify the group keeping the app: %s", body)
				}
				put(t, id, false, confirm, http.StatusConflict)
				readOption(t, id, true)
				exec(`UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE id=$1`, kept)
				const otherAdam = "654321"
				exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,'com.example.other-app',clock_timestamp())`, otherAdam)
				exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES(gen_random_uuid(),$1,$2,'STDQ',$3,$4,clock_timestamp())`, unit.ID, otherAdam, group, user)

				second, otherDirect := uuid.New(), uuid.New()
				exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-second-library','{}')`, second)
				exec(`INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,'STDQ',$4,$5,clock_timestamp())`, otherDirect, second, adam, id, user)
				if body := put(t, id, false, `,"previewRemoval":true`, http.StatusConflict); !bytes.Contains(body, []byte(otherDirect.String())) {
					t.Fatalf("withdrawal preview did not identify the other direct assignment: %s", body)
				}
				put(t, id, false, confirm, http.StatusConflict)
				exec(`UPDATE mdm_apps_books_enrolment_assignments SET removed_at=clock_timestamp() WHERE unit_id=$1 AND enrolment_id=$2`, second, id)
				exec(`UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`, id)
				put(t, id, false, `,"previewRemoval":true`, http.StatusConflict)
				exec(`UPDATE mdm_issued_access_rights SET rights_mask=8191 WHERE enrolment_id=$1`, id)
				put(t, id, false, `,"confirmation":"`+string(bytes.Repeat([]byte{'0'}, 64))+`"`, http.StatusConflict)
				put(t, id, true, `,"removeOnUnassign":false`, http.StatusNoContent)
				readOption(t, id, false)
				put(t, id, true, `,"removeOnUnassign":true`, http.StatusNoContent)
				put(t, id, false, confirm, http.StatusConflict)
				confirm = preview(t, id)
			}
			if reply := poll(t, id, command.Result{Status: "Idle"}); reply.Command != nil {
				t.Fatalf("review or refusal sent a command: %+v", reply.Command)
			}
			var result appsbooks.RemovalReceipt
			body := put(t, id, false, confirm, http.StatusAccepted)
			if err := json.Unmarshal(body, &result); err != nil || result.RequestID == uuid.Nil || result.ChecksQueued != 1 || result.Skipped != 0 {
				t.Fatalf("incorrect removal receipt: %s (%v)", body, err)
			}
			put(t, id, false, confirm, http.StatusConflict)
			probe := poll(t, id, command.Result{Status: "Idle"})
			if probe.Command == nil || probe.Command.RequestType != "ManagedApplicationList" {
				t.Fatalf("expected management check, got %+v", probe.Command)
			}
			var checkWire struct {
				Command struct{ Identifiers []string }
			}
			if err := plist.Unmarshal(probe.Body, &checkWire); err != nil || len(checkWire.Command.Identifiers) != 1 || checkWire.Command.Identifiers[0] != bundle {
				t.Fatalf("probe did not target the exact app: %+v %v", checkWire, err)
			}
			raw, err := plist.Marshal(map[string]any{"Status": "Acknowledged", "CommandUUID": probe.Command.UUID, "UDID": channel,
				"ManagedApplicationList": map[string]any{bundle: map[string]string{"Status": tc.observed}, "com.example.other-app": map[string]string{"Status": "Managed"}}})
			if err != nil {
				t.Fatal(err)
			}
			remove := poll(t, id, command.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: raw})
			if tc.observed == "Managed" {
				var wire struct{ Command struct{ Identifier string } }
				if remove.Command == nil || remove.Command.RequestType != "RemoveApplication" || plist.Unmarshal(remove.Body, &wire) != nil || wire.Command.Identifier != bundle {
					t.Fatalf("expected exact uninstall command, got %+v / %+v", remove.Command, wire)
				}
				poll(t, id, command.Result{Status: "Acknowledged", CommandUUID: remove.Command.UUID})
			} else if remove.Command != nil {
				t.Fatalf("unmanaged app received command: %+v", remove.Command)
			}
			res := httptest.NewRecorder()
			router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, removals+result.RequestID.String()))
			var outcomes []appsbooks.RemovalOutcome
			if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &outcomes) != nil || len(outcomes) != 1 || outcomes[0].EnrolmentID != id || outcomes[0].State != tc.outcome {
				t.Fatalf("incorrect outcome: HTTP %d %s", res.Code, res.Body)
			}
		})
	}
	t.Run("opted-off and unconfirmed withdrawals", func(t *testing.T) {
		id, channel := prepare(t, "opted-off")
		exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, user)
		put(t, id, true, `,"removeOnUnassign":true`, http.StatusForbidden)
		put(t, id, true, "", http.StatusNoContent)
		exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, user)
		readOption(t, id, false)
		install(t, id, channel)
		put(t, id, false, `,"previewRemoval":true`, http.StatusConflict)
		put(t, id, false, "", http.StatusNoContent)
		put(t, id, true, `,"removeOnUnassign":true`, http.StatusNoContent)
		preview(t, id)
		put(t, id, false, "", http.StatusNoContent)
		if reply := poll(t, id, command.Result{Status: "Idle"}); reply.Command != nil {
			t.Fatalf("unconfirmed withdrawal sent a command: %+v", reply.Command)
		}
	})
	var audited, checks int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested' AND actor_user_id=$1 AND data->>'command'='RemoveApplication'), (SELECT count(*) FROM mdm_managed_app_removal_checks)`, user).Scan(&audited, &checks); err != nil || audited != 2 || checks != 2 {
		t.Fatalf("want one audit and check per confirmed withdrawal, got %d audits, %d checks: %v", audited, checks, err)
	}
	managedReply := func(t *testing.T, id uuid.UUID, channel string) command.Result {
		t.Helper()
		probe := poll(t, id, command.Result{Status: "Idle"})
		if probe.Command == nil || probe.Command.RequestType != "ManagedApplicationList" {
			t.Fatalf("last opted-in departure did not queue a management check: %+v", probe.Command)
		}
		var wire struct {
			CommandUUID string
			Command     struct{ RequestType string }
		}
		if err := plist.Unmarshal(probe.Body, &wire); err != nil || wire.Command.RequestType != "ManagedApplicationList" ||
			!canonicalid.Valid(wire.CommandUUID) || wire.CommandUUID != probe.Command.UUID {
			t.Fatalf("incorrect management check on the wire: %+v (%v)", wire, err)
		}
		raw, err := plist.Marshal(map[string]any{"Status": "Acknowledged", "CommandUUID": wire.CommandUUID, "UDID": channel,
			"ManagedApplicationList": map[string]any{bundle: map[string]string{"Status": "Managed"}}})
		if err != nil {
			t.Fatal(err)
		}
		return command.Result{Status: "Acknowledged", CommandUUID: wire.CommandUUID, Raw: raw}
	}
	t.Run("static roster exit from the last opted-in group", func(t *testing.T) {
		last, lastChannel := prepare(t, "group-last")
		overlap, overlapChannel := prepare(t, "group-overlap")
		off, offChannel := prepare(t, "group-off")
		stale, staleChannel := prepare(t, "group-stale")
		unknown, _ := prepare(t, "group-unknown")
		conflict, conflictChannel := prepare(t, "group-conflict")
		rejoined, rejoinedChannel := prepare(t, "group-rejoined")
		for id, channel := range map[uuid.UUID]string{last: lastChannel, overlap: overlapChannel, off: offChannel, stale: staleChannel, conflict: conflictChannel, rejoined: rejoinedChannel} {
			install(t, id, channel)
		}
		exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, staleChannel, uuid.New())
		groupRequest := func(path, name, key string, revision int, members ...uuid.UUID) *httptest.ResponseRecorder {
			t.Helper()
			if members == nil {
				members = []uuid.UUID{}
			}
			input := map[string]any{"name": name, "endpointIds": []uuid.UUID{}, "enrolmentIds": members}
			if revision != 0 {
				input["expectedRevision"] = revision
			}
			body, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			req := libraryGroupWrite(http.MethodPost, path, string(body))
			req.Header.Set("Idempotency-Key", "fixture-app-group-"+key)
			res := httptest.NewRecorder()
			router.ServeHTTP(res, req)
			return res
		}
		groupWrite := func(path, name, key string, revision int, members ...uuid.UUID) groups.MutationResult {
			t.Helper()
			status := http.StatusCreated
			if revision != 0 {
				status = http.StatusOK
			}
			res := groupRequest(path, name, key, revision, members...)
			var out struct{ Result groups.MutationResult }
			if res.Code != status || json.Unmarshal(res.Body.Bytes(), &out) != nil || out.Result.Group.ID == "" {
				t.Fatalf("group write HTTP %d, want %d: %s", res.Code, status, res.Body)
			}
			return out.Result
		}
		const groupPath = "/api/v1/device-groups"
		a := groupWrite(groupPath, "Fixture opted group", "create-opted", 0, last, overlap, stale, unknown, conflict, rejoined).Group.ID
		b := groupWrite(groupPath, "Fixture default group", "create-default", 0, overlap, off).Group.ID
		exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES(gen_random_uuid(),$1,'conflict','none','{}',decode(repeat('01',32),'hex'),clock_timestamp())`, conflictChannel)
		putGroups := func(removal string, want int) {
			t.Helper()
			res := httptest.NewRecorder()
			body := fmt.Sprintf(`{"unitId":%q,"adamId":%q,"pricingParam":"STDQ","groupIds":[%q,%q]%s}`, unit.ID, adam, a, b, removal)
			router.ServeHTTP(res, libraryGroupWrite(http.MethodPut, assignments, body))
			if res.Code != want {
				t.Fatalf("group assignment HTTP %d, want %d: %s", res.Code, want, res.Body)
			}
		}
		readGroups := func(wantA bool) {
			t.Helper()
			res := httptest.NewRecorder()
			router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, assignments))
			var read appsbooks.AssignmentRead
			if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &read) != nil {
				t.Fatalf("read group option HTTP %d: %s", res.Code, res.Body)
			}
			got := map[string]bool{}
			for _, item := range read.Items {
				if item.UnitID == unit.ID && item.AdamID == adam && item.PricingParam == "STDQ" {
					for _, group := range item.Groups {
						got[group.GroupID] = group.RemoveOnUnassign
					}
				}
			}
			if len(got) != 2 || got[a] != wantA || got[b] {
				t.Fatalf("remove when unassigned flags = %+v", got)
			}
		}
		putGroups("", http.StatusNoContent)
		readGroups(false)
		putGroups(fmt.Sprintf(`,"removeOnUnassignGroupIds":[%q]`, uuid.New()), http.StatusBadRequest)
		putGroups(fmt.Sprintf(`,"removeOnUnassignGroupIds":[%q]`, a), http.StatusNoContent)
		putGroups("", http.StatusNoContent)
		readGroups(true)
		afterScopeRead = func() {
			exec(`UPDATE access_assignments SET role='custom',custom_role_id=$3,limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, user, owner, removalRole)
		}
		res := groupRequest(groupPath+"/"+a+"/revisions", "Fixture opted group", "exit-opted", 1)
		if afterScopeRead != nil || res.Code != http.StatusForbidden {
			t.Fatalf("late scope restriction: HTTP %d, want transaction refusal: %s", res.Code, res.Body)
		}
		if reply := poll(t, last, command.Result{Status: "Idle"}); reply.Command != nil {
			t.Fatalf("refused roster edit queued a removal check: %+v", reply.Command)
		}
		exec(`WITH restored AS (UPDATE access_assignments SET role='admin',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL WHERE user_id=$1 RETURNING id)
		DELETE FROM access_assignment_groups WHERE assignment_id IN (SELECT id FROM restored)`, user)
		if saved := groupWrite(groupPath+"/"+a+"/revisions", "Fixture opted group", "exit-opted", 1); saved.Replayed || saved.Revision.Revision != 2 {
			t.Fatalf("refused roster edit saved a revision or receipt: %+v", saved)
		}
		if replay := groupWrite(groupPath+"/"+a+"/revisions", "Fixture opted group", "exit-opted", 1); !replay.Replayed {
			t.Fatal("replayed roster edit produced a new revision")
		}
		groupWrite(groupPath+"/"+b+"/revisions", "Fixture default group", "exit-default", 1)
		for _, id := range []uuid.UUID{off, overlap, stale, unknown, conflict} {
			if reply := poll(t, id, command.Result{Status: "Idle"}); reply.Command != nil {
				t.Fatalf("ineligible departure sent a command to %s: %+v", id, reply.Command)
			}
		}
		rejoin := managedReply(t, rejoined, rejoinedChannel)
		groupWrite(groupPath+"/"+b+"/revisions", "Fixture default group", "rejoin-default", 2, rejoined)
		if reply := poll(t, rejoined, rejoin); reply.Command != nil {
			t.Fatalf("group gained after queuing the check did not block uninstall: %+v", reply.Command)
		}
		probe := managedReply(t, last, lastChannel)
		remove := poll(t, last, probe)
		var wire struct{ Command struct{ Identifier string } }
		if remove.Command == nil || remove.Command.RequestType != "RemoveApplication" || plist.Unmarshal(remove.Body, &wire) != nil || wire.Command.Identifier != bundle {
			t.Fatalf("expected exact uninstall command, got %+v / %+v", remove.Command, wire)
		}
		poll(t, last, command.Result{Status: "Acknowledged", CommandUUID: remove.Command.UUID})
		res = httptest.NewRecorder()
		router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, removals+probe.CommandUUID))
		var outcomes []appsbooks.RemovalOutcome
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &outcomes) != nil || len(outcomes) != 1 || outcomes[0].EnrolmentID != last || outcomes[0].State != "acknowledged" {
			t.Fatalf("group exit outcome HTTP %d %s", res.Code, res.Body)
		}
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested' AND actor_user_id=$1 AND subject_id=$2 AND data->>'commandUuid'=$3 AND data->>'command'='RemoveApplication'`, user, last, probe.CommandUUID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("group exit was not audited once under the revising actor: count=%d err=%v", count, err)
		}
	})
	t.Run("withdrawing an opted-in static assignment", func(t *testing.T) {
		last, lastChannel := prepare(t, "withdraw-last")
		overlap, overlapChannel := prepare(t, "withdraw-overlap")
		off, offChannel := prepare(t, "withdraw-off")
		withoutRight, withoutRightChannel := prepare(t, "withdraw-without-right")
		for id, channel := range map[uuid.UUID]string{last: lastChannel, overlap: overlapChannel, off: offChannel, withoutRight: withoutRightChannel} {
			install(t, id, channel)
		}
		exec(`UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`, withoutRight)
		createGroup := func(name string, members ...uuid.UUID) string {
			t.Helper()
			body, err := json.Marshal(map[string]any{"name": name, "endpointIds": []uuid.UUID{}, "enrolmentIds": members})
			if err != nil {
				t.Fatal(err)
			}
			req := libraryGroupWrite(http.MethodPost, "/api/v1/device-groups", string(body))
			req.Header.Set("Idempotency-Key", "fixture-app-"+name)
			res := httptest.NewRecorder()
			router.ServeHTTP(res, req)
			var out struct{ Result groups.MutationResult }
			if res.Code != http.StatusCreated || json.Unmarshal(res.Body.Bytes(), &out) != nil || out.Result.Group.ID == "" {
				t.Fatalf("group create HTTP %d: %s", res.Code, res.Body)
			}
			return out.Result.Group.ID
		}
		old := createGroup("withdraw-opted-group", last, overlap, withoutRight)
		defaultOff := createGroup("withdraw-default-group", off)
		replacement := createGroup("withdraw-replacement-group", overlap)
		putGroups := func(ids, optIn []string, want int) {
			t.Helper()
			payload := map[string]any{"unitId": unit.ID, "adamId": adam, "pricingParam": "STDQ", "groupIds": ids}
			if optIn != nil {
				payload["removeOnUnassignGroupIds"] = optIn
			}
			body, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			res := httptest.NewRecorder()
			router.ServeHTTP(res, libraryGroupWrite(http.MethodPut, assignments, string(body)))
			if res.Code != want {
				t.Fatalf("group assignment HTTP %d, want %d: %s", res.Code, want, res.Body)
			}
		}
		putGroups([]string{old, defaultOff}, []string{old}, http.StatusNoContent)
		exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, user)
		putGroups([]string{replacement}, nil, http.StatusForbidden)
		if reply := poll(t, last, command.Result{Status: "Idle"}); reply.Command != nil {
			t.Fatalf("refused withdrawal queued a check: %+v", reply.Command)
		}
		exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, user)
		putGroups([]string{replacement}, nil, http.StatusNoContent)
		putGroups([]string{replacement}, nil, http.StatusNoContent) // Retry; no second removal.
		for _, id := range []uuid.UUID{off, overlap, withoutRight} {
			if reply := poll(t, id, command.Result{Status: "Idle"}); reply.Command != nil {
				t.Fatalf("ineligible withdrawal queued a check for %s: %+v", id, reply.Command)
			}
		}
		probe := managedReply(t, last, lastChannel)
		remove := poll(t, last, probe)
		var wire struct{ Command struct{ Identifier string } }
		if remove.Command == nil || remove.Command.RequestType != "RemoveApplication" || plist.Unmarshal(remove.Body, &wire) != nil || wire.Command.Identifier != bundle {
			t.Fatalf("expected exact uninstall command, got %+v / %+v", remove.Command, wire)
		}
		if reply := poll(t, last, command.Result{Status: "Acknowledged", CommandUUID: remove.Command.UUID}); reply.Command != nil {
			t.Fatalf("withdrawal or retry queued an additional command: %+v", reply.Command)
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, removals+probe.CommandUUID))
		var outcomes []appsbooks.RemovalOutcome
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &outcomes) != nil || len(outcomes) != 1 || outcomes[0].EnrolmentID != last || outcomes[0].State != "acknowledged" {
			t.Fatalf("group withdrawal outcome HTTP %d: %s", res.Code, res.Body)
		}
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested' AND actor_user_id=$1 AND subject_id=$2 AND data->>'commandUuid'=$3 AND data->>'command'='RemoveApplication'`, user, last, probe.CommandUUID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("withdrawal did not record the actor and check UUID: count=%d err=%v", count, err)
		}
	})
	t.Run("dynamic roster exit", func(t *testing.T) {
		ids := map[string]uuid.UUID{}
		channels := map[string]string{}
		for _, name := range []string{"last", "covered", "unknown", "expired", "generation", "rejoin", "lost", "rule", "missing", "schedule", "dispatch", "scope", "retry", "licence", "demoted", "demoted-retry", "late", "late-retry", "agent", "same-poll-false", "same-poll-true", "changed-retry", "changed-reoffer",
			"schedule-retry", "schedule-fact", "schedule-expiry", "schedule-withdrawn", "schedule-unknown", "schedule-stale", "schedule-absent", "schedule-no-choice"} {
			id, channel := prepare(t, "dynamic-"+name)
			ids[name], channels[name] = id, channel
			install(t, id, channel)
		}
		signed := map[uuid.UUID]exitConnect{}
		trace := &exitAttemptTrace{observer: pool, armed: make(chan uuid.UUID, 1), result: make(chan error, 1)}
		cfg := pool.Config().Copy()
		cfg.ConnConfig.Tracer = trace
		traced, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(traced.Close)
		custody := exitDispatchCustody(t, pool)
		for _, name := range []string{"late", "late-retry"} {
			signed[ids[name]] = newExitConnect(t, traced, channels[name], custody)
		}
		for _, name := range []string{"last", "dispatch", "scope", "retry", "licence", "demoted", "demoted-retry", "agent", "same-poll-false", "same-poll-true", "changed-retry", "changed-reoffer", "covered", "unknown", "expired", "generation", "rejoin", "lost", "rule", "missing", "schedule",
			"schedule-retry", "schedule-fact", "schedule-expiry", "schedule-withdrawn", "schedule-unknown", "schedule-stale", "schedule-absent", "schedule-no-choice"} {
			signed[ids[name]] = newExitConnect(t, pool, channels[name], custody)
		}
		original := poll
		defer func() { poll = original }()
		poll = func(t *testing.T, id uuid.UUID, input command.Result) command.Reply {
			t.Helper()
			if c, ok := signed[id]; ok {
				reply, err := c.send(ctx, input)
				if err != nil {
					t.Fatal(err)
				}
				return reply
			}
			return original(t, id, input)
		}
		put(t, ids["covered"], true, "", http.StatusNoContent)
		group, err := groupService.Create(ctx, groups.CreateInput{UserID: user.String(), SessionID: sid.String(), Name: "Fixture dynamic removal", IdempotencyDigest: bytes.Repeat([]byte{0x33}, 32), RequestFingerprint: bytes.Repeat([]byte{0x34}, 32)})
		if err != nil {
			t.Fatal(err)
		}
		gid := group.Group.ID
		other, err := groupService.Create(ctx, groups.CreateInput{UserID: user.String(), SessionID: sid.String(), Name: "Fixture retained static coverage", IdempotencyDigest: bytes.Repeat([]byte{0x35}, 32), RequestFingerprint: bytes.Repeat([]byte{0x36}, 32)})
		if err != nil {
			t.Fatal(err)
		}
		rulePath := "/api/v1/device-groups/" + gid + "/rule"
		write := func(method, path, body string, want int) {
			t.Helper()
			res := httptest.NewRecorder()
			router.ServeHTTP(res, libraryGroupWrite(method, path, body))
			if res.Code != want {
				t.Fatalf("%s HTTP %d, want %d: %s", path, res.Code, want, res.Body)
			}
		}
		const rule = `{"predicate":{"fact":"supervised","op":"equals","value":"true"}}`
		write(http.MethodPost, rulePath, rule, http.StatusOK)
		evaluate := func() { t.Helper(); write(http.MethodPost, rulePath+"/evaluate", "{}", http.StatusOK) }
		scheduled := func() {
			t.Helper()
			if _, err := groupService.EvaluateScheduled(ctx); err != nil {
				t.Fatal(err)
			}
		}
		readVerdict := func(name, want string) (int64, time.Time) {
			t.Helper()
			var revision int64
			var evaluated time.Time
			var verdict string
			var bound bool
			err := pool.QueryRow(ctx, `SELECT v.group_revision,v.evaluated_at,v.verdict,
 v.group_revision=g.current_revision AND v.authentication_generation=d.authentication_generation
 AND v.evaluated_at>=r.updated_at AND v.rule_digest=sha256(convert_to(r.rule::text,'UTF8'))
 AND CASE WHEN v.verdict='unknown' THEN v.valid_until<=clock_timestamp() ELSE v.valid_until>clock_timestamp() END
 FROM device_group_enrolment_verdicts v JOIN device_groups g ON g.id=v.group_id
 JOIN device_group_rules r ON r.group_id=g.id JOIN mdm_enrolments e ON e.id=v.enrolment_id
 JOIN mdm_devices d USING(device_channel_id) WHERE v.group_id=$1 AND v.enrolment_id=$2`, gid, ids[name]).Scan(&revision, &evaluated, &verdict, &bound)
			if err != nil || verdict != want || !bound {
				t.Fatalf("mounted evaluation did not persist current %s verdict for %s: verdict=%q bound=%t err=%v", want, name, verdict, bound, err)
			}
			return revision, evaluated
		}
		evaluate()
		readVerdict("last", "true")
		write(http.MethodPut, assignments, fmt.Sprintf(`{"unitId":%q,"adamId":%q,"pricingParam":"STDQ","groupIds":[%q,%q],"removeOnUnassignGroupIds":[%q]}`, unit.ID, adam, gid, other.Group.ID, gid), http.StatusNoContent)
		exec(`UPDATE device_group_enrolment_verdicts SET valid_until=evaluated_at+interval '1 microsecond' WHERE group_id=$1 AND enrolment_id=$2`, gid, ids["expired"])
		exec(`DELETE FROM device_group_enrolment_verdicts WHERE group_id=$1 AND enrolment_id=$2`, gid, ids["missing"])
		exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channels["generation"])
		for name, id := range ids {
			if !strings.HasPrefix(name, "schedule") && name != "agent" {
				exec(`UPDATE mdm_enrolments SET supervised=CASE WHEN $2 THEN NULL ELSE false END WHERE id=$1`, id, name == "unknown")
			}
		}
		evaluate()
		rev, before := readVerdict("last", "false")
		_, unknownBefore := readVerdict("unknown", "unknown")
		evaluate()
		if unchanged, after := readVerdict("last", "false"); unchanged != rev || !after.After(before) {
			t.Fatal("unchanged roster did not refresh its false verdict at the same revision")
		}
		if unchanged, after := readVerdict("unknown", "unknown"); unchanged != rev || !after.After(unknownBefore) {
			t.Fatal("unchanged roster did not refresh its unknown verdict at the same revision")
		}
		idle := func(name string) {
			t.Helper()
			if got := poll(t, ids[name], command.Result{Status: "Idle"}); got.Command != nil {
				t.Fatalf("%s received unexpected command: %+v", name, got.Command)
			}
		}
		for _, name := range []string{"covered", "unknown", "expired", "generation", "missing"} {
			idle(name)
		}
		probe := func(name string) command.Result { t.Helper(); return managedReply(t, ids[name], channels[name]) }
		// A normal install reconciliation retires the row after loss of
		// coverage. This must not invalidate its earlier acknowledgement.
		exec(`UPDATE mdm_apps_books_installs SET retired_at=clock_timestamp() WHERE enrolment_id=$1`, ids["last"])
		last := probe("last")
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_current_dynamic_removal_checks c JOIN mdm_enrolment_queue q ON q.id=c.queue_id JOIN audit_events a ON a.subject_id=q.enrolment_id WHERE c.group_id=$1 AND q.enrolment_id=$2 AND a.actor_user_id=$3 AND a.data->>'commandUuid'=$4 AND a.data->>'command'='RemoveApplication'`, gid, ids["last"], user, last.CommandUUID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("want one current audited exit: %d %v", count, err)
		}
		if _, err := signed[ids["retry"]].send(ctx, last); err == nil || err.Error() != "signed Connect HTTP 400" {
			t.Fatalf("wrong signer accepted or unexpected refusal: %v", err)
		}
		remove := poll(t, ids["last"], last)
		var wire struct{ Command struct{ Identifier string } }
		if remove.Command == nil || remove.Command.RequestType != "RemoveApplication" || plist.Unmarshal(remove.Body, &wire) != nil || wire.Command.Identifier != bundle {
			t.Fatalf("expected exact dynamic uninstall: %+v", remove.Command)
		}
		if next := poll(t, ids["last"], command.Result{Status: "Acknowledged", CommandUUID: remove.Command.UUID}); next.Command != nil {
			t.Fatalf("duplicate check: %+v", next.Command)
		}
		// Acknowledge DeviceInformation while the removal is next. Its fact is
		// written by this very signed request, not by a scheduler or fixture.
		for _, name := range []string{"same-poll-false", "same-poll-true"} {
			answer := probe(name)
			id, channel := ids[name], channels[name]
			infoID := uuid.NewString()
			fresh := name == "same-poll-true"
			payload, err := plist.Marshal(map[string]any{"CommandUUID": infoID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"IsSupervised"}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: id, UUID: infoID, RequestType: "DeviceInformation", Raw: payload, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			if got := poll(t, id, answer); got.Command == nil || got.Command.UUID != infoID {
				t.Fatalf("expected DeviceInformation ahead of removal, got %+v", got.Command)
			}
			var checkCurrent bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_managed_app_removal_checks a JOIN mdm_current_dynamic_removal_checks v ON v.queue_id=a.queue_id WHERE a.request_id=$1 AND a.removal_queue_id IS NOT NULL)`, answer.CommandUUID).Scan(&checkCurrent); err != nil || !checkCurrent {
				t.Fatalf("expected a current exit and queued removal before signed DeviceInformation reply: %v", err)
			}
			raw, err := plist.Marshal(map[string]any{"UDID": channel, "CommandUUID": infoID, "Status": "Acknowledged", "QueryResponses": map[string]any{"IsSupervised": fresh}})
			if err != nil {
				t.Fatal(err)
			}
			got := poll(t, id, command.Result{Status: "Acknowledged", CommandUUID: infoID, Raw: raw})
			if fresh && got.Command != nil {
				t.Fatalf("same signed Connect offered %s after a contradictory device fact", got.Command.RequestType)
			}
			if !fresh && (got.Command == nil || got.Command.RequestType != "RemoveApplication") {
				t.Fatalf("same signed Connect refused a still-current exit: %+v", got.Command)
			}
			var supervised bool
			if err := pool.QueryRow(ctx, `SELECT supervised FROM mdm_enrolments WHERE id=$1`, id).Scan(&supervised); err != nil || supervised != fresh {
				t.Fatalf("signed Connect did not persist its DeviceInformation fact: %v", err)
			}
			readVerdict(name, "false") // no scheduled evaluation changed the stored verdict
		}
		for _, name := range []string{"changed-retry", "changed-reoffer"} {
			id := ids[name]
			initial := poll(t, id, probe(name))
			if initial.Command == nil || initial.Command.RequestType != "RemoveApplication" {
				t.Fatalf("expected current removal before %s: %+v", name, initial.Command)
			}
			if name == "changed-retry" {
				if got := poll(t, id, command.Result{Status: "NotNow", CommandUUID: initial.Command.UUID}); got.Command != nil {
					t.Fatal("NotNow sent a command")
				}
			}
			exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, id)
			if got := poll(t, id, command.Result{Status: "Idle"}); got.Command != nil {
				t.Fatalf("%s offered %s against a newer fact", name, got.Command.RequestType)
			}
			readVerdict(name, "false")
		}
		// The issuing user is still active and unscoped after demotion.
		firstAnswer := probe("demoted")
		reoffer := ids["demoted-retry"]
		firstOffer := poll(t, reoffer, probe("demoted-retry"))
		if firstOffer.Command == nil || firstOffer.Command.RequestType != "RemoveApplication" {
			t.Fatalf("missing original offer: %+v", firstOffer.Command)
		}
		exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, user)
		if got := poll(t, ids["demoted"], firstAnswer); got.Command != nil {
			t.Errorf("demoted actor still issued %s", got.Command.RequestType)
		}
		if got := poll(t, reoffer, command.Result{Status: "Idle"}); got.Command != nil {
			t.Errorf("demoted actor still re-offered %s", got.Command.RequestType)
		}
		exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, user)

		// Hold the uninstall behind another command so that the last send
		// decision sees an expiry after the authenticated management reply.
		dispatch := probe("dispatch")
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			id := ids["dispatch"]
			scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				return err
			}
			_, err = command.QueueManagedAppInstall(ctx, tx, scope, id, json.RawMessage(`{"iTunesStoreID":654321}`), time.Now().UTC())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		hold := poll(t, ids["dispatch"], dispatch)
		if hold.Command == nil || hold.Command.RequestType != "InstallApplication" {
			t.Fatalf("expected intervening command, got %+v", hold.Command)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_managed_app_removal_checks WHERE request_id=$1 AND removal_queue_id IS NOT NULL`, dispatch.CommandUUID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("expected a pending removal, got %d: %v", count, err)
		}
		expireIntactExit(t, pool, gid, ids["dispatch"])
		if reply := poll(t, ids["dispatch"], command.Result{Status: "Acknowledged", CommandUUID: hold.Command.UUID}); reply.Command != nil {
			t.Fatalf("expired exit dispatched: %+v", reply.Command)
		}
		queueOther := func(id uuid.UUID) uuid.UUID {
			t.Helper()
			var q uuid.UUID
			if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
				if err != nil {
					return err
				}
				q, err = command.QueueManagedAppInstall(ctx, tx, scope, id, json.RawMessage(`{"iTunesStoreID":654321}`), time.Now().UTC())
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return q
		}
		for _, name := range []string{"late", "late-retry"} {
			id := ids[name]
			answer := probe(name)
			input := command.Result{Status: "Idle"}
			wantAttempts := 0
			if name == "late" {
				queueOther(id)
				intervening := poll(t, id, answer)
				if intervening.Command == nil || intervening.Command.RequestType != "InstallApplication" {
					t.Fatal("expected command ahead of removal")
				}
				input = command.Result{Status: "Acknowledged", CommandUUID: intervening.Command.UUID}
			} else {
				originalOffer := poll(t, id, answer)
				if originalOffer.Command == nil || originalOffer.Command.RequestType != "RemoveApplication" {
					t.Fatal("missing original removal")
				}
				notNow := command.Result{Status: "NotNow", CommandUUID: originalOffer.Command.UUID}
				if reply := poll(t, id, notNow); reply.Command != nil {
					t.Fatal("NotNow sent a command")
				}
				again := poll(t, id, input)
				if again.Command == nil || again.Command.UUID != originalOffer.Command.UUID || !bytes.Equal(again.Body, originalOffer.Body) {
					t.Fatal("current retry did not return the identical removal")
				}
				if reply := poll(t, id, notNow); reply.Command != nil {
					t.Fatal("second NotNow sent a command")
				}
				wantAttempts = 2
			}
			expiring := queueOther(id)
			successor := queueOther(id)
			var q uuid.UUID
			var sent *time.Time
			var attempts int
			if err := pool.QueryRow(ctx, `SELECT q.id,q.sent_at,q.attempts FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.removal_queue_id WHERE a.request_id=$1 AND q.state='queued'`, answer.CommandUUID).Scan(&q, &sent, &attempts); err != nil || attempts != wantAttempts || (sent == nil) != (wantAttempts == 0) {
				t.Fatalf("%s initial journal: %d %v %v", name, attempts, sent, err)
			}
			// Use the very same deadline. The trace proves both were live at
			// the tentative send and waits until both have expired.
			exec(`WITH deadline AS (
 UPDATE device_group_enrolment_verdicts SET valid_until=clock_timestamp()+interval '1 second'
 WHERE group_id=$1 AND enrolment_id=$2 RETURNING valid_until
 ) UPDATE mdm_commands c SET expires_at=deadline.valid_until
 FROM mdm_enrolment_queue q CROSS JOIN deadline WHERE q.id=$3 AND c.id=q.command_id`, gid, id, expiring)
			trace.armed <- q
			next := poll(t, id, input)
			select {
			case err := <-trace.result:
				if err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("did not reach removal send while current")
			}
			var preserved bool
			if err := pool.QueryRow(ctx, `SELECT q.state='failed' AND q.attempts=$2 AND q.sent_at IS NOT DISTINCT FROM $3::timestamptz AND a.refusal='blocked' FROM mdm_enrolment_queue q JOIN mdm_managed_app_removal_checks a ON a.removal_queue_id=q.id WHERE q.id=$1`, q, attempts, sent).Scan(&preserved); err != nil || !preserved {
				t.Errorf("%s late refusal changed send journal: %v", name, err)
			}
			var expiredUUID string
			var expired, unsent bool
			if err := pool.QueryRow(ctx, `SELECT c.command_uuid,c.expires_at<=clock_timestamp(),q.attempts=0 AND q.sent_at IS NULL
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.id=$1`, expiring).Scan(&expiredUUID, &expired, &unsent); err != nil || !expired {
				t.Fatalf("%s successor did not expire during the wait: %v", name, err)
			}
			if !unsent || next.Command != nil && next.Command.UUID == expiredUUID {
				t.Errorf("%s offered a successor that expired during the wait", name)
			}
			var expected string
			if err := pool.QueryRow(ctx, `SELECT c.command_uuid FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.id=$1 AND q.state='in_flight' AND q.attempts=1`, successor).Scan(&expected); err != nil || next.Command == nil || next.Command.UUID != expected {
				t.Errorf("%s late refusal did not advance to successor: %v", name, err)
			}
		}
		retry := ids["retry"]
		initial := poll(t, retry, probe("retry"))
		if initial.Command == nil || initial.Command.RequestType != "RemoveApplication" {
			t.Fatalf("first offer: %+v", initial.Command)
		}
		if reply := poll(t, retry, command.Result{CommandUUID: initial.Command.UUID, Status: "NotNow"}); reply.Command != nil {
			t.Fatalf("NotNow sent %+v", reply.Command)
		}
		// A previously covered bundle is still reconciled on every poll, even
		// after its configuration was cleared. No Settings command is due.
		exec(`INSERT INTO mdm_app_config_targets(enrolment_id,authentication_generation,bundle_identifier,ddm_conflict)
 SELECT e.id,d.authentication_generation,$2,false FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, retry, bundle)
		// Commit a pure roster addition while Connect is trying to re-offer
		// the uninstall. No lifecycle lock is taken by this roster writer.
		signed[retry].duringPublication(t, pool, command.Result{Status: "Idle"}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,protected_target_eligible,previous_revision) VALUES($1,2,'Fixture retained static coverage',decode(repeat('03',32),'hex'),$2,clock_timestamp(),true,1)`, other.Group.ID, user); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, other.Group.ID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,2,$2)`, other.Group.ID, retry); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=2 WHERE id=$1`, other.Group.ID)
			return err
		}, bundle)
		// Prove this signed poll path actually takes the bundle lock. Skipping
		// reconciliation altogether must not satisfy the ordering assertion.
		signed[retry].duringWrite(t, pool, command.Result{Status: "Idle"}, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('mdm.app-configuration:' || $1::text,0))`, bundle)
			return err
		}, "")
		limited := probe("scope")
		signed[ids["scope"]].duringPublication(t, pool, limited, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, user); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE access_assignments SET role='custom',custom_role_id=$3,limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, user, owner, removalRole)
			return err
		}, "")
		exec(`WITH restored AS (UPDATE access_assignments SET role='admin',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL WHERE user_id=$1 RETURNING id)
		DELETE FROM access_assignment_groups WHERE assignment_id IN (SELECT id FROM restored)`, user)
		// A release from an earlier enrolment can reserve the same serial
		// without touching this enrolment or the group writer lease.
		licence := ids["licence"]
		offer := poll(t, licence, probe("licence"))
		if offer.Command == nil || offer.Command.RequestType != "RemoveApplication" {
			t.Fatalf("expected in-flight removal: %+v", offer.Command)
		}
		signed[licence].duringWrite(t, pool, command.Result{Status: "Idle"}, func(tx pgx.Tx) error {
			return appsbooks.PrepareTx(ctx, tx, uuid.MustParse(unit.ID), uuid.New(), appsbooks.Disassociate, []appsbooks.Assignment{{AdamID: adam, PricingParam: "STDQ", SerialNumber: channels["licence"]}})
		}, "")
		// Exercise the same admitted use and domain audit binding as the
		// agent route. The Owner remains active when the credential is revoked.
		tokenID, useID := uuid.New(), uuid.New()
		exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'dynamic removal fixture',sha256(convert_to($1::uuid::text,'UTF8')),$2,clock_timestamp(),clock_timestamp()+interval '1 hour')`, tokenID, owner)
		exec(`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, tokenID)
		exec(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'group-evaluate',clock_timestamp())`, useID, owner, tokenID)
		agent := auth.Session{UserID: owner.String(), AgentGrant: &auth.AgentGrant{TokenID: tokenID, UseID: useID, Capability: authz.DeviceGroupsManage}}
		agentCtx := audit.WithAgentUse(auth.WithAdmittedAgent(ctx, agent), useID)
		exec(`UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, ids["agent"])
		if _, _, err := groupService.Evaluate(agentCtx, groups.EvaluateInput{UserID: owner.String(), GroupID: gid, TriggerKind: "on-demand"}); err != nil {
			t.Fatal(err)
		}
		agentOffer := poll(t, ids["agent"], probe("agent"))
		if agentOffer.Command == nil || agentOffer.Command.RequestType != "RemoveApplication" {
			t.Fatal("valid agent exit did not dispatch")
		}
		exec(`UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=$2 WHERE id=$1`, tokenID, owner)
		if got := poll(t, ids["agent"], command.Result{Status: "Idle"}); got.Command != nil {
			t.Errorf("revoked grant re-offered %s", got.Command.RequestType)
		}
		lost, rejoin, replaced := probe("lost"), probe("rejoin"), probe("rule")
		exec(`UPDATE mdm_enrolments SET supervised=NULL WHERE id=$1`, ids["lost"])
		scheduled() // unchanged roster must still invalidate the exit
		blocked := func(name string, answer command.Result) {
			t.Helper()
			if got := poll(t, ids[name], answer); got.Command != nil {
				t.Fatalf("%s received uninstall: %+v", name, got.Command)
			}
		}
		blocked("lost", lost)
		exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, ids["rejoin"])
		exec(`UPDATE mdm_enrolments SET supervised=false WHERE id=ANY($1::uuid[])`, []uuid.UUID{ids["schedule"], ids["unknown"], ids["lost"]})
		scheduled()
		// The schedule queues the exit it proved: the assignment asked for
		// removal. A later authorised evaluation finds that exit spent.
		scheduledProbe := probe("schedule")
		blocked("rejoin", rejoin)
		evaluate()
		idle("unknown")
		idle("lost")
		idle("last")
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_managed_app_removal_checks c JOIN mdm_enrolment_queue q ON q.id=c.queue_id WHERE q.enrolment_id=$1`, ids["schedule"]).Scan(&count); err != nil || count != 1 {
			t.Fatalf("authorised evaluation queued a scheduled exit again: %d %v", count, err)
		}
		// Ending the overlapping direct assignment without requesting removal
		// must not revive the earlier, covered dynamic departure.
		put(t, ids["covered"], false, "", http.StatusNoContent)
		evaluate()
		idle("covered")
		write(http.MethodPost, rulePath, `{"predicate":{"fact":"supervised","op":"equals","value":"false"}}`, http.StatusOK)
		write(http.MethodPost, rulePath, rule, http.StatusOK)
		evaluate()
		blocked("rule", replaced)
		blocked("schedule", scheduledProbe)

		// From here the schedule is the only trigger. Nobody evaluates the
		// rule on demand, so no session or agent credential is in reach. The
		// assignment gets an author of its own, apart from the rule's editor.
		exec(`UPDATE mdm_apps_books_group_assignments SET assigned_by_user_id=$2 WHERE group_id=$1 AND removed_at IS NULL`, gid, owner)
		scheduled()
		flip := func(state any, names ...string) {
			t.Helper()
			for _, name := range names {
				exec(`UPDATE mdm_enrolments SET supervised=$2 WHERE id=$1`, ids[name], state)
			}
		}
		queuedNames := []string{"schedule-retry", "schedule-fact", "schedule-expiry", "schedule-withdrawn"}
		unproven := []string{"schedule-unknown", "schedule-stale", "schedule-absent"}
		exec(`UPDATE device_group_enrolment_verdicts SET valid_until=evaluated_at+interval '1 microsecond' WHERE group_id=$1 AND enrolment_id=$2`, gid, ids["schedule-stale"])
		exec(`DELETE FROM device_group_enrolment_verdicts WHERE group_id=$1 AND enrolment_id=$2`, gid, ids["schedule-absent"])
		flip(false, append([]string{"schedule-stale", "schedule-absent"}, queuedNames...)...)
		flip(nil, "schedule-unknown")
		scheduled()
		for _, name := range unproven {
			idle(name)
		}
		answers := map[string]command.Result{}
		for _, name := range queuedNames {
			answers[name] = probe(name)
			// The control plane is the actor. The record names the one assignment
			// that asked for removal and its author, who isn't the rule's editor.
			var system, personal int
			if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='mdm.apps-books.removal-queued' AND actor_user_id IS NULL AND actor_device_id IS NULL AND data->>'adamId'=$3 AND data->>'reason'='unassigned'),
 count(*) FILTER (WHERE event_type='mdm.remote-operation.requested' OR actor_user_id IS NOT NULL)
 FROM audit_events WHERE subject_id=$1 AND data->>'commandUuid'=$2`, ids[name], answers[name].CommandUUID, adam).Scan(&system, &personal); err != nil || system != 1 || personal != 0 {
				t.Fatalf("%s: want one audit record and no person named as actor: system=%d personal=%d err=%v", name, system, personal, err)
			}
			var named bool
			if err := pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(ev.data->'schemaVersion'='2'::jsonb AND a.group_id=$3::uuid AND a.remove_on_unassign AND a.removed_at IS NULL
  AND ev.data->>'assignedByUserId'=a.assigned_by_user_id::text AND a.assigned_by_user_id=$4 AND rule.created_by_user_id=$5)
 FROM audit_events ev JOIN mdm_apps_books_group_assignments a ON a.id::text=ev.data->>'assignmentId' AND a.group_id::text=ev.data->>'groupId'
 JOIN device_group_rules rule ON rule.group_id=a.group_id
 WHERE ev.event_type='mdm.apps-books.removal-queued' AND ev.subject_id=$1 AND ev.data->>'commandUuid'=$2`, ids[name], answers[name].CommandUUID, gid, owner, user).Scan(&named); err != nil || !named {
				t.Fatalf("%s: the audit record does not name the assignment and its author: %v", name, err)
			}
		}
		// The exit stays proven on the next run, and is queued only once.
		scheduled()
		for _, name := range unproven {
			idle(name)
		}
		all := make([]uuid.UUID, 0, len(queuedNames)+len(unproven))
		for _, name := range append(append([]string{}, queuedNames...), unproven...) {
			all = append(all, ids[name])
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_managed_app_removal_checks c JOIN mdm_enrolment_queue q ON q.id=c.queue_id WHERE q.enrolment_id=ANY($1::uuid[])`, all).Scan(&count); err != nil || count != len(queuedNames) {
			t.Fatalf("want one check for each proven exit and none for the others, got %d: %v", count, err)
		}
		// A retry is checked again like the first offer: it is repeated while
		// the exit holds and withheld once a newer device fact contradicts it.
		again := ids["schedule-retry"]
		first := poll(t, again, answers["schedule-retry"])
		if first.Command == nil || first.Command.RequestType != "RemoveApplication" || plist.Unmarshal(first.Body, &wire) != nil || wire.Command.Identifier != bundle {
			t.Fatalf("scheduled exit did not send the exact uninstall: %+v", first.Command)
		}
		notNow := command.Result{Status: "NotNow", CommandUUID: first.Command.UUID}
		if reply := poll(t, again, notNow); reply.Command != nil {
			t.Fatalf("NotNow sent %+v", reply.Command)
		}
		if repeat := poll(t, again, command.Result{Status: "Idle"}); repeat.Command == nil || repeat.Command.UUID != first.Command.UUID || !bytes.Equal(repeat.Body, first.Body) {
			t.Fatalf("current retry did not return the identical removal: %+v", repeat.Command)
		}
		if reply := poll(t, again, notNow); reply.Command != nil {
			t.Fatalf("second NotNow sent %+v", reply.Command)
		}
		flip(true, "schedule-retry", "schedule-fact")
		idle("schedule-retry")
		blocked("schedule-fact", answers["schedule-fact"])
		// The exit expires between the device's answer and the send.
		expiring := ids["schedule-expiry"]
		queueOther(expiring)
		held := poll(t, expiring, answers["schedule-expiry"])
		if held.Command == nil || held.Command.RequestType != "InstallApplication" {
			t.Fatalf("expected the command ahead of the removal, got %+v", held.Command)
		}
		expireIntactExit(t, pool, gid, expiring)
		if reply := poll(t, expiring, command.Result{Status: "Acknowledged", CommandUUID: held.Command.UUID}); reply.Command != nil {
			t.Fatalf("expired scheduled exit dispatched: %+v", reply.Command)
		}
		// The assignment's choice is the authority, so withdrawing it stops a
		// removal already queued and keeps a later exit from queueing one.
		write(http.MethodPut, assignments, fmt.Sprintf(`{"unitId":%q,"adamId":%q,"pricingParam":"STDQ","groupIds":[%q,%q],"removeOnUnassignGroupIds":[]}`, unit.ID, adam, gid, other.Group.ID), http.StatusNoContent)
		blocked("schedule-withdrawn", answers["schedule-withdrawn"])
		flip(false, "schedule-no-choice")
		scheduled()
		idle("schedule-no-choice")
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_managed_app_removal_checks c JOIN mdm_enrolment_queue q ON q.id=c.queue_id WHERE q.enrolment_id=$1`, ids["schedule-no-choice"]).Scan(&count); err != nil || count != 0 {
			t.Fatalf("an assignment that did not ask for removal queued a check: %d %v", count, err)
		}
	})
	t.Run("remove-with-management", func(t *testing.T) {
		enrolment, _ := prepare(t, "remove-with-management")
		req := libraryGroupWrite(http.MethodPost, "/api/v1/device-groups", fmt.Sprintf(`{"name":"Fixture remove with management","endpointIds":[],"enrolmentIds":[%q]}`, enrolment))
		req.Header.Set("Idempotency-Key", "fixture-app-management-removal")
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		var created struct{ Result groups.MutationResult }
		if res.Code != http.StatusCreated || json.Unmarshal(res.Body.Bytes(), &created) != nil || created.Result.Group.ID == "" {
			t.Fatalf("group create HTTP %d: %s", res.Code, res.Body)
		}
		group := created.Result.Group.ID
		putGroups := func(extra string, want int) {
			t.Helper()
			res := httptest.NewRecorder()
			body := fmt.Sprintf(`{"unitId":%q,"adamId":%q,"pricingParam":"STDQ","groupIds":[%q]%s}`, unit.ID, adam, group, extra)
			router.ServeHTTP(res, libraryGroupWrite(http.MethodPut, assignments, body))
			if res.Code != want {
				t.Fatalf("remove-with-management group write HTTP %d, want %d: %s", res.Code, want, res.Body)
			}
		}
		checkGroup := func(want bool) {
			t.Helper()
			res := httptest.NewRecorder()
			router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, assignments))
			var result struct {
				Items []struct {
					UnitID, AdamID, PricingParam string
					Groups                       []struct {
						GroupID         string
						RemoveOnUnenrol *bool
					}
				}
			}
			if res.Code == http.StatusOK && json.Unmarshal(res.Body.Bytes(), &result) == nil {
				for _, item := range result.Items {
					if item.UnitID != unit.ID || item.AdamID != adam || item.PricingParam != "STDQ" {
						continue
					}
					for _, saved := range item.Groups {
						if saved.GroupID == group && saved.RemoveOnUnenrol != nil && *saved.RemoveOnUnenrol == want {
							return
						}
					}
				}
			}
			t.Fatalf("wanted saved remove-with-management=%t, got HTTP %d %s", want, res.Code, res.Body)
		}
		optIn := fmt.Sprintf(`,"removeOnUnenrolGroupIds":[%q]`, group)
		putGroups(optIn, http.StatusNoContent)
		putGroups("", http.StatusNoContent)
		checkGroup(true)
		putGroups(fmt.Sprintf(`,"removeOnUnenrolGroupIds":[%q]`, uuid.New()), http.StatusBadRequest)
		putGroups(`,"removeOnUnenrolGroupIds":[]`, http.StatusNoContent)
		checkGroup(false)

		put(t, enrolment, true, `,"removeOnUnenrol":true`, http.StatusNoContent)
		put(t, enrolment, true, "", http.StatusNoContent)
		checkDirect := func(want bool) {
			t.Helper()
			url := fmt.Sprintf("%s/devices?unitId=%s&adamId=%s&pricingParam=STDQ&enrolmentId=%s", assignments, unit.ID, adam, enrolment)
			res := httptest.NewRecorder()
			router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, url))
			var result struct {
				Devices []struct {
					EnrolmentID     uuid.UUID
					RemoveOnUnenrol *bool
				}
			}
			if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &result) != nil || len(result.Devices) != 1 || result.Devices[0].EnrolmentID != enrolment || result.Devices[0].RemoveOnUnenrol == nil || *result.Devices[0].RemoveOnUnenrol != want {
				t.Fatalf("wanted saved direct remove-with-management=%t, got HTTP %d %s", want, res.Code, res.Body)
			}
		}
		checkDirect(true)
		put(t, enrolment, false, `,"removeOnUnenrol":true`, http.StatusBadRequest)
		put(t, enrolment, true, `,"removeOnUnenrol":false`, http.StatusNoContent)
		checkDirect(false)
		savedUpdates := func(url string) string {
			t.Helper()
			res := httptest.NewRecorder()
			router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, url))
			var got struct {
				Items []struct {
					AdamID string
					Groups []struct{ GroupID, AutomaticUpdates string }
				}
				Devices []struct{ AutomaticUpdates string }
			}
			if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &got) != nil {
				t.Fatalf("read %s: HTTP %d %s", url, res.Code, res.Body)
			}
			if len(got.Devices) == 1 {
				return got.Devices[0].AutomaticUpdates
			}
			for _, item := range got.Items {
				for _, saved := range item.Groups {
					if item.AdamID == adam && saved.GroupID == group {
						return saved.AutomaticUpdates
					}
				}
			}
			return ""
		}
		directURL := fmt.Sprintf("%s/devices?unitId=%s&adamId=%s&pricingParam=STDQ&enrolmentId=%s", assignments, unit.ID, adam, enrolment)
		checkUpdates := func(wantGroup, wantDirect string) {
			t.Helper()
			if gotGroup, gotDirect := savedUpdates(assignments), savedUpdates(directURL); gotGroup != wantGroup || gotDirect != wantDirect {
				t.Fatalf("automatic updates: group %q, direct %q; want %q, %q", gotGroup, gotDirect, wantGroup, wantDirect)
			}
		}
		groupUpdates := func(id, choice string) string {
			return fmt.Sprintf(`{"groupId":%q,"automaticUpdates":%q}`, id, choice)
		}
		checkUpdates("always-on", "always-on")
		putGroups(`,"groupAutomaticUpdates":[`+groupUpdates(group, "always-off")+`]`, http.StatusNoContent)
		put(t, enrolment, true, `,"automaticUpdates":"store-settings"`, http.StatusNoContent)
		checkUpdates("always-off", "store-settings")
		putGroups("", http.StatusNoContent)
		put(t, enrolment, true, "", http.StatusNoContent)
		checkUpdates("always-off", "store-settings")
		for _, refused := range []string{
			groupUpdates(group, "sometimes"), groupUpdates(uuid.NewString(), "always-on"),
			groupUpdates(group, "always-on") + "," + groupUpdates(group, "always-off"),
		} {
			putGroups(`,"groupAutomaticUpdates":[`+refused+`]`, http.StatusBadRequest)
		}
		put(t, enrolment, true, `,"automaticUpdates":"sometimes"`, http.StatusBadRequest)
		put(t, enrolment, false, `,"automaticUpdates":"always-on"`, http.StatusBadRequest)
		checkUpdates("always-off", "store-settings")
		exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, user)
		putGroups(optIn, http.StatusForbidden)
		put(t, enrolment, true, `,"removeOnUnenrol":true`, http.StatusForbidden)
	})
}
