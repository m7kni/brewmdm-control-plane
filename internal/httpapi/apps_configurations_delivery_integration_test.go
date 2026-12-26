//go:build !no_testdb

package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

func TestServedImperativeAppConfiguration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	user, sid := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	var instance uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x61}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := envelope.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	configurations, err := appconfig.New(pool, envelope, adminapi.Limits{PageItems: 10})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router, err := NewRouter(RouterConfig{ReleaseVersion: "fixture-app-config", Ready: adeComposeReadiness{}, BrowserSessions: sessions, BrowserOrigin: appsCatalogueTestOrigin,
		AppsCatalogue: &AppsCatalogueRoutesConfig{Sessions: sessions, Service: appsCatalogueServiceFunc(appsCatalogueMissingRead), Configurations: configurations, ExpectedOrigin: appsCatalogueTestOrigin, Limits: adminapi.Limits{ResponseBytes: 65536, CursorUTF8Bytes: 2048}}})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, query, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := mdmDeviceRouteRequest(method, appsConfigurationsPath+query)
		if body != "" {
			req.Header.Set("Origin", appsCatalogueTestOrigin)
			req.Header.Set("Content-Type", "application/json")
			req.Body = io.NopCloser(strings.NewReader(body))
			req.ContentLength = int64(len(body))
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	makeTarget := func(channel, version string, rights int) uuid.UUID {
		t.Helper()
		enrolment := uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) VALUES($1,'iOS',$2,'ios','iPad',$3,$1)`, channel, version, uuid.New())
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, enrolment, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, enrolment, rights)
		return enrolment
	}
	const legacyChannel = "fixture-legacy-ipad"
	legacy := makeTarget(legacyChannel, "16.7.1", 8191)
	declared := makeTarget("fixture-declared-ipad", "18.4", 8191)
	noAppManagement := makeTarget("fixture-ipad-missing-app-right", "16.7.1", 2048)
	// Keep a sufficient declared mask to exercise the User Enrollment
	// namespace fence, not merely another missing-rights case.
	personal := makeTarget("fixture-personal-ipad", "16.7.1", 8191)
	exec(`UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, personal)
	const bundle = "com.example.configuration"
	const marker = "app-config-fixture-value"
	const payload = `<dict><key>Nested</key><array><dict><key>Secret</key><string>` + marker + `</string><key>Serial</key><string>{{serial_number}}</string><key>Enabled</key><true/></dict></array></dict>`
	save := func(t *testing.T, expected int) {
		t.Helper()
		if res := request(http.MethodPost, "", fmt.Sprintf(`{"bundleIdentifier":%q,"expectedRevision":%d,"plist":%q}`, bundle, expected, payload)); res.Code != http.StatusOK || strings.Contains(res.Body.String(), marker) {
			t.Fatalf("save configuration: HTTP %d or leaked dictionary", res.Code)
		}
	}
	save(t, 0)
	target := func(id uuid.UUID, assigned bool) *httptest.ResponseRecorder {
		return request(http.MethodPost, "", fmt.Sprintf(`{"bundleIdentifier":%q,"targetKind":"enrolment","targetId":%q,"assigned":%t}`, bundle, id.String(), assigned))
	}
	if res := target(legacy, true); res.Code != http.StatusOK {
		t.Fatalf("assign configuration: HTTP %d, want 200", res.Code)
	}

	declaration, revision := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed','com.example.ddm-management')`, declaration)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,payload_digest,server_token) VALUES($1,$2,jsonb_build_object('BundleID',$3::text),decode(repeat('01',32),'hex'),'fixture-token')`, revision, declaration, bundle)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, revision, declaration)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declaration, declared)
	for name, refused := range map[string]uuid.UUID{"declaratively managed": declared, "missing app management right": noAppManagement, "User Enrollment": personal} {
		if res := target(refused, true); res.Code != http.StatusConflict {
			t.Fatalf("assign configuration to %s target: HTTP %d, want 409", name, res.Code)
		}
	}

	queue := mdmcommand.NewPostgresQueue(pool).WithProfileDispatchCustody(envelope)
	for _, id := range []uuid.UUID{declared, noAppManagement} {
		reply, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Idle"})
		if err != nil || reply.Command != nil {
			t.Fatalf("refused target did not remain idle: %v", err)
		}
	}
	t.Run("user-enrollment-writer-refusal", func(t *testing.T) {
		group := uuid.New()
		if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Fixture personal group',1,$2,now(),now())`, group, user); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Fixture personal group',decode(repeat('01',32),'hex'),$2,now())`, group, user); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, personal)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if res := request(http.MethodPost, "", fmt.Sprintf(`{"bundleIdentifier":%q,"targetKind":"group","targetId":%q,"assigned":true}`, bundle, group.String())); res.Code != http.StatusOK {
			t.Fatalf("assign configuration to group: HTTP %d, want 200", res.Code)
		}
		reply, err := queue.ReportAndNext(ctx, personal, mdmcommand.Result{Status: "Idle"})
		if err != nil || reply.Command != nil {
			t.Fatalf("User Enrollment group member did not remain idle: %v", err)
		}
		var queued bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_queue WHERE enrolment_id=$1)`, personal).Scan(&queued); err != nil || queued {
			t.Fatalf("app configuration writer queued for User Enrollment: %v", err)
		}
	})

	send := signedAppConfigConnect(ctx, t, pool, queue, legacyChannel)
	setting := func(t *testing.T) (string, map[string]any) {
		t.Helper()
		var wire struct {
			CommandUUID string
			Command     struct {
				RequestType string
				Settings    []map[string]any
			}
		}
		if plist.Unmarshal(send(t, map[string]any{"Status": "Idle"}), &wire) != nil || wire.CommandUUID == "" || wire.Command.RequestType != "Settings" || len(wire.Command.Settings) != 1 {
			t.Fatal("expected an authenticated response with one Settings item")
		}
		item := wire.Command.Settings[0]
		if item["Item"] != "ApplicationConfiguration" || item["Identifier"] != bundle {
			t.Fatal("wrong Settings item or bundle")
		}
		var plaintext bool
		if err := pool.QueryRow(ctx, `SELECT position(convert_to($2::text,'UTF8') IN raw_payload)>0 FROM mdm_commands WHERE command_uuid=$1`, wire.CommandUUID, marker).Scan(&plaintext); err != nil || plaintext {
			t.Fatalf("expected a queued command without the dictionary: %v", err)
		}
		return wire.CommandUUID, item
	}
	settingsResult := func(item, identifier, status string) map[string]any {
		return map[string]any{"Item": item, "Identifier": identifier, "Status": status}
	}
	// Follow Apple's Settings response fixture: a top-level command status
	// and an array of per-item dictionaries, with synthetic identifiers.
	ack := func(t *testing.T, id string, results []map[string]any) {
		t.Helper()
		fields := map[string]any{"CommandUUID": id, "Status": "Acknowledged", "echo": marker}
		if results != nil {
			fields["Settings"] = results
		}
		send(t, fields)
	}
	readback := func(t *testing.T) string {
		t.Helper()
		res := request(http.MethodGet, "?bundleIdentifier="+bundle, "")
		if res.Code != http.StatusOK || strings.Contains(res.Body.String(), marker) {
			t.Fatalf("delivery readback: HTTP %d or payload disclosed", res.Code)
		}
		return res.Body.String()
	}
	// Keep the primary positive check ahead of the negative cases for hosted
	// red proof: the old decoder cannot acknowledge the array response.
	t.Run("signed-settings-completion", func(t *testing.T) {
		applied, item := setting(t)
		cfg, ok := item["Configuration"].(map[string]any)
		if !ok {
			t.Fatal("missing configuration dictionary")
		}
		nested, ok := cfg["Nested"].([]any)
		if !ok || len(nested) != 1 {
			t.Fatal("missing nested array")
		}
		inner, ok := nested[0].(map[string]any)
		if !ok || inner["Secret"] != marker || inner["Serial"] != legacyChannel || inner["Enabled"] != true {
			t.Fatal("configuration values or per-device expansion did not survive the wire")
		}
		ack(t, applied, []map[string]any{settingsResult("ApplicationConfiguration", bundle, "Acknowledged")})
		if got := readback(t); !strings.Contains(got, `"deliveryChannel":"imperative"`) || !strings.Contains(got, `"state":"acknowledged"`) || !strings.Contains(got, `"acknowledgedRevision":1`) {
			t.Fatal("matching Settings result did not acknowledge revision 1")
		}
		if res := target(legacy, false); res.Code != http.StatusOK {
			t.Fatalf("unassign configuration: HTTP %d, want 200", res.Code)
		}
		removed, item := setting(t)
		if _, present := item["Configuration"]; present {
			t.Fatal("clear command must omit Configuration")
		}
		// Apple does not require Identifier in a successful Settings result.
		ack(t, removed, []map[string]any{{"Item": "ApplicationConfiguration", "Status": "Acknowledged"}})
		if got := readback(t); !strings.Contains(got, `"state":"cleared"`) || !strings.Contains(got, `"acknowledgedRevision":null`) {
			t.Fatal("matching Settings result did not acknowledge clearing")
		}
	})
	if t.Failed() {
		return
	}
	t.Run("refuses-unproven-settings-completion", func(t *testing.T) {
		if res := target(legacy, true); res.Code != http.StatusOK {
			t.Fatalf("reassign configuration: HTTP %d, want 200", res.Code)
		}
		positive := settingsResult("ApplicationConfiguration", bundle, "Acknowledged")
		for i, tc := range []struct {
			name    string
			results []map[string]any
		}{
			{"missing-results", nil},
			{"wrong-item", []map[string]any{settingsResult("DeviceName", bundle, "Acknowledged")}},
			{"wrong-identifier", []map[string]any{settingsResult("ApplicationConfiguration", "com.example.other-app", "Acknowledged")}},
			{"failed-item", []map[string]any{settingsResult("ApplicationConfiguration", bundle, "Error")}},
			{"duplicate-item", []map[string]any{positive, positive}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				save(t, 1+i)
				command, _ := setting(t)
				ack(t, command, tc.results)
				if got := readback(t); !strings.Contains(got, `"state":"failed"`) || !strings.Contains(got, `"acknowledgedRevision":null`) {
					t.Fatal("unproven Settings result was treated as an acknowledgement")
				}
				if tc.name != "failed-item" {
					return
				}
				// The command history reads the queue state and the stored result.
				var state string
				var stored []byte
				if err := pool.QueryRow(ctx, `SELECT q.state,r.raw_payload FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_command_results r ON r.queue_id=q.id WHERE c.command_uuid=$1`, command).Scan(&state, &stored); err != nil {
					t.Fatal(err)
				}
				if reason := mdmcommand.HistoryFailure("Acknowledged", stored).Reason; state != "failed" || !strings.Contains(reason, "the app configuration") || strings.Contains(string(stored), marker) {
					t.Fatalf("refused app configuration: state=%s reason=%q, or its result kept the dictionary", state, reason)
				}
			})
		}
	})
	t.Run("managed-install", func(t *testing.T) {
		const channel = "fixture-managed-ipad"
		const managed = "com.example.managed"
		id := makeTarget(channel, "18.4", 8191)
		unit, install, report := uuid.New(), uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-library','{}')`, unit)
		exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,store_name,store_kind,verified_at) VALUES('123456',$1,'Fixture','iosSoftware',now())`, managed)
		exec(`INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at) VALUES(gen_random_uuid(),$1,'123456','STDQ',$2,$3,now())`, unit, id, user)
		exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture')`, id)
		exec(`UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed"],"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.data"]}}}' WHERE id=$1`, id)
		exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $2,e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256($2::uuid::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, id, report)
		exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT id,'management.client-capabilities','management.client-capabilities',ddm_client_capabilities,$2,now() FROM mdm_enrolments WHERE id=$1`, id, report)
		engine := declarative.NewPostgresEngine(pool, false, "https://assets.example.test").WithStatusSubscriptionsEnabled(true)
		var app uuid.UUID
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				return err
			}
			app, err = engine.PublishManagedAppTx(ctx, tx, scope, id, install, []byte(`{"AppStoreID":"123456","InstallBehavior":{"Install":"Required","License":{"Assignment":"Device"}}}`))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,declaration_id,declared_at) VALUES($1,$2,'123456','STDQ',$3,$4,$5,now())`, install, unit, id, channel, app)
		write := func(rev int, value string) {
			t.Helper()
			if res := request(http.MethodPost, "", fmt.Sprintf(`{"bundleIdentifier":%q,"expectedRevision":%d,"plist":%q}`, managed, rev, value)); res.Code != http.StatusOK {
				t.Fatalf("save managed configuration: HTTP %d", res.Code)
			}
		}
		assign := func(on bool) int {
			return request(http.MethodPost, "", fmt.Sprintf(`{"bundleIdentifier":%q,"targetKind":"enrolment","targetId":%q,"assigned":%t}`, managed, id.String(), on)).Code
		}
		write(0, payload)
		exec(`UPDATE mdm_devices SET os_version='18.3' WHERE device_channel_id=$1`, channel)
		if code := assign(true); code != http.StatusConflict {
			t.Fatalf("unsupported managed configuration: HTTP %d", code)
		}
		exec(`UPDATE mdm_devices SET os_version='18.4' WHERE device_channel_id=$1`, channel)
		if code := assign(true); code != http.StatusOK {
			t.Fatalf("managed install assignment: HTTP %d, want 200", code)
		}
		type deliveryRow struct {
			TargetID             uuid.UUID `json:"targetId"`
			Channel              string    `json:"deliveryChannel"`
			State                string    `json:"state"`
			DesiredRevision      *int64    `json:"desiredRevision"`
			AcknowledgedRevision *int64    `json:"acknowledgedRevision"`
		}
		readDelivery := func() map[uuid.UUID]deliveryRow {
			t.Helper()
			res := request(http.MethodGet, "?bundleIdentifier="+managed, "")
			var page struct{ Items []deliveryRow }
			if res.Code != http.StatusOK || strings.Contains(res.Body.String(), marker) || json.Unmarshal(res.Body.Bytes(), &page) != nil {
				t.Fatalf("managed delivery readback: HTTP %d, invalid response or payload disclosed", res.Code)
			}
			rows := make(map[uuid.UUID]deliveryRow, len(page.Items))
			for _, row := range page.Items {
				rows[row.TargetID] = row
			}
			return rows
		}
		wantDeclarative := func(state string, revision int64) {
			t.Helper()
			got := readDelivery()[id]
			if got.State != state {
				t.Errorf("managed delivery state: got %q, want %q", got.State, state)
			}
			if got.Channel != "declarative" || got.AcknowledgedRevision != nil {
				t.Error("managed delivery must identify the declarative channel without acknowledgement")
			}
			if revision == 0 && got.DesiredRevision != nil || revision != 0 && (got.DesiredRevision == nil || *got.DesiredRevision != revision) {
				t.Errorf("managed delivery did not report desired revision %d (zero means none)", revision)
			}
		}
		wantDeclarative("pending", 1)
		identity, err := brewcrypto.ParseInstanceIdentity(instance.String())
		if err != nil {
			t.Fatal(err)
		}
		assetKeys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x73}, brewcrypto.KeyBytes)})
		if err != nil {
			t.Fatal(err)
		}
		cipher := brewcrypto.NewHostedAssetCipher(assetKeys, identity)
		// Use the same maintenance binding as the serving composition. The
		// assignment assertion above also runs on a server without that binding.
		publisher, ok := any(engine.WithHostedAssetCipher(cipher)).(interface {
			BindAppConfigurations(*mdmcommand.PostgresQueue, *brewcrypto.InstanceDEKManager)
		})
		if !ok {
			t.Fatal("managed configuration publisher is not wired")
		}
		publisher.BindAppConfigurations(queue, envelope)
		listener := assetdelivery.NewHandler(assetdelivery.NewPostgresRepository(h.AssetPool()).WithHostedAssetCipher(cipher))
		server := httptest.NewTLSServer(http.NotFoundHandler())
		defer server.Close()
		der := server.Certificate().Raw
		digest := sha256.Sum256(der)
		exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,now()+interval '1 hour',$3)`, digest[:], der, channel)
		exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:])
		fetch := func(url string, auth bool, want int) string {
			t.Helper()
			req := httptest.NewRequest(http.MethodGet, url, nil)
			if auth {
				req.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(der))
			}
			w := httptest.NewRecorder()
			listener.ServeHTTP(w, req)
			if w.Code != want || want != 200 && w.Body.Len() != 0 {
				t.Fatalf("app asset HTTP %d, want %d without refusal body", w.Code, want)
			}
			return w.Body.String()
		}
		sweep := func() (string, string, string) {
			t.Helper()
			if _, err := queue.SweepAppConfigurationPage(ctx, uuid.Nil, 32); err != nil {
				t.Fatal(err)
			}
			var token, assetToken, url string
			var unsafe bool
			err := pool.QueryRow(ctx, `SELECT cr.server_token,COALESCE(ar.server_token,''),COALESCE(ar.payload#>>'{Reference,DataURL}',''),
			EXISTS(SELECT FROM mdm_app_config_commands WHERE enrolment_id=$1) OR EXISTS(SELECT FROM mdm_app_config_targets t CROSS JOIN LATERAL mdm_app_config_material(t.intent_id) WHERE t.enrolment_id=$1)
			OR EXISTS(SELECT FROM mdm_declaration_assets WHERE position(convert_to($3::text,'UTF8') IN content)>0)
			FROM mdm_declarations c JOIN mdm_declaration_revisions cr ON cr.id=c.current_revision_id
			JOIN mdm_declaration_assignments ca ON ca.declaration_id=c.id AND ca.enrolment_id=$1
			JOIN mdm_declarations act ON act.identifier=c.identifier||'.activation' JOIN mdm_declaration_assignments aa ON aa.declaration_id=act.id AND aa.enrolment_id=$1
			LEFT JOIN mdm_declarations a ON a.identifier=cr.payload->>'LegacyAppConfigAssetReference' AND a.declaration_type='com.apple.asset.data'
			LEFT JOIN mdm_declaration_revisions ar ON ar.id=a.current_revision_id AND ar.payload#>>'{Authentication,Type}'='MDM' AND ar.payload#>>'{Reference,ContentType}'='application/plist'
			WHERE c.id=$2 AND cr.payload->>'AppStoreID'='123456' AND cr.payload#>>'{InstallBehavior,Install}'='Required'`, id, app, marker).Scan(&token, &assetToken, &url, &unsafe)
			if err != nil || unsafe {
				t.Fatalf("managed app missing, unsealed, or reachable by Settings: %v", err)
			}
			return token, assetToken, url
		}
		first, asset, url := sweep()
		if first == "" || asset == "" || !strings.HasPrefix(url, "https://assets.example.test/mdm/v1/assets/") {
			t.Fatal("no authenticated app asset")
		}
		fetch(url, false, 400)
		exec(`DELETE FROM mdm_declaration_assignments WHERE enrolment_id=$1 AND declaration_id=$2`, id, app)
		fetch(url, true, 400)
		exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$1,$2)`, app, id)
		if body := fetch(url, true, 200); !strings.Contains(body, channel) || !strings.Contains(body, marker) || strings.Contains(body, "{{") {
			t.Fatal("missing personalised app dictionary")
		}
		wantDeclarative("published", 1)
		// A reference and an assigned asset are not enough. Refuse publication
		// when the server manifest omits the asset for this target.
		var manifest []byte
		if err := pool.QueryRow(ctx, `SELECT manifest FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, id).Scan(&manifest); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE mdm_enrolment_declaration_manifests SET manifest=manifest #- '{Declarations,Assets}' WHERE enrolment_id=$1`, id)
		wantDeclarative("pending", 1)
		exec(`UPDATE mdm_enrolment_declaration_manifests SET manifest=$2::jsonb WHERE enrolment_id=$1`, id, manifest)
		if a, b, u := sweep(); a != first || b != asset || u != url {
			t.Fatal("unchanged configuration rotated")
		}
		write(1, strings.Replace(payload, "serial_number", "unknown_variable", 1))
		wantDeclarative("pending", 2)
		if a, b, u := sweep(); a != first || b != asset || u != url {
			t.Fatal("unresolved variable replaced working configuration")
		}
		// The declarative publisher does not persist a reason for non-publication.
		// Settings has an explicit park reason for the same unresolved revision.
		const settingsChannel = "fixture-config-settings-ipad"
		settings := makeTarget(settingsChannel, "16.7.1", 8191)
		if res := request(http.MethodPost, "", fmt.Sprintf(`{"bundleIdentifier":%q,"targetKind":"enrolment","targetId":%q,"assigned":true}`, managed, settings.String())); res.Code != http.StatusOK {
			t.Fatalf("assign Settings configuration: HTTP %d, want 200", res.Code)
		}
		signedAppConfigConnect(ctx, t, pool, queue, settingsChannel)(t, map[string]any{"Status": "Idle"})
		got := readDelivery()[settings]
		if got.Channel != "imperative" || got.State != "variable-unresolved" || got.AcknowledgedRevision != nil {
			t.Error("Settings delivery must expose the unresolved variable park state without acknowledgement")
		}
		wantDeclarative("pending", 2)
		write(2, strings.Replace(payload, marker, "revised", 1))
		second, next, replacement := sweep()
		if first == second || asset == next || replacement == url || replacement == "" {
			t.Fatal("revision did not advance app and asset")
		}
		fetch(url, true, 400)
		if !strings.Contains(fetch(replacement, true, 200), "revised") {
			t.Fatal("replacement asset unchanged")
		}
		wantDeclarative("published", 3)
		if assign(false) != 200 {
			t.Fatal("unassign failed")
		}
		if a, b, u := sweep(); a == second || b != "" || u != "" {
			t.Fatal("configuration reference survived clear")
		}
		fetch(replacement, true, 400)
		wantDeclarative("unassigned", 0)
		group := uuid.New()
		if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Managed group',1,$2,now(),now())`, group, user); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Managed group',decode(repeat('02',32),'hex'),$2,now())`, group, user); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if res := request(http.MethodPost, "", fmt.Sprintf(`{"bundleIdentifier":%q,"targetKind":"group","targetId":%q,"assigned":true}`, managed, group.String())); res.Code != 200 {
			t.Fatal("group assignment failed")
		}
		_, _, groupURL := sweep()
		if groupURL == "" {
			t.Fatal("group configuration missing")
		}
		fetch(groupURL, true, 200)
		wantDeclarative("published", 3)
		exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
		fetch(groupURL, true, 400)
		if _, stale := readDelivery()[id]; stale {
			t.Error("delivery status included a previous authentication generation")
		}
	})
	var leaked bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_command_result_history WHERE position(convert_to($1::text,'UTF8') in raw_payload)>0) OR EXISTS(SELECT 1 FROM audit_events WHERE position($1::text in data::text)>0)`, marker).Scan(&leaked); err != nil || leaked {
		t.Fatalf("configuration payload persisted in result or audit: %v", err)
	}
}

func signedAppConfigConnect(ctx context.Context, t *testing.T, pool *pgxpool.Pool, queue *mdmcommand.PostgresQueue, channel string) func(*testing.T, map[string]any) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "App configuration test fixture"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(mdmcommand.NewHandler(mdmcommand.HandlerConfig{Verifier: verifier, Service: queue}))
	t.Cleanup(server.Close)
	transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) {
		return certificate, key, nil
	}), protocol.WithMDMURLs(server.URL+mdmboundary.ConnectPath, server.URL+"/unused"), protocol.WithClient(server.Client()))
	return func(t *testing.T, fields map[string]any) []byte {
		t.Helper()
		// A User Enrolment names its channel by EnrollmentID and has no UDID.
		if fields["EnrollmentID"] == nil {
			fields["UDID"] = channel
		}
		raw, err := plist.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		res, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("signed app configuration Connect: HTTP %d, want 200", res.StatusCode)
		}
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
}
