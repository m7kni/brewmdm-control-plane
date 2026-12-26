//go:build !no_testdb

package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// managementAppFixture is a database with an Owner session (the author of
// Settings rows and of an admin's configuration), the instance envelope and the
// server-built management app configuration read the way brewmdmd reads it:
// the app from Settings, the organisation name from Settings and the configured
// device origin. Changing origin changes the configured origin.
type managementAppFixture struct {
	pool, migration, assets *pgxpool.Pool
	exec                    func(string, ...any)
	envelope                *brewcrypto.InstanceDEKManager
	instance, user          uuid.UUID
	session                 uuid.UUID
	origin                  string
	queue                   *mdmcommand.PostgresQueue
}

func newManagementAppFixture(t *testing.T) *managementAppFixture {
	t.Helper()
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	f := &managementAppFixture{pool: h.ApplicationPool(), migration: h.MigrationPool(), assets: h.AssetPool(), origin: "https://mdm.example.test"}
	f.exec = func(sql string, args ...any) {
		t.Helper()
		if _, err := f.migration.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	f.user, f.session = uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x43}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x44}, 32))
	f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, f.user)
	f.exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, f.session, f.user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), f.session)
	if err := f.pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&f.instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x62}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	f.envelope, err = brewcrypto.NewInstanceDEKManager(f.instance.String(), brewcrypto.NewEnvelopeStore(f.pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.envelope.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	settings := runtimesettings.NewStore(f.pool, runtimesettings.Shipped)
	source := func(ctx context.Context, tx pgx.Tx) (appconfig.ServerValues, error) {
		read := settings.InTx(tx)
		if tx == nil {
			read = settings
		}
		bundle, err := runtimesettings.ManagementAppBundleID.Get(ctx, read)
		if err != nil || bundle == "" {
			return appconfig.ServerValues{}, err
		}
		organisation, err := runtimesettings.OrganisationDisplayName.Get(ctx, read)
		if err != nil {
			return appconfig.ServerValues{}, err
		}
		return appconfig.NewServerValues(bundle, f.origin, organisation), nil
	}
	f.queue = mdmcommand.NewPostgresQueue(f.pool).WithProfileDispatchCustody(f.envelope).WithServerAppConfiguration(source)
	return f
}

func (f *managementAppFixture) setting(key, value string) {
	f.exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
VALUES($1,to_jsonb($2::text),1,$3,$4,clock_timestamp())
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value,revision=runtime_settings.revision+1,updated_at=EXCLUDED.updated_at`, key, value, f.user, f.session)
}

// device adds a Device Enrolment of the given platform ('ios' or 'macos').
func (f *managementAppFixture) device(channel, platform, version string) uuid.UUID {
	enrolment := uuid.New()
	family, system := "iPad", "iOS"
	if platform == "macos" {
		family, system = "Mac", "macOS"
	}
	f.exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) VALUES($1,$5,$2,$3,$4,$6,$1)`, channel, version, platform, family, system, uuid.New())
	f.exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, enrolment, channel)
	f.exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment)
	return enrolment
}

// install records an Apps and Books install of the app for the device, with the
// install command acknowledged when acknowledged is set.
func (f *managementAppFixture) install(enrolment uuid.UUID, serial, adam, bundle string, acknowledged bool) uuid.UUID {
	unit, install, command, queue := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	f.exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,$2,'{}')`, unit, "fixture-"+unit.String())
	f.exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,store_name,store_kind,verified_at) VALUES($1,$2,'Fixture','iosSoftware',now()) ON CONFLICT DO NOTHING`, adam, bundle)
	if !acknowledged {
		f.exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number) VALUES($1,$2,$5,'STDQ',$3,$4)`, install, unit, enrolment, serial, adam)
		return install
	}
	f.exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallApplication','install',clock_timestamp()+interval '1 hour')`, command, uuid.NewString())
	f.exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, enrolment, command)
	f.exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,queue_id,queued_at) VALUES($1,$2,$6,'STDQ',$3,$4,$5,now())`, install, unit, enrolment, serial, queue, adam)
	return install
}

// library gives the app a configuration of an admin's own, assigned to the device.
func (f *managementAppFixture) library(t *testing.T, enrolment uuid.UUID, bundle, dictionary string) {
	t.Helper()
	f.revision(t, bundle, dictionary)
	f.exec(`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,enrolment_id,assigned_by_user_id) VALUES(gen_random_uuid(),$1,$2,$3)`, bundle, enrolment, f.user)
}

// revision saves the admin's configuration without assigning it.
func (f *managementAppFixture) revision(t *testing.T, bundle, dictionary string) {
	t.Helper()
	ctx := t.Context()
	if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		sealed, err := f.envelope.SealMDMAppConfigurationInTx(ctx, tx, bundle, 1, []byte(dictionary))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,1,$2,$3,$4,$5,$6,$7)`,
			bundle, f.user, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// dynamicGroup assigns the app's saved configuration to a rule-based group that
// holds the device. leave takes the device off the group's roster with no
// verdict against it, which is not authority to clear its configuration.
func (f *managementAppFixture) dynamicGroup(t *testing.T, enrolment uuid.UUID, bundle string) (leave, rejoin func()) {
	t.Helper()
	group := uuid.New()
	if err := pgx.BeginFunc(t.Context(), f.migration, func(tx pgx.Tx) error {
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Rule-based group',1,$2,now(),now())`, []any{group, f.user}},
			{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,1,'Rule-based group',decode(repeat('01',32),'hex'),$2,now(),NULL),($1,2,'Rule-based group',decode(repeat('02',32),'hex'),$2,now(),1)`, []any{group, f.user}},
			{`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,'{}',$2,now(),now())`, []any{group, f.user}},
			{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,removed_revision,enrolment_id) VALUES($1,1,2,$2)`, []any{group, enrolment}},
			{`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,group_id,assigned_by_user_id) VALUES(gen_random_uuid(),$1,$2,$3)`, []any{bundle, group, f.user}},
		} {
			if _, err := tx.Exec(t.Context(), statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	at := func(revision int) {
		f.exec(`UPDATE device_groups SET current_revision=$2 WHERE id=$1`, group, revision)
	}
	return func() { at(2) }, func() { at(1) }
}

// retryDue moves the queued Settings commands past the retry wait.
func (f *managementAppFixture) retryDue() {
	f.exec(`UPDATE mdm_commands SET created_at=created_at - interval '16 minutes' WHERE request_type='Settings'`)
}

// polled is what a device is sent: no command, or one Settings item for the app.
type polled struct {
	command       string
	configuration map[string]any
	cleared       bool
}

func pollSettings(t *testing.T, send func(*testing.T, map[string]any) []byte, fields map[string]any, bundle string) polled {
	t.Helper()
	var wire struct {
		CommandUUID string
		Command     struct {
			RequestType string
			Settings    []map[string]any
		}
	}
	body := send(t, fields)
	if len(bytes.TrimSpace(body)) == 0 || plist.Unmarshal(body, &wire) != nil || wire.CommandUUID == "" {
		return polled{}
	}
	if wire.Command.RequestType != "Settings" || len(wire.Command.Settings) != 1 || wire.Command.Settings[0]["Item"] != "ApplicationConfiguration" || wire.Command.Settings[0]["Identifier"] != bundle {
		t.Fatalf("expected one ApplicationConfiguration item for %s, got %+v", bundle, wire.Command)
	}
	configuration, _ := wire.Command.Settings[0]["Configuration"].(map[string]any)
	return polled{command: wire.CommandUUID, configuration: configuration, cleared: configuration == nil}
}

func acknowledge(command, bundle string) map[string]any {
	return map[string]any{"CommandUUID": command, "Status": "Acknowledged", "Settings": []map[string]any{{"Item": "ApplicationConfiguration", "Identifier": bundle, "Status": "Acknowledged"}}}
}

func sameConfiguration(got map[string]any, want map[string]any) bool {
	if len(got) != len(want) {
		return false
	}
	for key, value := range want {
		if got[key] != value {
			return false
		}
	}
	return true
}

// The management app's server address and organisation name reach every iPhone
// and iPad that has the app, by the Settings command (#4393).
func TestManagementAppServerConfigurationOnSettings(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newManagementAppFixture(t)
	const bundle = "com.example.management"
	const channel, otherChannel, macChannel, waitingChannel = "fixture-mgmt-ipad", "fixture-mgmt-other-ipad", "fixture-mgmt-mac", "fixture-mgmt-waiting-ipad"
	ipad := f.device(channel, "ios", "16.7.1")
	other := f.device(otherChannel, "ios", "16.7.1")
	mac := f.device(macChannel, "macos", "15.0")
	waiting := f.device(waitingChannel, "ios", "16.7.1")
	f.install(ipad, channel, "123456", bundle, true)
	f.install(other, otherChannel, "654321", "com.example.unrelated", true)
	f.install(mac, macChannel, "123456", bundle, true)
	f.install(waiting, waitingChannel, "123456", bundle, false)
	idle := map[string]any{"Status": "Idle"}
	sendIPad := signedAppConfigConnect(ctx, t, f.pool, f.queue, channel)

	if got := pollSettings(t, sendIPad, idle, bundle); got.command != "" {
		t.Fatal("nothing may be sent while Settings names no management app")
	}
	f.setting(runtimesettings.ManagementAppBundleID.Key(), bundle)

	// AC1, AC2: the configured origin, and no organisation name while none is set.
	first := pollSettings(t, sendIPad, idle, bundle)
	if first.command == "" || !sameConfiguration(first.configuration, map[string]any{"ServerURL": "https://mdm.example.test"}) {
		t.Fatalf("first configuration: %+v", first)
	}
	if got := pollSettings(t, sendIPad, acknowledge(first.command, bundle), bundle); got.command != "" {
		t.Fatal("an acknowledged configuration was sent again")
	}
	if got := pollSettings(t, sendIPad, idle, bundle); got.command != "" {
		t.Fatal("an unchanged configuration was queued again")
	}

	// AC4: a new organisation name and then a new origin reach the enrolled device.
	f.setting(runtimesettings.OrganisationDisplayName.Key(), "Northwind <IT> & Co")
	named := pollSettings(t, sendIPad, idle, bundle)
	if named.command == "" || !sameConfiguration(named.configuration, map[string]any{"ServerURL": "https://mdm.example.test", "OrganisationName": "Northwind <IT> & Co"}) {
		t.Fatalf("organisation change: %+v", named)
	}
	pollSettings(t, sendIPad, acknowledge(named.command, bundle), bundle)
	f.origin = "https://mdm-new.example.test"
	moved := pollSettings(t, sendIPad, idle, bundle)
	if moved.command == "" || !sameConfiguration(moved.configuration, map[string]any{"ServerURL": "https://mdm-new.example.test", "OrganisationName": "Northwind <IT> & Co"}) {
		t.Fatalf("origin change: %+v", moved)
	}
	pollSettings(t, sendIPad, acknowledge(moved.command, bundle), bundle)

	// AC3: the admin's own configuration is kept; the server's keys win a clash.
	f.library(t, ipad, bundle, `<plist version="1.0"><dict><key>Theme</key><string>dark</string><key>ServerURL</key><string>https://elsewhere.example</string></dict></plist>`)
	merged := pollSettings(t, sendIPad, idle, bundle)
	if merged.command == "" || !sameConfiguration(merged.configuration, map[string]any{"Theme": "dark", "ServerURL": "https://mdm-new.example.test", "OrganisationName": "Northwind <IT> & Co"}) {
		t.Fatalf("admin configuration merged: %+v", merged)
	}
	pollSettings(t, sendIPad, acknowledge(merged.command, bundle), bundle)
	f.exec(`UPDATE mdm_app_config_assignments SET removed_at=clock_timestamp(),removed_by_user_id=$2 WHERE enrolment_id=$1 AND removed_at IS NULL`, ipad, f.user)
	withdrawn := pollSettings(t, sendIPad, idle, bundle)
	if withdrawn.command == "" || withdrawn.cleared || !sameConfiguration(withdrawn.configuration, map[string]any{"ServerURL": "https://mdm-new.example.test", "OrganisationName": "Northwind <IT> & Co"}) {
		t.Fatalf("withdrawing the admin's configuration must leave the server's keys: %+v", withdrawn)
	}

	// AC6: a Mac, a device without the app and a device whose install is not yet
	// acknowledged are sent nothing.
	for name, device := range map[string]string{"mac": macChannel, "other app": otherChannel, "install pending": waitingChannel} {
		if got := pollSettings(t, signedAppConfigConnect(ctx, t, f.pool, f.queue, device), idle, bundle); got.command != "" {
			t.Errorf("%s was sent an app configuration", name)
		}
	}
	var queued int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.request_type='Settings' AND q.enrolment_id=ANY($1::uuid[])`, []uuid.UUID{mac, other, waiting}).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("Settings commands queued for devices that must receive nothing: %d %v", queued, err)
	}
}

// The same configuration reaches an iPhone or iPad that takes the app by Apple's
// app.managed declaration, with the app's asset following the values (#4393).
func TestManagementAppServerConfigurationOnTheDeclarativeRoute(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newManagementAppFixture(t)
	const channel = "fixture-mgmt-declared-ipad"
	const bundle = "com.example.management"
	id := f.device(channel, "ios", "18.4")
	unit, install, report := uuid.New(), uuid.New(), uuid.New()
	f.exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-library','{}')`, unit)
	f.exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,store_name,store_kind,verified_at) VALUES('123456',$1,'Fixture','iosSoftware',now())`, bundle)
	f.exec(`INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at) VALUES(gen_random_uuid(),$1,'123456','STDQ',$2,$3,now())`, unit, id, f.user)
	f.exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture')`, id)
	f.exec(`UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed"],"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.data"]}}}' WHERE id=$1`, id)
	f.exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $2,e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256($2::uuid::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, id, report)
	f.exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT id,'management.client-capabilities','management.client-capabilities',ddm_client_capabilities,$2,now() FROM mdm_enrolments WHERE id=$1`, id, report)
	identity, err := brewcrypto.ParseInstanceIdentity(f.instance.String())
	if err != nil {
		t.Fatal(err)
	}
	assetKeys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x74}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	cipher := brewcrypto.NewHostedAssetCipher(assetKeys, identity)
	engine := declarative.NewPostgresEngine(f.pool, false, "https://assets.example.test").WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(cipher)
	engine.BindAppConfigurations(f.queue, f.envelope)
	var app uuid.UUID
	if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
		if err != nil {
			return err
		}
		app, err = engine.PublishManagedAppTx(ctx, tx, scope, id, install, []byte(`{"AppStoreID":"123456","InstallBehavior":{"Install":"Required","License":{"Assignment":"Device"}}}`))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,declaration_id,declared_at) VALUES($1,$2,'123456','STDQ',$3,$4,$5,now())`, install, unit, id, channel, app)

	listener := assetdelivery.NewHandler(assetdelivery.NewPostgresRepository(f.assets).WithHostedAssetCipher(cipher))
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	der := server.Certificate().Raw
	digest := sha256.Sum256(der)
	f.exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,now()+interval '1 hour',$3)`, digest[:], der, channel)
	f.exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:])
	fetch := func(url string, want int) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, url, nil)
		req.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(der))
		w := httptest.NewRecorder()
		listener.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("app asset HTTP %d, want %d", w.Code, want)
		}
		return w.Body.String()
	}
	// reference sweeps and answers the URL of the app's configuration asset.
	reference := func() string {
		t.Helper()
		if _, err := f.queue.SweepAppConfigurationPage(ctx, uuid.Nil, 32); err != nil {
			t.Fatal(err)
		}
		var url string
		if err := f.pool.QueryRow(ctx, `SELECT COALESCE(ar.payload#>>'{Reference,DataURL}','') FROM mdm_declarations c JOIN mdm_declaration_revisions cr ON cr.id=c.current_revision_id
 LEFT JOIN mdm_declarations a ON a.identifier=cr.payload->>'LegacyAppConfigAssetReference' AND a.declaration_type='com.apple.asset.data'
 LEFT JOIN mdm_declaration_revisions ar ON ar.id=a.current_revision_id WHERE c.id=$1`, app).Scan(&url); err != nil {
			t.Fatal(err)
		}
		return url
	}

	if url := reference(); url != "" {
		t.Fatal("a configuration was published while Settings names no management app")
	}
	f.setting(runtimesettings.ManagementAppBundleID.Key(), bundle)
	first := reference()
	if !strings.HasPrefix(first, "https://assets.example.test/mdm/v1/assets/") {
		t.Fatal("the app has no configuration asset on the declarative route")
	}
	body := fetch(first, 200)
	if !strings.Contains(body, "<key>ServerURL</key><string>https://mdm.example.test</string>") || strings.Contains(body, "OrganisationName") || strings.Contains(body, "<string></string>") {
		t.Fatalf("declarative configuration without an organisation name: %s", body)
	}
	if again := reference(); again != first {
		t.Fatal("an unchanged configuration was published again")
	}
	f.setting(runtimesettings.OrganisationDisplayName.Key(), "Northwind")
	second := reference()
	if second == first || second == "" {
		t.Fatal("a new organisation name did not reach the declarative route")
	}
	fetch(first, 400)
	if body := fetch(second, 200); !strings.Contains(body, "<key>OrganisationName</key><string>Northwind</string>") {
		t.Fatalf("declarative configuration after the name change: %s", body)
	}
	f.origin = "https://mdm-new.example.test"
	third := reference()
	if body := fetch(third, 200); third == second || !strings.Contains(body, "https://mdm-new.example.test") || strings.Contains(body, "https://mdm.example.test<") {
		t.Fatalf("declarative configuration after the origin change: %s", body)
	}

	// An admin's own keys are kept, with the server's keys winning a clash.
	f.library(t, id, bundle, `<plist version="1.0"><dict><key>Theme</key><string>dark</string><key>ServerURL</key><string>https://elsewhere.example</string></dict></plist>`)
	fourth := reference()
	if body := fetch(fourth, 200); fourth == third || !strings.Contains(body, "<key>Theme</key><string>dark</string>") || !strings.Contains(body, "https://mdm-new.example.test") || strings.Contains(body, "elsewhere.example") {
		t.Fatalf("declarative configuration with an admin configuration: %s", body)
	}

	// The same configuration now comes from a rule-based group. A device that
	// drops off its roster without a verdict keeps the admin's keys.
	leave, _ := f.dynamicGroup(t, id, bundle)
	f.exec(`UPDATE mdm_app_config_assignments SET removed_at=clock_timestamp(),removed_by_user_id=$2 WHERE enrolment_id=$1 AND removed_at IS NULL`, id, f.user)
	grouped := reference()
	leave()
	if kept := reference(); kept != grouped {
		t.Fatal("a refused clear replaced the declarative configuration and dropped the admin's keys")
	}
}

// A Settings reply can acknowledge the command and still refuse its item. That
// is not a delivered configuration, so it is sent again (#4393).
func TestManagementAppServerConfigurationRetriesARefusedItem(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newManagementAppFixture(t)
	const bundle, channel = "com.example.management", "fixture-mgmt-refusing-ipad"
	ipad := f.device(channel, "ios", "16.7.1")
	f.install(ipad, channel, "123456", bundle, true)
	f.setting(runtimesettings.ManagementAppBundleID.Key(), bundle)
	send := signedAppConfigConnect(ctx, t, f.pool, f.queue, channel)
	idle := map[string]any{"Status": "Idle"}
	want := map[string]any{"ServerURL": "https://mdm.example.test"}

	first := pollSettings(t, send, idle, bundle)
	if first.command == "" || !sameConfiguration(first.configuration, want) {
		t.Fatalf("first configuration: %+v", first)
	}
	refusal := map[string]any{"CommandUUID": first.command, "Status": "Acknowledged", "Settings": []map[string]any{{"Item": "ApplicationConfiguration", "Identifier": bundle, "Status": "Error"}}}
	if got := pollSettings(t, send, refusal, bundle); got.command != "" {
		t.Fatal("a refused configuration was sent again before the retry wait")
	}
	f.retryDue()
	again := pollSettings(t, send, idle, bundle)
	if again.command == "" || again.command == first.command || !sameConfiguration(again.configuration, want) {
		t.Fatalf("a refused configuration was not sent again: %+v", again)
	}
	pollSettings(t, send, acknowledge(again.command, bundle), bundle)
	f.retryDue()
	if got := pollSettings(t, send, idle, bundle); got.command != "" {
		t.Fatal("a delivered configuration was sent again")
	}
}

// Changed server values never strip an admin's keys while clearing the admin's
// configuration is refused (#4393).
func TestManagementAppServerConfigurationKeepsAdminKeysWhileClearIsRefused(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newManagementAppFixture(t)
	const bundle, channel = "com.example.management", "fixture-mgmt-grouped-ipad"
	ipad := f.device(channel, "ios", "16.7.1")
	f.install(ipad, channel, "123456", bundle, true)
	f.setting(runtimesettings.ManagementAppBundleID.Key(), bundle)
	f.revision(t, bundle, `<plist version="1.0"><dict><key>Theme</key><string>dark</string></dict></plist>`)
	leave, rejoin := f.dynamicGroup(t, ipad, bundle)
	send := signedAppConfigConnect(ctx, t, f.pool, f.queue, channel)
	idle := map[string]any{"Status": "Idle"}
	want := map[string]any{"Theme": "dark", "ServerURL": "https://mdm.example.test"}

	// The admin's command and then the server's own command both carry the merge.
	next := pollSettings(t, send, idle, bundle)
	for range 2 {
		if next.command == "" || !sameConfiguration(next.configuration, want) {
			t.Fatalf("merged configuration: %+v", next)
		}
		next = pollSettings(t, send, acknowledge(next.command, bundle), bundle)
	}
	if next.command != "" {
		t.Fatalf("unexpected further configuration: %+v", next)
	}

	leave()
	f.setting(runtimesettings.OrganisationDisplayName.Key(), "Northwind")
	if got := pollSettings(t, send, idle, bundle); got.command != "" {
		t.Fatalf("a refused clear still replaced the device's configuration: %+v", got)
	}

	rejoin()
	f.retryDue()
	want["OrganisationName"] = "Northwind"
	if got := pollSettings(t, send, idle, bundle); got.command == "" || !sameConfiguration(got.configuration, want) {
		t.Fatalf("the held configuration was not delivered once the group resolved: %+v", got)
	}
}
