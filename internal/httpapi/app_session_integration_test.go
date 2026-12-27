//go:build !no_testdb

package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/appsession"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const appSessionBundle = "com.example.management"

type appSessionFixture struct {
	*managementAppFixture
	sessions *appsession.Service
	router   http.Handler
}

func newAppSessionFixture(t *testing.T) *appSessionFixture {
	t.Helper()
	f := &appSessionFixture{managementAppFixture: newManagementAppFixture(t)}
	settings := runtimesettings.NewStore(f.pool, runtimesettings.Shipped)
	var err error
	f.sessions, err = appsession.NewService(f.pool, f.envelope, func(ctx context.Context, tx pgx.Tx) (string, error) {
		return runtimesettings.ManagementAppBundleID.Get(ctx, settings.InTx(tx))
	})
	if err != nil {
		t.Fatal(err)
	}
	f.queue.WithServerAppConfiguration(func(context.Context, pgx.Tx) (appconfig.ServerValues, error) {
		return appconfig.NewServerValues(appSessionBundle, f.origin, "").WithBootstrap(f.sessions), nil
	})
	f.setting(runtimesettings.ManagementAppBundleID.Key(), appSessionBundle)
	postureLimits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	compliance, err := posture.NewService(f.pool, postureLimits)
	if err != nil {
		t.Fatal(err)
	}
	content, err := appsession.NewContent(f.sessions, settings, compliance)
	if err != nil {
		t.Fatal(err)
	}
	// The serving composition: the router with its route authority manifest,
	// behind the device host gate.
	router, err := NewRouter(RouterConfig{ReleaseVersion: "fixture-app-session", Ready: adeComposeReadiness{},
		App: &AppRoutesConfig{DeviceOrigin: f.origin, Sessions: f.sessions, Content: content}})
	if err != nil {
		t.Fatal(err)
	}
	if f.router, err = ComposeDeviceHostGate(router, f.origin, ""); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *appSessionFixture) exchange(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, f.origin+appSessionPath, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	f.router.ServeHTTP(recorder, request.WithContext(t.Context()))
	return recorder
}

func (f *appSessionFixture) resolve(t *testing.T, token string) (appsession.Identity, error) {
	t.Helper()
	var identity appsession.Identity
	err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
		var err error
		identity, err = f.sessions.Resolve(t.Context(), tx, token, "BrewMDM-App/1.0")
		return err
	})
	return identity, err
}

func bootstrapBody(value string) string {
	encoded, _ := json.Marshal(map[string]any{"schemaVersion": 1, "bootstrap": value})
	return string(encoded)
}

func appToken(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		SchemaVersion int
		Session       struct{ Token, ExpiresAt string }
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.SchemaVersion != 1 || body.Session.Token == "" || body.Session.ExpiresAt == "" {
		t.Fatalf("exchange answered %d", response.Code)
	}
	return body.Session.Token
}

// The device's own configuration carries a single-use bootstrap, which becomes
// one session for that enrolment and no other (#4394).
func TestManagementAppSessionBootstrapAndRevocation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newAppSessionFixture(t)
	const channel, otherChannel = "fixture-session-ipad", "fixture-session-other-ipad"
	ipad := f.device(channel, "ios", "16.7.1")
	other := f.device(otherChannel, "ios", "16.7.1")
	f.install(ipad, channel, "123456", appSessionBundle, true)
	f.install(other, otherChannel, "123456", appSessionBundle, true)
	send := signedAppConfigConnect(ctx, t, f.pool, f.queue, channel)
	sendOther := signedAppConfigConnect(ctx, t, f.pool, f.queue, otherChannel)
	idle := map[string]any{"Status": "Idle"}

	// deliver polls until the device is sent a configuration and returns its
	// bootstrap, or "" for a configuration without one.
	deliver := func(send func(*testing.T, map[string]any) []byte) string {
		t.Helper()
		got := pollSettings(t, send, idle, appSessionBundle)
		if got.command == "" {
			t.Fatal("no configuration was delivered")
		}
		value, _ := got.configuration["Bootstrap"].(string)
		pollSettings(t, send, acknowledge(got.command, appSessionBundle), appSessionBundle)
		return value
	}
	first := deliver(send)
	if first == "" || len(first) > appsession.LimitsV1().BootstrapMaxBytes {
		t.Fatal("the configuration carries no usable bootstrap")
	}
	if got := pollSettings(t, send, idle, appSessionBundle); got.command != "" {
		t.Fatal("a new bootstrap was minted on the next check-in")
	}
	otherValue := deliver(sendOther)
	if otherValue == "" || otherValue == first {
		t.Fatal("two devices share a bootstrap")
	}

	token := appToken(t, f.exchange(t, bootstrapBody(first)))
	identity, err := f.resolve(t, token)
	if err != nil || identity.Enrolment != ipad {
		t.Fatalf("the session does not resolve to its enrolment: %v", err)
	}

	// Every refusal is the same status and bytes.
	f.exec(`UPDATE mdm_app_bootstraps SET expires_at=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, other)
	unknown := f.exchange(t, bootstrapBody("unknown-value"))
	if unknown.Code != http.StatusUnauthorized {
		t.Fatalf("unknown value answered %d", unknown.Code)
	}
	for name, body := range map[string]string{
		"spent": bootstrapBody(first), "expired": bootstrapBody(otherValue), "empty": bootstrapBody(""),
		"not JSON": "{", "unknown field": `{"schemaVersion":1,"bootstrap":"x","deviceId":"y"}`,
		"too long": bootstrapBody(strings.Repeat("a", appsession.LimitsV1().BootstrapMaxBytes+1)),
	} {
		got := f.exchange(t, body)
		if got.Code != unknown.Code || got.Body.String() != unknown.Body.String() {
			t.Errorf("%s: %d %s", name, got.Code, got.Body.String())
		}
	}

	// A live session ends the delivery: the next configuration has no value.
	if value := deliver(send); value != "" {
		t.Fatal("a bootstrap is still delivered to a device with a session")
	}

	// renew checks that the session is refused and a new bootstrap follows.
	ended := func(name string) {
		t.Helper()
		if _, err := f.resolve(t, token); !errors.Is(err, appsession.ErrUnauthorized) {
			t.Fatalf("%s did not end the session: %v", name, err)
		}
	}
	renew := func() {
		t.Helper()
		value := deliver(send)
		if value == "" {
			t.Fatal("no new bootstrap after the session ended")
		}
		token = appToken(t, f.exchange(t, bootstrapBody(value)))
		if _, err := f.resolve(t, token); err != nil {
			t.Fatal(err)
		}
		if deliver(send) != "" {
			t.Fatal("the spent bootstrap was not removed from the configuration")
		}
	}

	f.exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	ended("re-enrolment")
	renew()

	f.exec(`UPDATE mdm_apps_books_installs SET retired_at=clock_timestamp() WHERE enrolment_id=$1 AND retired_at IS NULL`, ipad)
	ended("app removal")
	f.install(ipad, channel, "123456", appSessionBundle, false)
	ended("app installed again")

	// Unenrolment and erasure, on the other device.
	f.exec(`UPDATE mdm_app_bootstraps SET expires_at=clock_timestamp()+interval '1 hour' WHERE enrolment_id=$1`, other)
	otherToken := appToken(t, f.exchange(t, bootstrapBody(otherValue)))
	command, queue := uuid.New(), uuid.New()
	f.exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'EraseDevice',convert_to('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>','UTF8'),clock_timestamp()+interval '1 hour')`, command, uuid.NewString())
	f.exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1000,'acknowledged')`, queue, other, command)
	if _, err := f.resolve(t, otherToken); !errors.Is(err, appsession.ErrUnauthorized) {
		t.Fatalf("erasure did not end the session: %v", err)
	}
	f.exec(`DELETE FROM mdm_enrolment_queue WHERE id=$1`, queue)
	if _, err := f.resolve(t, otherToken); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, other)
	if _, err := f.resolve(t, otherToken); !errors.Is(err, appsession.ErrUnauthorized) {
		t.Fatalf("unenrolment did not end the session: %v", err)
	}

	// Only digests are stored, and the audit trail holds neither secret.
	digest := sha256.Sum256([]byte(first))
	var stored, audited int
	if err := f.migration.QueryRow(ctx, `SELECT count(*) FROM mdm_app_bootstraps WHERE value_digest=$1`, digest[:]).Scan(&stored); err != nil || stored != 1 {
		t.Fatalf("bootstrap digest rows: %d %v", stored, err)
	}
	if err := f.migration.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type LIKE 'mdm.app-session.%' AND (strpos(data::text,$1)>0 OR strpos(data::text,$2)>0)`, first, token).Scan(&audited); err != nil || audited != 0 {
		t.Fatalf("audit rows holding a secret: %d %v", audited, err)
	}
	var created, refused int
	if err := f.migration.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='mdm.app-session.created'),count(*) FILTER (WHERE event_type='mdm.app-session.refused') FROM audit_events`).Scan(&created, &refused); err != nil || created != 3 || refused != 7 {
		t.Fatalf("audited creations and refusals: %d %d %v", created, refused, err)
	}
}

// The device limit answers 429 and leaves the value to be used later (#4394).
func TestManagementAppSessionDeviceLimitLeavesTheBootstrapUnspent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newAppSessionFixture(t)
	const channel = "fixture-session-limited-ipad"
	ipad := f.device(channel, "ios", "16.7.1")
	f.install(ipad, channel, "123456", appSessionBundle, true)
	mint := func() string {
		t.Helper()
		var value string
		if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
			var err error
			_, value, err = f.sessions.Bootstrap(ctx, tx, ipad, appSessionBundle)
			return err
		}); err != nil || value == "" {
			t.Fatalf("mint: %v", err)
		}
		return value
	}
	for range appsession.LimitsV1().DeviceAttempts {
		appToken(t, f.exchange(t, bootstrapBody(mint())))
		f.exec(`UPDATE mdm_app_sessions SET ended_at=clock_timestamp() WHERE enrolment_id=$1 AND ended_at IS NULL`, ipad)
	}
	value := mint()
	limited := f.exchange(t, bootstrapBody(value))
	if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") == "" {
		t.Fatalf("over the device limit answered %d", limited.Code)
	}
	var unspent bool
	digest := sha256.Sum256([]byte(value))
	if err := f.migration.QueryRow(ctx, `SELECT spent_at IS NULL FROM mdm_app_bootstraps WHERE value_digest=$1`, digest[:]).Scan(&unspent); err != nil || !unspent {
		t.Fatalf("a rate limited value was spent: %v", err)
	}

	// Repeated refusals of one bootstrap, and of one device over its limit,
	// write a bounded number of audit rows.
	spent := value
	f.exec(`UPDATE mdm_app_bootstraps SET spent_at=clock_timestamp() WHERE value_digest=$1`, digest[:])
	value = mint()
	for range 2 * appsession.LimitsV1().RefusalAuditRows {
		if code := f.exchange(t, bootstrapBody(value)).Code; code != http.StatusTooManyRequests {
			t.Fatalf("over the device limit answered %d", code)
		}
		if code := f.exchange(t, bootstrapBody(spent)).Code; code != http.StatusUnauthorized {
			t.Fatalf("a spent value answered %d", code)
		}
	}
	for _, reason := range []string{"refused", "rate-limited"} {
		var rows int
		if err := f.migration.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.app-session.refused' AND data->>'reason'=$1`, reason).Scan(&rows); err != nil || rows != appsession.LimitsV1().RefusalAuditRows {
			t.Fatalf("%s audit rows: %d %v", reason, rows, err)
		}
	}
}

// call makes one request of the app's read routes and decodes the answer.
func (f *appSessionFixture) call(t *testing.T, method, path, token string) (int, map[string]any) {
	t.Helper()
	request := httptest.NewRequest(method, f.origin+path, strings.NewReader("{}"))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("User-Agent", "BrewMDM-App/1.2.3")
	recorder := httptest.NewRecorder()
	f.router.ServeHTTP(recorder, request.WithContext(t.Context()))
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s %s answered %d with no JSON", method, path, recorder.Code)
	}
	return recorder.Code, body
}

// The app reads its own device's organisation, state and notices, and nothing
// of another device's (#4395).
func TestManagementAppReadsItsOwnDevice(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newAppSessionFixture(t)
	const channel, otherChannel, unreachedChannel = "fixture-app-ipad", "fixture-app-other-ipad", "fixture-app-silent-ipad"
	ipad := f.device(channel, "ios", "16.7.1")
	other := f.device(otherChannel, "ios", "16.7.1")
	unreached := f.device(unreachedChannel, "ios", "16.7.1")
	for enrolment, serial := range map[uuid.UUID]string{ipad: channel, other: otherChannel, unreached: unreachedChannel} {
		f.install(enrolment, serial, "123456", appSessionBundle, true)
	}
	signIn := func(enrolment uuid.UUID) string {
		t.Helper()
		var value string
		if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
			var err error
			_, value, err = f.sessions.Bootstrap(ctx, tx, enrolment, appSessionBundle)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return appToken(t, f.exchange(t, bootstrapBody(value)))
	}
	token, otherToken := signIn(ipad), signIn(other)

	for _, path := range []string{appOrganisationPath, appDevicePath, appNoticesPath} {
		for name, refused := range map[string]string{"no session": "", "unknown session": "nobody"} {
			if code, _ := f.call(t, http.MethodGet, path, refused); code != http.StatusUnauthorized {
				t.Errorf("%s with %s answered %d", path, name, code)
			}
		}
	}

	unread := appNoticesPath + "/" + uuid.NewString() + "/read"
	for name, refused := range map[string]string{"no session": "", "unknown session": "nobody"} {
		if code, _ := f.call(t, http.MethodPost, unread, refused); code != http.StatusUnauthorized {
			t.Errorf("a read receipt with %s answered %d", name, code)
		}
	}

	f.setting(runtimesettings.OrganisationDisplayName.Key(), "Northwind")
	f.setting(runtimesettings.OrganisationHelpText.Key(), "Ask at the desk.")
	code, body := f.call(t, http.MethodGet, appOrganisationPath, token)
	organisation, _ := body["organisation"].(map[string]any)
	if code != http.StatusOK || len(organisation) != 2 || organisation["name"] != "Northwind" || organisation["helpText"] != "Ask at the desk." {
		t.Fatalf("organisation: %d %v", code, body)
	}

	code, body = f.call(t, http.MethodGet, appDevicePath, token)
	device, _ := body["device"].(map[string]any)
	compliance, _ := body["compliance"].(map[string]any)
	if code != http.StatusOK || device["osName"] != "iPadOS" || device["osVersion"] != "16.7.1" || device["enrolment"] != "device" || device["supervised"] != true || compliance["state"] == nil || compliance["rules"] == nil {
		t.Fatalf("device: %d %v", code, body)
	}

	// An admin's notice reaches the device it was sent to and no other.
	actor, err := auth.NewStore(f.pool).AuthorizeSession(ctx, bytes.Repeat([]byte{0x43}, 32), bytes.Repeat([]byte{0x44}, 32), auth.GeneralSession)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := devicemessage.NewService(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	input := devicemessage.SendInput{Title: "Restart", Body: "Restart tonight."}
	if _, err := messages.Send(ctx, actor, devicemessage.Target{Kind: "device", ID: unreached.String()}, input, "fixture-unreached"); !errors.Is(err, devicemessage.ErrSendConflict) {
		t.Fatalf("a device whose app never signed in was sent a notice: %v", err)
	}
	sent, err := messages.Send(ctx, actor, devicemessage.Target{Kind: "device", ID: ipad.String()}, input, "fixture-send")
	if err != nil || sent.Recipients != 1 {
		t.Fatalf("send: %+v %v", sent, err)
	}
	listed := func(token string) []any {
		t.Helper()
		code, body := f.call(t, http.MethodGet, appNoticesPath, token)
		notices, ok := body["notices"].([]any)
		if code != http.StatusOK || !ok {
			t.Fatalf("notices: %d %v", code, body)
		}
		return notices
	}
	mine := listed(token)
	if len(mine) != 1 || mine[0].(map[string]any)["id"] != sent.ID || mine[0].(map[string]any)["read"] != false {
		t.Fatalf("notices of the recipient: %v", mine)
	}
	if theirs := listed(otherToken); len(theirs) != 0 {
		t.Fatalf("another device read the notice: %v", theirs)
	}
	readPath := appNoticesPath + "/" + sent.ID + "/read"
	notMine, _ := f.call(t, http.MethodPost, readPath, otherToken)
	missing, _ := f.call(t, http.MethodPost, appNoticesPath+"/"+uuid.NewString()+"/read", token)
	if notMine != http.StatusNotFound || missing != notMine {
		t.Fatalf("another device's notice and a missing one: %d %d", notMine, missing)
	}
	for range 2 {
		if code, _ := f.call(t, http.MethodPost, readPath, token); code != http.StatusOK {
			t.Fatalf("read answered %d", code)
		}
	}
	if listed(token)[0].(map[string]any)["read"] != true {
		t.Fatal("the read receipt was not recorded")
	}
	records, err := messages.ListForDevice(ctx, actor, ipad.String())
	if err != nil || len(records) != 1 || records[0].ReadAt == nil || records[0].DeliveredAt == nil {
		t.Fatalf("console record: %+v %v", records, err)
	}
	var version string
	if err := f.migration.QueryRow(ctx, `SELECT app_version FROM mdm_app_sessions WHERE enrolment_id=$1 AND ended_at IS NULL`, ipad).Scan(&version); err != nil || version != "1.2.3" {
		t.Fatalf("app version: %q %v", version, err)
	}

	// A device that authenticates again, perhaps for another person, reads none
	// of the earlier notices.
	f.exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	if code, _ := f.call(t, http.MethodGet, appNoticesPath, token); code != http.StatusUnauthorized {
		t.Fatalf("the old session still reads: %d", code)
	}
	if notices := listed(signIn(ipad)); len(notices) != 0 {
		t.Fatalf("notices of an earlier authentication: %v", notices)
	}
}

// On a personal iPhone under User Enrolment the app gets its session the same
// way, by the managed configuration of the user-licensed app, and the device
// summary holds only what such a device reports (#4395).
func TestManagementAppSessionOnUserEnrolment(t *testing.T) {
	ctx := t.Context()
	f := newAppSessionFixture(t)
	const channel = "fixture-personal-iphone"
	phone := uuid.New()
	f.exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES($1,'iOS','18.1','ios','iPhone',$2)`, channel, uuid.New())
	f.exec(`INSERT INTO mdm_channel_identity_namespaces(device_channel_id,namespace) VALUES($1,'user-enrollment')`, channel)
	f.exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'user-enrollment-device',true,1,'fixture.topic','fixture-magic','aa',false)`, phone, channel)
	f.exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_kind,rights_mask) VALUES($1,'fixed-user-enrollment',0)`, phone)
	// The licence is held by the person, so the install names no serial number.
	f.install(phone, uuid.NewString(), "123456", appSessionBundle, true)

	connect := signedAppConfigConnect(ctx, t, f.pool, f.queue, channel)
	send := func(t *testing.T, fields map[string]any) []byte {
		t.Helper()
		fields["EnrollmentID"] = channel
		return connect(t, fields)
	}
	got := pollSettings(t, send, map[string]any{"Status": "Idle"}, appSessionBundle)
	if got.command == "" {
		t.Fatal("no configuration was delivered to the User Enrolment")
	}
	value, _ := got.configuration["Bootstrap"].(string)
	if value == "" || got.configuration["ServerURL"] != f.origin {
		t.Fatal("the configuration lacks the server address or a bootstrap")
	}
	pollSettings(t, send, acknowledge(got.command, appSessionBundle), appSessionBundle)
	token := appToken(t, f.exchange(t, bootstrapBody(value)))
	if identity, err := f.resolve(t, token); err != nil || identity.Enrolment != phone {
		t.Fatalf("the session does not resolve to its enrolment: %v", err)
	}

	code, body := f.call(t, http.MethodGet, appDevicePath, token)
	device, _ := body["device"].(map[string]any)
	if code != http.StatusOK || device["enrolment"] != "account-driven-user" || device["osName"] != "iOS" || device["osVersion"] != "18.1" || device["supervised"] != false {
		t.Fatalf("device: %d %v", code, body)
	}
	// Nothing was reported for the name or model, and nothing fills the gap.
	for key := range device {
		switch key {
		case "enrolment", "osName", "osVersion", "supervised", "lastCheckInAt":
		default:
			t.Errorf("the summary holds %q, which the device did not report", key)
		}
	}

	actor, err := auth.NewStore(f.pool).AuthorizeSession(ctx, bytes.Repeat([]byte{0x43}, 32), bytes.Repeat([]byte{0x44}, 32), auth.GeneralSession)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := devicemessage.NewService(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := messages.Send(ctx, actor, devicemessage.Target{Kind: "device", ID: phone.String()}, devicemessage.SendInput{Title: "Restart", Body: "Restart tonight."}, "fixture-personal")
	if err != nil || sent.Recipients != 1 {
		t.Fatalf("send: %+v %v", sent, err)
	}
	code, body = f.call(t, http.MethodGet, appNoticesPath, token)
	if notices, _ := body["notices"].([]any); code != http.StatusOK || len(notices) != 1 {
		t.Fatalf("notices: %d %v", code, body)
	}

	f.exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, phone)
	if _, err := f.resolve(t, token); !errors.Is(err, appsession.ErrUnauthorized) {
		t.Fatalf("unenrolment did not end the session: %v", err)
	}
}

// mint answers the bootstrap a device's configuration would carry now.
func (f *appSessionFixture) mint(t *testing.T, enrolment uuid.UUID) string {
	t.Helper()
	var value string
	if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
		var err error
		_, value, err = f.sessions.Bootstrap(t.Context(), tx, enrolment, appSessionBundle)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return value
}

// signIn gives a fresh iPad with the app a session.
func (f *appSessionFixture) signIn(t *testing.T, channel string) (uuid.UUID, string) {
	t.Helper()
	ipad := f.device(channel, "ios", "16.7.1")
	f.install(ipad, channel, "123456", appSessionBundle, true)
	return ipad, appToken(t, f.exchange(t, bootstrapBody(f.mint(t, ipad))))
}

// A user can remove the app with its install record still in place. What the
// device then reports ends the session for good, and a new bootstrap follows
// (#4394).
func TestManagementAppSessionEndsWhenTheDeviceReportsTheAppGone(t *testing.T) {
	t.Parallel()
	f := newAppSessionFixture(t)

	// The list of installed applications.
	ipad, token := f.signIn(t, "fixture-removed-ipad")
	command := uuid.New()
	f.exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','list',clock_timestamp()+interval '1 hour')`, command, uuid.NewString())
	report := func(enrolment uuid.UUID, state, identifier, at string) {
		t.Helper()
		f.exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
 VALUES($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList',
  jsonb_build_object('schemaVersion',1,'state',$3::text,'observedCount',1,'items',CASE WHEN $3::text='reported' THEN jsonb_build_array(jsonb_build_object('Identifier',$4::text)) END),
  clock_timestamp()+$5::interval)
 ON CONFLICT (enrolment_id,path) DO UPDATE SET value=EXCLUDED.value,observed_at=EXCLUDED.observed_at`, enrolment, command, state, identifier, at)
	}
	for name, fact := range map[string][3]string{
		"a list that has the app":  {"reported", appSessionBundle, "1 second"},
		"an older list without it": {"reported", "com.example.other", "-1 hour"},
		"an unreadable list":       {"invalid", "", "1 second"},
	} {
		report(ipad, fact[0], fact[1], fact[2])
		if _, err := f.resolve(t, token); err != nil {
			t.Fatalf("%s ended the session: %v", name, err)
		}
	}
	refused := func(token, when string) {
		t.Helper()
		if code, _ := f.call(t, http.MethodGet, appDevicePath, token); code != http.StatusUnauthorized {
			t.Fatalf("%s answered %d", when, code)
		}
	}
	report(ipad, "reported", "com.example.other", "0 seconds")
	refused(token, "a list without the app")
	report(ipad, "reported", appSessionBundle, "0 seconds")
	refused(token, "a refused session after a later list with the app")
	value := f.mint(t, ipad)
	if value == "" || value != f.mint(t, ipad) {
		t.Fatal("no single new bootstrap after the app was removed")
	}
	if _, err := f.resolve(t, appToken(t, f.exchange(t, bootstrapBody(value)))); err != nil {
		t.Fatalf("the session of the reinstalled app: %v", err)
	}

	// Declarative status.
	declared, declaredToken := f.signIn(t, "fixture-removed-declared-ipad")
	status := uuid.New()
	f.exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT $1,e.id,'{}',sha256('fixture'),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, status, declared)
	f.exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at)
 VALUES($1,'app.managed.list',$2,'{"state":"managed"}',$3,clock_timestamp())`, declared, "app.managed.list["+appSessionBundle+"]", status)
	if _, err := f.resolve(t, declaredToken); err != nil {
		t.Fatalf("a managed app ended the session: %v", err)
	}
	f.exec(`UPDATE mdm_declaration_status_facts SET value='{"state":"managed-but-uninstalled"}',observed_at=clock_timestamp() WHERE enrolment_id=$1`, declared)
	refused(declaredToken, "managed-but-uninstalled")
	f.exec(`UPDATE mdm_declaration_status_facts SET value='{"state":"managed"}',observed_at=clock_timestamp() WHERE enrolment_id=$1`, declared)
	refused(declaredToken, "a refused session after the app is managed again")

	// A removed app makes no request. The next check-in records the end.
	const channel = "fixture-removed-quiet-ipad"
	quiet, quietToken := f.signIn(t, channel)
	send := signedAppConfigConnect(t.Context(), t, f.pool, f.queue, channel)
	report(quiet, "reported", "com.example.other", "0 seconds")
	send(t, map[string]any{"Status": "Idle"})
	report(quiet, "reported", appSessionBundle, "0 seconds")
	refused(quietToken, "a session ended at check-in")

	// The check-in records it too for a device the configuration checks then
	// skip, here one whose app is managed declaratively.
	const skippedChannel = "fixture-removed-skipped-ipad"
	skipped, _ := f.signIn(t, skippedChannel)
	skippedStatus := uuid.New()
	f.exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT $1,e.id,'{}',sha256('fixture-skipped'),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, skippedStatus, skipped)
	f.exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at)
 VALUES($1,'app.managed.list',$2,jsonb_build_object('identifier',$3::text,'declaration-identifier','fixture','state','managed-but-uninstalled'),$4,clock_timestamp())`,
		skipped, "app.managed.list["+appSessionBundle+"]", appSessionBundle, skippedStatus)
	signedAppConfigConnect(t.Context(), t, f.pool, f.queue, skippedChannel)(t, map[string]any{"Status": "Idle"})
	var ended bool
	if err := f.migration.QueryRow(t.Context(), `SELECT ended_at IS NOT NULL FROM mdm_app_sessions WHERE enrolment_id=$1`, skipped).Scan(&ended); err != nil || !ended {
		t.Fatalf("a check-in left the lost session of a skipped device open: %v %v", ended, err)
	}
}

// The routes answer only on the device origin, and only while the app is still
// the one the session was made for (#4394).
func TestManagementAppSessionHostAppAndChannel(t *testing.T) {
	t.Parallel()
	f := newAppSessionFixture(t)
	ipad, token := f.signIn(t, "fixture-host-ipad")

	request := httptest.NewRequest(http.MethodGet, "https://console.example.test"+appDevicePath, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	f.router.ServeHTTP(recorder, request.WithContext(t.Context()))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("another host answered %d", recorder.Code)
	}
	if code, _ := f.call(t, http.MethodGet, appDevicePath, token); code != http.StatusOK {
		t.Fatalf("the device origin answered %d", code)
	}

	f.setting(runtimesettings.ManagementAppBundleID.Key(), "com.example.replacement")
	if code, _ := f.call(t, http.MethodGet, appDevicePath, token); code != http.StatusUnauthorized {
		t.Fatalf("a changed bundle identifier left the session: %d", code)
	}
	f.setting(runtimesettings.ManagementAppBundleID.Key(), appSessionBundle)

	receipt, digest := uuid.New(), bytes.Repeat([]byte{7}, 32)
	f.exec(`INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,$2,$3,$2,$4,'fixture-host-ipad',clock_timestamp(),1,1,1,0)`, receipt, digest, f.user, ipad)
	f.exec(`INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES('fixture-host-ipad',$1,clock_timestamp())`, receipt)
	if code, _ := f.call(t, http.MethodGet, appDevicePath, token); code != http.StatusUnauthorized {
		t.Fatalf("a retired channel left the session: %d", code)
	}
}

// Behind the tunnel every device and every stranger arrives from one address.
// Values the server does not hold never stand between a device and its
// session, and do not write an audit row for each attempt (#4394).
func TestManagementAppSessionStrangersCannotBlockADevice(t *testing.T) {
	t.Parallel()
	f := newAppSessionFixture(t)
	ipad := f.device("fixture-stranger-ipad", "ios", "16.7.1")
	f.install(ipad, "fixture-stranger-ipad", "123456", appSessionBundle, true)
	value := f.mint(t, ipad)
	const attempts = 100
	codes := map[int]int{}
	for i := range attempts {
		codes[f.exchange(t, bootstrapBody(fmt.Sprintf("unknown-%03d", i))).Code]++
	}
	if code := f.exchange(t, bootstrapBody(value)).Code; code != http.StatusOK {
		t.Fatalf("after unknown values from the same address the device's bootstrap answered %d", code)
	}
	if codes[http.StatusUnauthorized] != attempts {
		t.Fatalf("unknown values answered %v", codes)
	}
	var rows int
	if err := f.migration.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.app-session.refused'`).Scan(&rows); err != nil || rows == 0 || rows >= attempts {
		t.Fatalf("audit rows for %d unknown values: %d %v", attempts, rows, err)
	}
}

// An exchange whose answer is lost leaves a session nobody holds. One that no
// request has used gives way to a new bootstrap; the spent value stays spent,
// and a session in use is not replaced (#4394).
func TestManagementAppSessionReplacesAnUnreceivedSession(t *testing.T) {
	t.Parallel()
	f := newAppSessionFixture(t)
	age := func(enrolment uuid.UUID) {
		f.exec(`UPDATE mdm_app_sessions SET created_at=created_at-interval '1 hour' WHERE enrolment_id=$1`, enrolment)
	}
	ipad := f.device("fixture-lost-answer-ipad", "ios", "16.7.1")
	f.install(ipad, "fixture-lost-answer-ipad", "123456", appSessionBundle, true)
	spent := f.mint(t, ipad)
	lost := appToken(t, f.exchange(t, bootstrapBody(spent)))
	if value := f.mint(t, ipad); value != "" {
		t.Fatal("a session just made gave way to a new bootstrap")
	}
	age(ipad)
	value := f.mint(t, ipad)
	if value == "" || value == spent {
		t.Fatal("an unreceived session still blocks a new bootstrap")
	}
	var ended int
	if err := f.migration.QueryRow(t.Context(), `SELECT count(*) FROM audit_events a JOIN mdm_app_sessions s ON s.id=(a.data->>'sessionId')::uuid AND s.enrolment_id=a.subject_id
 WHERE a.event_type='mdm.app-session.ended' AND a.data->>'reason'='unreceived' AND s.enrolment_id=$1 AND s.ended_at IS NOT NULL`, ipad).Scan(&ended); err != nil || ended != 1 {
		t.Fatalf("audit rows for the unreceived session = %d, %v; want 1", ended, err)
	}
	if code := f.exchange(t, bootstrapBody(spent)).Code; code != http.StatusUnauthorized {
		t.Fatalf("the spent bootstrap answered %d", code)
	}
	if _, err := f.resolve(t, lost); !errors.Is(err, appsession.ErrUnauthorized) {
		t.Fatalf("the replaced session: %v", err)
	}

	used := appToken(t, f.exchange(t, bootstrapBody(value)))
	if _, err := f.resolve(t, used); err != nil {
		t.Fatal(err)
	}
	age(ipad)
	if value := f.mint(t, ipad); value != "" {
		t.Fatal("a session in use gave way to a new bootstrap")
	}
	if _, err := f.resolve(t, used); err != nil {
		t.Fatalf("the session in use: %v", err)
	}
}

// A device that authenticates again between being chosen for a notice and the
// notice being written is not sent it as its new self; and a scoped person's
// scope holds an iPad by its enrolment (#4395).
func TestManagementAppNoticeGenerationAndDeviceScope(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newAppSessionFixture(t)
	ipad, _ := f.signIn(t, "fixture-notice-ipad")
	other, _ := f.signIn(t, "fixture-notice-other-ipad")

	person, session, group := uuid.New(), uuid.New(), uuid.New()
	sessionToken := bytes.Repeat([]byte{0x45}, 32)
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", sessionToken)
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x46}, 32))
	f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, person)
	f.exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, person, token[:], csrf[:])
	testdb.SignIn(ctx, t, f.migration, session)
	if err := pgx.BeginFunc(ctx, f.migration, func(tx pgx.Tx) error {
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Scoped iPads',1,$2,now(),now())`, []any{group, f.user}},
			{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Scoped iPads',decode(repeat('01',32),'hex'),$2,now())`, []any{group, f.user}},
			{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, []any{group, ipad}},
			{`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, []any{person, f.user}},
			{`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, []any{person, group}},
		} {
			if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store := auth.NewStore(f.pool)
	for enrolment, admitted := range map[uuid.UUID]bool{ipad: true, other: false} {
		verdict, err := store.DeviceGroupScope(ctx, sessionToken, auth.OperationFor("test.device-message", authz.OperationsCreate), devicescope.Target{Kind: devicescope.TargetDevice, ID: enrolment})
		if err != nil || !verdict.Restricted || verdict.Admitted != admitted {
			t.Fatalf("scope of %v: %+v %v, want admitted %t", enrolment, verdict, err, admitted)
		}
	}

	// The device authenticates again as the message row is written.
	f.exec(`CREATE FUNCTION fixture_reauthenticate() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
 BEGIN UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='fixture-notice-ipad'; RETURN NEW; END $$`)
	f.exec(`CREATE TRIGGER fixture_reauthenticate AFTER INSERT ON device_messages FOR EACH ROW EXECUTE FUNCTION fixture_reauthenticate()`)
	actor, err := store.AuthorizeSession(ctx, bytes.Repeat([]byte{0x43}, 32), bytes.Repeat([]byte{0x44}, 32), auth.GeneralSession)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := devicemessage.NewService(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := messages.Send(ctx, actor, devicemessage.Target{Kind: "device", ID: ipad.String()}, devicemessage.SendInput{Title: "Restart", Body: "Restart tonight."}, "fixture-generation"); err != nil {
		t.Fatal(err)
	}
	var current bool
	if err := f.migration.QueryRow(ctx, `SELECT bool_or(r.authentication_generation=d.authentication_generation) FROM mdm_app_notice_recipients r
 JOIN mdm_enrolments e ON e.id=r.enrolment_id JOIN mdm_devices d USING(device_channel_id) WHERE r.enrolment_id=$1`, ipad).Scan(&current); err != nil || current {
		t.Fatalf("the notice carries the new authentication: %t %v", current, err)
	}
}

// The app cannot decode an organisation with no name, words a date only on a
// non-compliant rule, and has its own wording for three rule ids only (#4395).
func TestManagementAppAnswersDecodeInTheApp(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newAppSessionFixture(t)
	const channel = "fixture-wording-ipad"
	ipad, token := f.signIn(t, channel)

	code, body := f.call(t, http.MethodGet, appOrganisationPath, token)
	organisation, _ := body["organisation"].(map[string]any)
	if code != http.StatusOK || organisation["name"] != "your organisation" {
		t.Errorf("organisation with no name set: %d %v", code, body)
	}

	// A check policy with a grace period and a minimum version the device is below.
	group := uuid.New()
	if err := pgx.BeginFunc(ctx, f.migration, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Grace iPads',1,$2,now(),now())`, group, f.user); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Grace iPads',decode(repeat('01',32),'hex'),$2,now())`, group, f.user); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, ipad)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO mdm_device_os_observations(device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id)
 SELECT device_channel_id,os_version,clock_timestamp(),authentication_generation,'authenticate',authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel)
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	checks, err := posture.NewService(f.pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := auth.NewStore(f.pool).AuthorizeSession(ctx, bytes.Repeat([]byte{0x43}, 32), bytes.Repeat([]byte{0x44}, 32), auth.GeneralSession)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checks.CreateCheckPolicy(ctx, owner, posture.CheckPolicyRequest{
		Name: "iPad grace", Platform: "ios", RuleIDs: []string{"os-current", "restricted-apps"}, GroupIDs: []string{group.String()},
		GraceDays: 30, OSVersionBounds: posture.OSVersionBounds{MinimumOSVersion: "27.0"}, RestrictedBundleIDs: []string{"com.example.restricted"},
	}); err != nil {
		t.Fatal(err)
	}

	code, body = f.call(t, http.MethodGet, appDevicePath, token)
	compliance, _ := body["compliance"].(map[string]any)
	list, _ := compliance["rules"].([]any)
	rules := map[any]map[string]any{}
	for _, item := range list {
		rule, _ := item.(map[string]any)
		rules[rule["id"]] = rule
	}
	current := rules["os-current"]
	if code != http.StatusOK || current["state"] != "non-compliant" || current["reason"] != "grace-period" || current["dueAt"] == nil {
		t.Errorf("a rule in its grace period: %d %v", code, current)
	}
	if name := rules["restricted-apps"]["name"]; name != "No restricted apps installed" {
		t.Errorf("a rule the app has no wording for: %v", rules["restricted-apps"])
	}
}
