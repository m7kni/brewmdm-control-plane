package servicecert_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// canary is the CA challenge. It must reach the device's InstallProfile body
// and nothing else: no table, response, error, audit fact or log line.
const canary = "SCEP-CHALLENGE-CANARY-4b7e91"

// testCustody seals with a real AEAD bound to the record id, so a plaintext
// challenge never sits in a ciphertext column during the test.
type testCustody struct {
	aead cipher.AEAD
	fail error // when set, every open fails with it
}

func newTestCustody(t *testing.T) *testCustody {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return &testCustody{aead: aead}
}

func (c *testCustody) SealMDMServiceCertificateChallenge(_ context.Context, id string, plaintext []byte) (brewcrypto.SealedMDMServiceCertificateChallenge, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return brewcrypto.SealedMDMServiceCertificateChallenge{}, err
	}
	sealed := c.aead.Seal(nil, nonce, plaintext, []byte(id))
	boundary := len(sealed) - c.aead.Overhead()
	return brewcrypto.SealedMDMServiceCertificateChallenge{DEKGeneration: 1, AADVersion: 1, Nonce: nonce, Ciphertext: sealed[:boundary], Tag: sealed[boundary:]}, nil
}

func (c *testCustody) OpenMDMServiceCertificateChallenge(_ context.Context, id string, sealed brewcrypto.SealedMDMServiceCertificateChallenge) ([]byte, error) {
	if c.fail != nil {
		return nil, c.fail
	}
	return c.aead.Open(nil, sealed.Nonce, append(append([]byte(nil), sealed.Ciphertext...), sealed.Tag...), []byte(id))
}

type fixture struct {
	ctx     context.Context
	h       *testdb.Harness
	service *servicecert.Service
	queue   *mdmcommand.PostgresQueue
	owner   auth.Session
	custody *testCustody
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithLimits(t, nil)
}

func newFixtureWithLimits(t *testing.T, configure func(*adminapi.ServiceCertificateLimits)) *fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	files := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		raw, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(&limits)
	}
	custody := newTestCustody(t)
	service, err := servicecert.NewService(h.ApplicationPool(), custody, limits, "https://mdm.example.test")
	if err != nil {
		t.Fatal(err)
	}
	route := mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{"InstallProfile": service, "RemoveProfile": service}}
	f := &fixture{ctx: ctx, h: h, service: service, custody: custody, queue: mdmcommand.NewPostgresQueue(h.ApplicationPool()).WithSecretMaterialiser(route)}
	f.owner = f.session(t, authz.Owner)
	return f
}

func (f *fixture) session(t *testing.T, role authz.Role) auth.Session {
	t.Helper()
	user, sid := uuid.NewString(), uuid.NewString()
	pool := f.h.ApplicationPool()
	if _, err := pool.Exec(f.ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("token:"+sid)), sha256.Sum256([]byte("csrf:"+sid))
	if _, err := pool.Exec(f.ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, sid, user, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(f.ctx, t, pool, sid)
	return auth.Session{ID: sid, UserID: user, Scope: authz.GeneralSession}
}

// enrol seeds one enabled device-channel enrolment with every access right.
func (f *fixture) enrol(t *testing.T, channel, platform, family, osName string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	pool := f.h.ApplicationPool()
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,serial_number,hardware_udid) VALUES($1,$2,$3,$4,'15.0','SERIALFIXTURE1','UDIDFIXTURE1')`, channel, platform, family, osName); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, id, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func settings() servicecert.Settings {
	return servicecert.Settings{
		DisplayName: "Lab network identity", IssuerOwner: "Example Lab PKI", CAURL: "https://ca.example.test/scep",
		Subject:        []servicecert.SubjectAttribute{{Type: "CN", Value: "mac-{{serial_number}}"}},
		SubjectAltName: servicecert.SubjectAltName{DNSName: "{{enrolment_id}}.devices.example.test"},
		KeySize:        2048, KeyUsage: 5, ValidityDays: 90, RenewalWindowDays: 14,
		WiFi: &servicecert.WiFi{SSID: "ExampleLab", AutoJoin: true}, SoleManagementRoute: true,
		VPN: &servicecert.VPN{Name: "Lab VPN", RemoteAddress: "vpn.example.test", RemoteIdentifier: "vpn.example.test", LocalIdentifier: "{{serial_number}}"},
	}
}

var byteaHex = regexp.MustCompile(`\\{1,2}x([0-9a-f]+)`)

// dump renders every row of every table in the application schema (listed
// from information_schema, so a new table is covered without editing this),
// with bytea columns decoded.
func (f *fixture) dump(t *testing.T) string {
	t.Helper()
	rows, err := f.h.MigrationPool().Query(f.ctx, `SELECT quote_ident(table_schema)||'.'||quote_ident(table_name) FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, table)
	}
	rows.Close()
	if len(tables) < 50 {
		t.Fatalf("only %d tables listed", len(tables))
	}
	var out strings.Builder
	for _, table := range tables {
		var text string
		// #nosec G201 -- table names come from information_schema, quoted by quote_ident.
		if err := f.h.MigrationPool().QueryRow(f.ctx, fmt.Sprintf(`SELECT COALESCE(string_agg(row_to_json(t)::text, E'\n'),'') FROM %s t`, table)).Scan(&text); err != nil {
			t.Fatalf("dump %s: %v", table, err)
		}
		out.WriteString(text)
		for _, match := range byteaHex.FindAllStringSubmatch(text, -1) {
			if raw, err := hex.DecodeString(match[1]); err == nil {
				out.Write(raw)
			}
		}
	}
	return out.String()
}

// canaryForms is the canary plus its three base64 alignments: the run of
// base64 characters determined only by the canary's bytes whatever bytes
// precede it, so a challenge inside an encoded profile is still found.
func canaryForms() []string {
	forms := []string{canary}
	for offset := 0; offset < 3; offset++ {
		encoded := base64.StdEncoding.EncodeToString(append(bytes.Repeat([]byte{0}, offset), canary...))
		first := (8*offset + 5) / 6
		last := (8*(offset+len(canary)) - 6) / 6
		forms = append(forms, encoded[first:last+1])
	}
	return forms
}

func containsCanary(text string) bool {
	for _, form := range canaryForms() {
		if strings.Contains(text, form) {
			return true
		}
	}
	return false
}

func (f *fixture) assertNoCanary(t *testing.T, where string, values ...any) {
	t.Helper()
	if containsCanary(f.dump(t)) {
		t.Fatalf("%s: the challenge is stored in a table", where)
	}
	for _, value := range values {
		encoded, _ := json.Marshal(value)
		if containsCanary(string(encoded)) || containsCanary(fmt.Sprint(value)) {
			t.Fatalf("%s: the challenge is in a returned value", where)
		}
	}
}

// The base64 forms find the canary inside an encoded profile body.
func TestCanaryFormsFindAnEncodedChallenge(t *testing.T) {
	for offset := 0; offset < 3; offset++ {
		body := base64.StdEncoding.EncodeToString(append(bytes.Repeat([]byte("p"), 7+offset), []byte("<string>"+canary+"</string>")...))
		if !containsCanary(body) {
			t.Fatalf("offset %d: encoded challenge not found", offset)
		}
	}
	if containsCanary(base64.StdEncoding.EncodeToString([]byte("no secret here"))) {
		t.Fatal("false positive")
	}
}

func (f *fixture) state(t *testing.T, enrolment uuid.UUID) servicecert.Delivery {
	t.Helper()
	summaries, err := f.service.List(f.ctx, f.owner)
	if err != nil || len(summaries) != 1 {
		t.Fatalf("list = %v, %v", summaries, err)
	}
	f.assertNoCanary(t, "list", summaries)
	for _, delivery := range summaries[0].Deliveries {
		if delivery.EnrolmentID == enrolment.String() {
			return delivery
		}
	}
	t.Fatal("no delivery state")
	return servicecert.Delivery{}
}

type installCommand struct {
	CommandUUID string `plist:"CommandUUID"`
	Command     struct {
		RequestType string `plist:"RequestType"`
		Payload     []byte `plist:"Payload"`
	} `plist:"Command"`
}

type deliveredProfile struct {
	PayloadIdentifier string           `plist:"PayloadIdentifier"`
	PayloadContent    []map[string]any `plist:"PayloadContent"`
}

// deliver runs one device connect and returns the profile the device got.
func (f *fixture) deliver(t *testing.T, enrolment uuid.UUID) (string, deliveredProfile) {
	t.Helper()
	command, profile := f.deliverProfile(t, enrolment)
	if profile.payload(t, "com.apple.security.scep")["PayloadContent"].(map[string]any)["Challenge"] != canary {
		t.Fatal("the device did not receive the challenge at delivery")
	}
	return command, profile
}

func (f *fixture) deliverProfile(t *testing.T, enrolment uuid.UUID) (string, deliveredProfile) {
	t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command == nil {
		t.Fatalf("connect did not return an install command: %v", err)
	}
	if !bytes.Equal(reply.Command.Raw, servicecert.PlaceholderBody) || bytes.Contains(reply.Command.Raw, []byte(canary)) {
		t.Fatal("the stored command is not the placeholder")
	}
	var command installCommand
	if err := plist.Unmarshal(reply.Body, &command); err != nil || command.Command.RequestType != "InstallProfile" || command.CommandUUID != reply.Command.UUID {
		t.Fatal("invalid delivered install command")
	}
	var profile deliveredProfile
	if plist.Unmarshal(command.Command.Payload, &profile) != nil {
		t.Fatal("invalid delivered install profile")
	}
	return command.CommandUUID, profile
}

// payload returns the one payload of payloadType.
func (p deliveredProfile) payload(t *testing.T, payloadType string) map[string]any {
	t.Helper()
	var found map[string]any
	for _, payload := range p.PayloadContent {
		if payload["PayloadType"] == payloadType {
			if found != nil {
				t.Fatalf("two %s payloads", payloadType)
			}
			found = payload
		}
	}
	if found == nil {
		t.Fatalf("no %s payload", payloadType)
	}
	return found
}

func (f *fixture) result(t *testing.T, enrolment uuid.UUID, commandUUID, status string) {
	t.Helper()
	if _, err := f.queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{CommandUUID: commandUUID, Status: status, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) reconcile(t *testing.T) int {
	t.Helper()
	queued, err := f.service.Reconcile(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return queued
}

func (f *fixture) age(t *testing.T, interval string) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_service_certificate_deliveries SET outcome_at=outcome_at-$1::interval WHERE outcome<>'pending'`, interval); err != nil {
		t.Fatal(err)
	}
}

// The full chain: configure with a sealed challenge, deliver one profile
// (identity first, then Wi-Fi and VPN referencing it), renew in place inside
// the window while the installed certificate stays the fallback, survive a
// failed renewal, and retry. The challenge appears only in the delivered body.
func TestServiceCertificateDeliveryRenewalAndChallengeCustody(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")

	input := servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}
	summary, err := f.service.Save(f.ctx, f.owner, "lab-network", input)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Revision != 1 || !summary.ChallengeConfigured || summary.RecoveryBoundary != servicecert.RecoveryBoundarySoleManagementRoute || summary.ProfileIdentifier != "com.brewmdm.service-cert.lab-network" {
		t.Fatalf("summary = %+v", summary)
	}
	f.assertNoCanary(t, "save", summary)

	// A second revision without a challenge keeps the sealed one by reference.
	changed := settings()
	changed.DisplayName = "Lab network identity v2"
	if summary, err = f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: changed, RecoveryBoundaryAcknowledged: true}); err != nil || summary.Revision != 2 {
		t.Fatalf("second revision = %+v, %v", summary, err)
	}
	var challenges, references int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT (SELECT COUNT(*) FROM mdm_service_certificate_challenges),(SELECT COUNT(DISTINCT challenge_id) FROM mdm_service_certificate_revisions)`).Scan(&challenges, &references); err != nil || challenges != 1 || references != 1 {
		t.Fatalf("challenge rows=%d references=%d err=%v", challenges, references, err)
	}

	delivery, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false)
	if err != nil || delivery.State != servicecert.StateInstallPending || delivery.Generation != 1 || delivery.Revision != 2 {
		t.Fatalf("deliver = %+v, %v", delivery, err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); !errors.Is(err, servicecert.ErrConflict) {
		t.Fatalf("second pending delivery = %v", err)
	}
	f.assertNoCanary(t, "queued", delivery)
	var stored []byte
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT raw_payload FROM mdm_commands WHERE request_type='InstallProfile'`).Scan(&stored); err != nil || !bytes.Equal(stored, servicecert.PlaceholderBody) {
		t.Fatalf("stored command = %q, %v", stored, err)
	}

	first, profile := f.deliver(t, mac)
	if profile.PayloadIdentifier != "com.brewmdm.service-cert.lab-network" || len(profile.PayloadContent) != 3 ||
		profile.PayloadContent[0]["PayloadType"] != "com.apple.security.scep" ||
		profile.PayloadContent[1]["PayloadCertificateUUID"] != profile.PayloadContent[0]["PayloadUUID"] {
		t.Fatalf("delivered profile = %+v", profile)
	}
	firstSCEP := profile.PayloadContent[0]["PayloadUUID"]
	f.assertNoCanary(t, "delivered")
	f.result(t, mac, first, "Acknowledged")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewal queued outside the window: %d", queued)
	}
	installed := f.state(t, mac)
	if installed.State != servicecert.StateInstalled || installed.InstalledRevision != 2 || installed.InstalledAt == nil ||
		installed.RenewalDueAt == nil || !installed.RenewalDueAt.Equal(installed.InstalledAt.Add(76*24*time.Hour)) {
		t.Fatalf("installed = %+v", installed)
	}

	// Inside the renewal window: exactly one in-place renewal, no removal.
	f.age(t, "77 days")
	if state := f.state(t, mac); state.State != servicecert.StateRenewalDue {
		t.Fatalf("state = %+v", state)
	}
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("renewals queued = %d", queued)
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("a second renewal was queued while one is pending: %d", queued)
	}
	pending := f.state(t, mac)
	if pending.State != servicecert.StateRenewalPending || pending.Generation != 2 || pending.InstalledRevision != 2 || pending.InstalledAt == nil || !pending.InstalledAt.Equal(installed.InstalledAt.Add(-77*24*time.Hour)) {
		t.Fatalf("pending renewal lost the installed fallback: %+v", pending)
	}
	var removals int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM mdm_commands WHERE request_type='RemoveProfile'`).Scan(&removals); err != nil || removals != 0 {
		t.Fatalf("renewal queued a removal: %d %v", removals, err)
	}

	renewal, renewed := f.deliver(t, mac)
	if renewed.PayloadIdentifier != profile.PayloadIdentifier || renewed.PayloadContent[0]["PayloadUUID"] == firstSCEP ||
		renewed.PayloadContent[1]["PayloadCertificateUUID"] != renewed.PayloadContent[0]["PayloadUUID"] ||
		renewed.PayloadContent[2]["IKEv2"].(map[string]any)["PayloadCertificateUUID"] != renewed.PayloadContent[0]["PayloadUUID"] {
		t.Fatal("renewal is not an in-place replacement whose dependants follow the new identity")
	}
	// The device refuses the renewal: the installed certificate stays in service.
	f.result(t, mac, renewal, "Error")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("failed renewal retried before the retry interval: %d", queued)
	}
	failed := f.state(t, mac)
	if failed.State != servicecert.StateRenewalFailed || failed.InstalledRevision != 2 || failed.ExpiresAt == nil || failed.InstalledAt == nil {
		t.Fatalf("failed renewal = %+v", failed)
	}

	// After the retry interval the renewal is queued again and succeeds.
	f.age(t, "2 hours")
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("retry queued = %d", queued)
	}
	retry, _ := f.deliver(t, mac)
	f.result(t, mac, retry, "Acknowledged")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatal("renewed certificate renewed again at once")
	}
	if done := f.state(t, mac); done.State != servicecert.StateInstalled || done.Generation != 3 || !done.InstalledAt.After(*failed.InstalledAt) {
		t.Fatalf("after retry = %+v", done)
	}

	runCtx, stop := context.WithTimeout(f.ctx, 200*time.Millisecond)
	defer stop()
	if err := (servicecert.Runner{Service: f.service, Cadence: 50 * time.Millisecond, Logger: logger}).Run(runCtx); err != nil {
		t.Fatal(err)
	}
	f.assertNoCanary(t, "final")
	if containsCanary(logs.String()) {
		t.Fatal("the challenge reached a log line")
	}
}

// Identity separation and authority: only an Owner configures and
// delivers; only a device channel of a known platform receives; the enrolment SCEP route and
// this instance are never a service CA; errors never echo input.
// Owner decision P4 (#1550): a service certificate configuration save seals
// the SCEP challenge (or binds the sealed one to new settings), so it keeps
// the step-up; deliveries are routine. With the Owner's proof a day
// old, a save is a step-up refusal and a delivery succeeds unmarked. (Until P4
// both needed a fresh proof.)
func TestServiceCertificateConfigurationKeepsStepUpAndDeliveryIsRoutine(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	changed := settings()
	changed.DisplayName = "Lab network identity v2"
	saved := auth.WithStepUpSignal(f.ctx)
	if _, err := f.service.Save(saved, f.owner, "lab-network", servicecert.Input{Settings: changed, RecoveryBoundaryAcknowledged: true}); !errors.Is(err, servicecert.ErrForbidden) || !auth.StepUpRequired(saved) {
		t.Fatalf("aged-proof configuration save = %v, marked=%t; want a step-up refusal", err, auth.StepUpRequired(saved))
	}
	delivered := auth.WithStepUpSignal(f.ctx)
	delivery, err := f.service.Deliver(delivered, f.owner, "lab-network", mac.String(), false)
	if err != nil || delivery.State != servicecert.StateInstallPending || auth.StepUpRequired(delivered) {
		t.Fatalf("aged-proof delivery = %+v, %v, marked=%t; want routine success", delivery, err, auth.StepUpRequired(delivered))
	}
	f.assertNoCanary(t, "routine delivery", delivery)
}

func TestServiceCertificateAuthorityTargetsAndRefusals(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")
	// A device channel whose platform is not yet known is never a target.
	unknown := uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,hardware_udid) VALUES('unknown-channel','SERIALFIXTURE2','UDIDFIXTURE2')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,'unknown-channel','unknown-channel','device',true,1,'topic','magic','aa',true)`, unknown); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, unknown); err != nil {
		t.Fatal(err)
	}
	input := servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}

	admin := f.session(t, authz.Admin)
	operator := f.session(t, authz.Operator)
	if _, err := f.service.Save(f.ctx, operator, "lab-network", input); !errors.Is(err, servicecert.ErrForbidden) {
		t.Fatalf("operator save = %v", err)
	}
	unacknowledged := input
	unacknowledged.RecoveryBoundaryAcknowledged = false
	unacknowledged.Challenge = []byte(canary)
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", unacknowledged); !errors.Is(err, servicecert.ErrAcknowledgementRequired) || strings.Contains(err.Error(), canary) {
		t.Fatalf("unacknowledged recovery boundary = %v", err)
	}
	enrolmentIssuer := servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}
	enrolmentIssuer.CAURL = "https://mdm.example.test/mdm/v1/scep"
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", enrolmentIssuer); !errors.Is(err, servicecert.ErrInvalid) {
		t.Fatalf("enrolment issuer as service CA = %v", err)
	}
	noChallenge := servicecert.Input{Settings: settings(), RecoveryBoundaryAcknowledged: true}
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", noChallenge); !errors.Is(err, servicecert.ErrInvalid) {
		t.Fatalf("first revision without a challenge = %v", err)
	}
	input.Challenge = []byte(canary)
	if _, err := f.service.Save(f.ctx, admin, "lab-network", input); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, operator, "lab-network", mac.String(), false); !errors.Is(err, servicecert.ErrForbidden) {
		t.Fatalf("operator deliver = %v", err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", unknown.String(), false); !errors.Is(err, servicecert.ErrTarget) {
		t.Fatalf("unknown-platform deliver = %v", err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "missing", mac.String(), false); !errors.Is(err, servicecert.ErrNotFound) {
		t.Fatalf("missing configuration = %v", err)
	}
	// A user-channel enrolment is never a service identity target.
	user := uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('user-channel','mac-channel')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,'mac-channel:user-channel','mac-channel','user-channel','user',true,1,'topic','magic','aa')`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", user.String(), false); !errors.Is(err, servicecert.ErrTarget) {
		t.Fatalf("user-channel deliver = %v", err)
	}
	// The command store refuses any other sealed InstallProfile body or any
	// stored SCEP payload, whoever writes it.
	for name, body := range map[string][]byte{
		"other placeholder": []byte("BREWMDM-SEALED:Other"),
		"scep payload":      []byte(`<plist><dict><key>PayloadType</key><string>com.apple.security.scep</string></dict></plist>`),
		"challenge key":     []byte(`<plist><dict><key>Challenge</key><string>x</string></dict></plist>`),
	} {
		if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile',$3,clock_timestamp()+interval '1 day')`, uuid.New(), uuid.NewString(), body); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	f.assertNoCanary(t, "refusals")
}

// An ineligible Mac (disabled after install) is never a renewal candidate, so
// it cannot fill the batch and starve eligible Macs; its installed
// certificate remains, and an eligible Mac in the same sweep is renewed.
func TestRenewalSkipsIneligibleTargets(t *testing.T) {
	t.Parallel()
	for name, cause := range map[string]string{
		"disabled":         `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`,
		"no install right": `UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`,
		"no rights row":    `DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`,
	} {
		t.Run(name, func(t *testing.T) { renewalSkipsIneligible(t, cause) })
	}
}

func renewalSkipsIneligible(t *testing.T, cause string) {
	f := newFixture(t)
	first := f.enrol(t, "mac-a", "macos", "Mac", "macOS")
	second := f.enrol(t, "mac-b", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	for _, mac := range []uuid.UUID{first, second} {
		if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
			t.Fatal(err)
		}
		command, _ := f.deliver(t, mac)
		f.result(t, mac, command, "Acknowledged")
	}
	f.reconcile(t)
	f.age(t, "77 days")
	// The ineligible Mac sorts first and the batch holds one pair: without the
	// eligibility filter it would take the whole batch every sweep.
	ineligible, eligible := first, second
	if eligible.String() < ineligible.String() {
		ineligible, eligible = eligible, ineligible
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, cause, ineligible); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits.RenewalBatchItems = 1
	narrow, err := servicecert.NewService(f.h.ApplicationPool(), newTestCustody(t), limits, "https://mdm.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if queued, err := narrow.Reconcile(f.ctx); err != nil || queued != 1 {
		t.Fatalf("renewals queued = %d, %v; want the eligible Mac", queued, err)
	}
	if state := f.state(t, ineligible); state.State != servicecert.StateRenewalDue || state.Generation != 1 {
		t.Fatalf("ineligible Mac = %+v", state)
	}
	if state := f.state(t, eligible); state.State != servicecert.StateRenewalPending {
		t.Fatalf("eligible Mac = %+v", state)
	}
}

// Concurrent saves of new names cannot pass the configuration limit together.
func TestConfigurationLimitHoldsUnderConcurrentCreates(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits.Configurations = 1
	service, err := servicecert.NewService(f.h.ApplicationPool(), newTestCustody(t), limits, "https://mdm.example.test")
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 4)
	for _, slug := range []string{"lab-a", "lab-b", "lab-c", "lab-d"} {
		go func() {
			_, err := service.Save(f.ctx, f.owner, slug, servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true})
			results <- err
		}()
	}
	saved, limited := 0, 0
	for range 4 {
		switch err := <-results; {
		case err == nil:
			saved++
		case errors.Is(err, servicecert.ErrLimit):
			limited++
		default:
			t.Fatal(err)
		}
	}
	var stored int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM mdm_service_certificate_configurations`).Scan(&stored); err != nil || saved != 1 || limited != 3 || stored != 1 {
		t.Fatalf("saved=%d limited=%d stored=%d err=%v", saved, limited, stored, err)
	}
}

func withoutWiFi() servicecert.Settings {
	next := settings()
	next.WiFi, next.SoleManagementRoute = nil, false
	return next
}

// A change must not silently cut a Mac off from its only way back to the
// server. Save path: a revision that leaves the previous revision's
// sole-management-route boundary is refused without a fresh acknowledgement.
func TestSaveLeavingTheRecoveryBoundaryNeedsAcknowledgement(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: withoutWiFi()}); !errors.Is(err, servicecert.ErrAcknowledgementRequired) {
		t.Fatalf("dropping the sole route without acknowledgement = %v", err)
	}
	changed := settings()
	changed.WiFi = &servicecert.WiFi{SSID: "OtherLab", AutoJoin: true}
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: changed}); !errors.Is(err, servicecert.ErrAcknowledgementRequired) {
		t.Fatalf("changing the sole-route SSID without acknowledgement = %v", err)
	}
	summary, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: withoutWiFi(), RecoveryBoundaryAcknowledged: true})
	if err != nil || summary.Revision != 2 || summary.RecoveryBoundary != "" {
		t.Fatalf("acknowledged change = %+v, %v", summary, err)
	}
	// With no boundary left, later revisions need no acknowledgement.
	renamed := withoutWiFi()
	renamed.DisplayName = "Renamed"
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: renamed}); err != nil {
		t.Fatal(err)
	}
}

// The same protection on the Deliver path and renewal: a newer revision reaches a Mac only
// through an Owner Deliver, which needs a fresh acknowledgement when it leaves
// the boundary the Mac's installed revision declared. Renewal re-installs the
// installed revision, never the newest.
func TestDeliverAndRenewalFollowTheInstalledRevision(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	command, _ := f.deliver(t, mac)
	f.result(t, mac, command, "Acknowledged")
	f.reconcile(t)
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: withoutWiFi(), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if state := f.state(t, mac); !state.AcknowledgementRequired || state.InstalledRevision != 1 {
		t.Fatalf("state = %+v", state)
	}

	// Renewal inside the window re-installs revision 1 with its Wi-Fi.
	f.age(t, "77 days")
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("renewals queued = %d", queued)
	}
	if state := f.state(t, mac); state.Revision != 1 || state.State != servicecert.StateRenewalPending {
		t.Fatalf("renewal targets revision %d: %+v", state.Revision, state)
	}
	renewal, renewed := f.deliver(t, mac)
	if len(renewed.PayloadContent) != 3 || renewed.PayloadContent[1]["PayloadType"] != "com.apple.wifi.managed" {
		t.Fatal("renewal did not re-install the installed revision's Wi-Fi")
	}
	f.result(t, mac, renewal, "Acknowledged")
	f.reconcile(t)

	// Delivering revision 2 leaves the boundary: refused without a fresh
	// acknowledgement, queued with one.
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); !errors.Is(err, servicecert.ErrAcknowledgementRequired) {
		t.Fatalf("unacknowledged delivery leaving the boundary = %v", err)
	}
	delivery, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), true)
	if err != nil || delivery.Revision != 2 || delivery.State != servicecert.StateInstallPending {
		t.Fatalf("acknowledged delivery = %+v, %v", delivery, err)
	}
}

// A failed manual re-delivery never stops renewal: the latest failed
// generation, whatever its reason, is retried as a renewal of the installed
// revision once the retry interval passes.
func TestRenewalRetriesAfterAFailedManualRedelivery(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	command, _ := f.deliver(t, mac)
	f.result(t, mac, command, "Acknowledged")
	f.reconcile(t)
	// The Owner re-delivers (an install) and the Mac refuses it.
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	redelivery, _ := f.deliver(t, mac)
	f.result(t, mac, redelivery, "Error")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("retried before the interval: %d", queued)
	}
	f.age(t, "2 hours")
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("failed re-delivery was not retried: %d", queued)
	}
	if state := f.state(t, mac); state.State != servicecert.StateRenewalPending || state.Revision != 1 || state.Generation != 3 {
		t.Fatalf("retry = %+v", state)
	}
}

// A transient custody failure (envelope, key or database) is retried: the
// delivery rolls back and the entry stays queued. Only a refused ciphertext
// parks the entry.
func TestCustodyFailuresAreRetriedUnlessTheCiphertextIsRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	queueState := func() string {
		var state string
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_service_certificate_deliveries d ON d.queue_id=q.id`).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	f.custody.fail = brewcrypto.ErrEnvelopeUnavailable
	if _, err := f.queue.ReportAndNext(f.ctx, mac, mdmcommand.Result{Status: "Idle"}); err == nil {
		t.Fatal("a transient custody failure was not retryable")
	}
	if state := queueState(); state != "queued" {
		t.Fatalf("transient failure left the entry %s", state)
	}
	f.custody.fail = nil
	command, _ := f.deliver(t, mac)
	if command == "" {
		t.Fatal("no delivery after the transient failure")
	}
	f.result(t, mac, command, "Acknowledged")
	f.reconcile(t)
	f.age(t, "77 days")
	f.reconcile(t)
	f.custody.fail = brewcrypto.ErrMDMServiceCertificateChallengeRefused
	if reply, err := f.queue.ReportAndNext(f.ctx, mac, mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command != nil {
		t.Fatalf("refused ciphertext = %+v, %v", reply, err)
	}
	var parked int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM mdm_enrolment_queue WHERE state='parked'`).Scan(&parked); err != nil || parked != 1 {
		t.Fatalf("parked = %d, %v", parked, err)
	}
}
