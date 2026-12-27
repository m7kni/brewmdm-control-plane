package destructive_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// Sentinels are searched for, as text, base64 and hex, in every durable place
// a value could leak to. None is a real credential.
const (
	sentinelPIN     = "482913"
	sentinelMessage = "destructive-message-value-not-audit"
	sentinelToken   = "SENTINEL-UNLOCK-TOKEN-current-epoch"
)

type harness struct {
	h       *testdb.Harness
	app     *pgxpool.Pool
	factory *brewcrypto.TxCipherFactory
	service *destructive.Service
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	root := os.DirFS("../../../db/schema")
	names, err := fs.Glob(root, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range names {
		raw, err := fs.ReadFile(root, name)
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
	var instance string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping := sha256.Sum256([]byte("ephemeral synthetic destructive fixture wrapping"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	return &harness{h: h, app: h.ApplicationPool(), factory: factory, service: destructive.NewService(h.ApplicationPool(), audit.NewPostgresAppender(), factory)}
}

func (x *harness) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := x.h.MigrationPool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// session seeds an active user with a fresh signed-in session.
func (x *harness) session(t *testing.T, role string) auth.Session {
	t.Helper()
	user, session := uuid.New(), uuid.New()
	x.exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	token := sha256.Sum256([]byte("token" + session.String()))
	csrf := sha256.Sum256([]byte("csrf" + session.String()))
	x.exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, token[:], csrf[:])
	testdb.SignIn(context.Background(), t, x.h.MigrationPool(), session)
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: auth.GeneralSession}
}

type target struct {
	platform, family, os, version string
	appleSilicon                  any
	enrolmentType                 string
	sharedIPad                    bool
	rights                        int64
	unlock                        bool
}

var (
	iPhone = target{platform: "ios", family: "iPhone", os: "iOS", version: "27.0", appleSilicon: nil, enrolmentType: "device", rights: 8191, unlock: true}
	mac    = target{platform: "macos", family: "Mac", os: "macOS", version: "27.0", appleSilicon: true, enrolmentType: "device", rights: 8191}
)

// enrol seeds one active device-channel enrolment and, when asked, the
// channel's UnlockToken sealed exactly as check-in seals it.
func (x *harness) enrol(t *testing.T, f target) (uuid.UUID, string) {
	t.Helper()
	id := uuid.New()
	channel := "destructive-" + id.String()
	x.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,apple_silicon,shared_ipad) VALUES($1,$2,$3,$4,$5,$6,$7)`, channel, f.platform, f.family, f.os, f.version, f.appleSilicon, f.sharedIPad)
	x.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,$3,true,true,'com.apple.mgmt.test','magic','aa',1)`, id, channel, f.enrolmentType)
	x.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, f.rights)
	x.observeOS(t, channel, "now()")
	if f.sharedIPad {
		// Shared iPad mode belongs to one authentication generation, so it is
		// recorded after observeOS starts one, as DeviceInformation records it.
		x.exec(t, `SELECT record_mdm_shared_ipad_mode($1,true)`, channel)
	}
	if f.unlock {
		x.escrowUnlock(t, channel, []byte(sentinelToken))
	}
	return id, channel
}

// observeOS records the device's current OS version as observed at the given
// SQL time, bound to a fresh authentication generation.
func (x *harness) observeOS(t *testing.T, channel, at string) {
	t.Helper()
	x.exec(t, `UPDATE mdm_devices SET authentication_generation=COALESCE(authentication_generation,gen_random_uuid()) WHERE device_channel_id=$1`, channel)
	x.exec(t, `INSERT INTO mdm_device_os_observations(device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id)
 SELECT device_channel_id,os_version,`+at+`,authentication_generation,'authenticate',authentication_generation FROM mdm_devices WHERE device_channel_id=$1
 ON CONFLICT (device_channel_id) DO UPDATE SET os_version=EXCLUDED.os_version,observed_at=EXCLUDED.observed_at,authentication_generation=EXCLUDED.authentication_generation,source_kind=EXCLUDED.source_kind,source_id=EXCLUDED.source_id`, channel)
}

func (x *harness) escrowUnlock(t *testing.T, channel string, token []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	record := destructive.UnlockEscrowRecordID(channel)
	var sealed brewcrypto.SealedEndpointSecret
	if err := txentry.WithinEnvelopeResources(ctx, x.app, x.factory.InstanceID(), func(scope *txentry.EnvelopeScope) error {
		cipher, err := x.factory.Open(ctx, scope)
		if err != nil {
			return err
		}
		defer cipher.Close()
		sealed, err = cipher.SealMDMEscrow(ctx, scope, record.String(), token)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	x.exec(t, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,'unlock',$3,$4,$5,$6,$7)`, record, channel, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
}

func request(command string, enrolment uuid.UUID) destructive.Request {
	return destructive.Request{Command: command, Confirmation: destructive.ConfirmationPhrase(command, enrolment)}
}

func key() string { return "destructive-" + uuid.NewString() }

func (x *harness) counts(t *testing.T) (commands, audits int) {
	t.Helper()
	if err := x.app.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM audit_events WHERE event_type='mdm.destructive-command.requested')`).Scan(&commands, &audits); err != nil {
		t.Fatal(err)
	}
	return commands, audits
}

func (x *harness) queued(t *testing.T, commandUUID uuid.UUID) map[string]any {
	t.Helper()
	var raw []byte
	if err := x.app.QueryRow(context.Background(), `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1`, commandUUID.String()).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return decode(t, raw)
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var payload struct {
		CommandUUID string
		Command     map[string]any
	}
	if err := plist.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	return payload.Command
}

func (x *harness) deliver(t *testing.T, queue *mdmcommand.PostgresQueue, enrolment uuid.UUID) mdmcommand.Reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	reply, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func (x *harness) materialiser(t *testing.T) *destructive.Materialiser {
	t.Helper()
	m, err := destructive.NewMaterialiser(x.app, x.factory)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDestructiveAuthorityIsOwnerAndAdminOnlyAmongPresets(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	for _, tc := range []struct {
		role string
		want error
	}{{"owner", nil}, {"admin", nil}, {"operator", destructive.ErrForbidden}, {"auditor", destructive.ErrForbidden}} {
		t.Run(tc.role, func(t *testing.T) {
			session := x.session(t, tc.role)
			enrolment, _ := x.enrol(t, iPhone)
			before, beforeAudits := x.counts(t)
			_, err := x.service.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key())
			if (tc.want == nil) != (err == nil) || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("%s Enqueue err=%v want %v", tc.role, err, tc.want)
			}
			after, afterAudits := x.counts(t)
			if want := map[bool]int{true: 1, false: 0}[tc.want == nil]; after-before != want || afterAudits-beforeAudits != want {
				t.Fatalf("%s effects commands=%d audits=%d", tc.role, after-before, afterAudits-beforeAudits)
			}
		})
	}
	// Erase keeps the fresh-session check; Lock is routine (#2992). Both need the
	// session's provider identity.
	session := x.session(t, "owner")
	enrolment, _ := x.enrol(t, iPhone)
	x.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, session.ID)
	// The aged-proof refusal is the step-up one, so the console prompts in
	// place (#1550).
	signal := auth.WithStepUpSignal(ctx)
	if _, err := x.service.Enqueue(signal, session, enrolment, request(destructive.CommandEraseDevice, enrolment), key()); !errors.Is(err, destructive.ErrForbidden) || !auth.StepUpRequired(signal) {
		t.Fatalf("stale session err=%v, step-up marked=%t", err, auth.StepUpRequired(signal))
	}
	session = x.session(t, "owner")
	x.exec(t, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, session.ID)
	if _, err := x.service.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key()); !errors.Is(err, destructive.ErrForbidden) {
		t.Fatalf("Owner without an identity err=%v", err)
	}
}

func TestDestructiveAuthorityPrecedesPINDigest(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	enrolment, _ := x.enrol(t, mac)
	r := request(destructive.CommandDeviceLock, enrolment)
	r.PIN = sentinelPIN
	// Missing cipher custody makes any attempted PIN digest fail unavailable.
	service := destructive.NewService(x.app, audit.NewPostgresAppender(), nil)
	for _, role := range []string{"auditor", "operator", "admin"} {
		session := x.session(t, role)
		_, err := service.Enqueue(t.Context(), session, enrolment, r, key())
		want := destructive.ErrForbidden
		if role == "admin" {
			want = destructive.ErrUnavailable
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", role, err, want)
		}
	}
	if commands, audits := x.counts(t); commands != 0 || audits != 0 {
		t.Fatalf("refusal effects commands=%d audits=%d", commands, audits)
	}
}

func TestDestructiveRawPayloadRejectsXMLSecretKeyEvasions(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	for _, secret := range []string{"PIN", "UnlockToken"} {
		for _, form := range []string{
			"<key><![CDATA[%s]]></key>",
			"<key > \n%s\t</key >",
			"<key>&#%d;%s</key>",
		} {
			name := fmt.Sprintf(form, secret)
			if strings.Contains(form, "&#") {
				name = fmt.Sprintf(form, secret[0], secret[1:])
			}
			t.Run(secret+"/"+form, func(t *testing.T) {
				for _, command := range []string{destructive.CommandDeviceLock, destructive.CommandEraseDevice, destructive.CommandClearPasscode} {
					raw := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>Command</key><dict>` + name + `<string>synthetic</string></dict></dict></plist>`)
					_, err := x.app.Exec(t.Context(), `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 hour')`, uuid.New(), uuid.NewString(), command, raw)
					var pgerr *pgconn.PgError
					if !errors.As(err, &pgerr) || pgerr.Code != "23514" || pgerr.ConstraintName != "mdm_commands_destructive_secret_free_check" {
						t.Errorf("%s accepted secret key or wrong refusal: %v", command, err)
					}
				}
			})
		}
	}
}

func TestDestructiveConfirmationMismatchIsRefusedWithoutEffect(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	session := x.session(t, "admin")
	enrolment, _ := x.enrol(t, iPhone)
	other := uuid.New()
	for _, confirmation := range []string{
		"", "erase " + enrolment.String(), "ERASE " + strings.ToUpper(enrolment.String()), "ERASE " + enrolment.String() + " ",
		"ERASE " + other.String(), "LOCK " + enrolment.String(), destructive.ConfirmationPhrase(destructive.CommandEraseDevice, other),
	} {
		r := destructive.Request{Command: destructive.CommandEraseDevice, Confirmation: confirmation}
		_, err := x.service.Enqueue(context.Background(), session, enrolment, r, key())
		if !errors.Is(err, destructive.ErrConfirmation) && !errors.Is(err, destructive.ErrInvalid) {
			t.Fatalf("confirmation %q err=%v", confirmation, err)
		}
	}
	if commands, audits := x.counts(t); commands != 0 || audits != 0 {
		t.Fatalf("mismatch effects commands=%d audits=%d", commands, audits)
	}
}

func TestDestructiveIOSPayloadsAndClearPasscodeDelivery(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	session := x.session(t, "admin")
	enrolment, _ := x.enrol(t, iPhone)
	lock := request(destructive.CommandDeviceLock, enrolment)
	lock.Message = sentinelMessage
	erase := request(destructive.CommandEraseDevice, enrolment)
	erase.PreserveDataPlan = true
	erase.DisallowProximitySetup = true
	want := map[string]map[string]any{
		destructive.CommandDeviceLock:    {"RequestType": "DeviceLock", "Message": sentinelMessage},
		destructive.CommandEraseDevice:   {"RequestType": "EraseDevice", "PreserveDataPlan": true, "DisallowProximitySetup": true},
		destructive.CommandClearPasscode: {"RequestType": "ClearPasscode"},
	}
	receipts := map[string]destructive.Receipt{}
	for _, r := range []destructive.Request{lock, erase, request(destructive.CommandClearPasscode, enrolment)} {
		receipt, err := x.service.Enqueue(ctx, session, enrolment, r, key())
		if err != nil || receipt.State != "queued" || receipt.Command != r.Command || receipt.EnrolmentID != enrolment {
			t.Fatalf("%s receipt=%+v err=%v", r.Command, receipt, err)
		}
		receipts[r.Command] = receipt
		if got := x.queued(t, receipt.CommandUUID); fmt.Sprint(got) != fmt.Sprint(want[r.Command]) {
			t.Fatalf("%s queued payload=%v want %v", r.Command, got, want[r.Command])
		}
	}
	// The queued ClearPasscode is a placeholder; delivery builds the body from
	// the current epoch's escrow, in order, and only into the response.
	queue := mdmcommand.NewPostgresQueue(x.app).WithSecretMaterialiser(x.materialiser(t))
	for _, command := range []string{destructive.CommandDeviceLock, destructive.CommandEraseDevice, destructive.CommandClearPasscode} {
		reply := x.deliver(t, queue, enrolment)
		if reply.Command == nil || reply.Command.UUID != receipts[command].CommandUUID.String() {
			t.Fatalf("delivered %+v, want %s", reply.Command, command)
		}
		body := decode(t, reply.Body)
		if command == destructive.CommandClearPasscode {
			token, _ := body["UnlockToken"].([]byte)
			if body["RequestType"] != "ClearPasscode" || !bytes.Equal(token, []byte(sentinelToken)) {
				t.Fatalf("ClearPasscode delivered %v", body)
			}
			if bytes.Contains(reply.Command.Raw, []byte(sentinelToken)) || bytes.Contains(reply.Command.Raw, []byte(base64.StdEncoding.EncodeToString([]byte(sentinelToken)))) {
				t.Fatal("Reply.Command.Raw carries the UnlockToken")
			}
		} else if fmt.Sprint(body) != fmt.Sprint(want[command]) {
			t.Fatalf("%s delivered %v", command, body)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{CommandUUID: reply.Command.UUID, Status: "Acknowledged", Raw: ackPlist(t, reply.Command.UUID)}); err != nil {
			t.Fatal(err)
		}
	}
	assertNoLeak(t, x, sentinelMessage, sentinelToken)
	var audits int
	if err := x.app.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.destructive-command.requested' AND subject_id=$1 AND data->>'platform'='iOS'`, enrolment).Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("audits=%d err=%v", audits, err)
	}
}

func ackPlist(t *testing.T, commandUUID string) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": "Acknowledged"})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDestructiveMacPayloadsSealThePIN(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	session := x.session(t, "admin")
	enrolment, _ := x.enrol(t, mac)
	lock := request(destructive.CommandDeviceLock, enrolment)
	lock.Message = sentinelMessage
	lock.PIN = sentinelPIN
	lockReceipt, err := x.service.Enqueue(ctx, session, enrolment, lock, key())
	if err != nil {
		t.Fatal(err)
	}
	eraseReceipt, err := x.service.Enqueue(ctx, session, enrolment, request(destructive.CommandEraseDevice, enrolment), key())
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(x.queued(t, lockReceipt.CommandUUID)); got != fmt.Sprint(map[string]any{"RequestType": "DeviceLock", "Message": sentinelMessage}) {
		t.Fatalf("queued Mac Lock=%s", got)
	}
	if got := fmt.Sprint(x.queued(t, eraseReceipt.CommandUUID)); got != fmt.Sprint(map[string]any{"RequestType": "EraseDevice", "ObliterationBehavior": "DoNotObliterate"}) {
		t.Fatalf("queued Mac Erase=%s", got)
	}
	var sealed int
	if err = x.app.QueryRow(ctx, `SELECT count(*) FROM mdm_sealed_command_bodies`).Scan(&sealed); err != nil || sealed != 1 {
		t.Fatalf("sealed bodies=%d err=%v", sealed, err)
	}
	assertNoLeak(t, x, sentinelPIN, "")
	queue := mdmcommand.NewPostgresQueue(x.app).WithSecretMaterialiser(x.materialiser(t))
	reply := x.deliver(t, queue, enrolment)
	if got := fmt.Sprint(decode(t, reply.Body)); got != fmt.Sprint(map[string]any{"RequestType": "DeviceLock", "Message": sentinelMessage, "PIN": sentinelPIN}) {
		t.Fatalf("delivered Mac Lock=%s", got)
	}
	if bytes.Contains(reply.Command.Raw, []byte(sentinelPIN)) {
		t.Fatal("Reply.Command.Raw carries the PIN")
	}
	// NotNow keeps the sealed body for the retry; acknowledgement drops it.
	if _, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{CommandUUID: reply.Command.UUID, Status: "NotNow"}); err != nil {
		t.Fatal(err)
	}
	reply = x.deliver(t, queue, enrolment)
	if !bytes.Contains(reply.Body, []byte(sentinelPIN)) {
		t.Fatal("NotNow retry lost the sealed PIN body")
	}
	if _, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{CommandUUID: reply.Command.UUID, Status: "Acknowledged", Raw: ackPlist(t, reply.Command.UUID)}); err != nil {
		t.Fatal(err)
	}
	if err = x.app.QueryRow(ctx, `SELECT count(*) FROM mdm_sealed_command_bodies`).Scan(&sealed); err != nil || sealed != 0 {
		t.Fatalf("sealed bodies after acknowledgement=%d err=%v", sealed, err)
	}
	assertNoLeak(t, x, sentinelPIN, "")
	var options string
	if err = x.app.QueryRow(ctx, `SELECT data::text FROM audit_events WHERE event_type='mdm.destructive-command.requested' AND data->>'command'='DeviceLock'`).Scan(&options); err != nil || !strings.Contains(options, `"pinIncluded": true`) || !strings.Contains(options, `"messageIncluded": true`) {
		t.Fatalf("Mac Lock audit=%s err=%v", options, err)
	}
}

func TestDestructiveRefusals(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	session := x.session(t, "owner")
	refusal := func(code iosdestructive.Code) error { return &iosdestructive.Refusal{Code: code} }
	macLock := func(enrolment uuid.UUID) destructive.Request {
		r := request(destructive.CommandDeviceLock, enrolment)
		r.PIN = sentinelPIN
		return r
	}
	sharedIPad := iPhone
	sharedIPad.family, sharedIPad.sharedIPad = "iPad", true
	userEnrollment := iPhone
	userEnrollment.enrolmentType = "user-enrollment-device"
	noUnlock := iPhone
	noUnlock.unlock = false
	noEraseRight := iPhone
	noEraseRight.rights = 8191 &^ 8
	mac26 := mac
	mac26.version = "26.4"
	intelUnknown := mac
	intelUnknown.appleSilicon = nil
	for _, tc := range []struct {
		name    string
		target  target
		request func(uuid.UUID) destructive.Request
		setup   func(uuid.UUID, string)
		want    error
	}{
		{"User Enrollment Erase", userEnrollment, func(id uuid.UUID) destructive.Request { return request(destructive.CommandEraseDevice, id) }, nil, refusal(iosdestructive.CodeUserEnrollment)},
		{"User Enrollment ClearPasscode", userEnrollment, func(id uuid.UUID) destructive.Request { return request(destructive.CommandClearPasscode, id) }, nil, refusal(iosdestructive.CodeUserEnrollment)},
		{"Shared iPad ClearPasscode", sharedIPad, func(id uuid.UUID) destructive.Request { return request(destructive.CommandClearPasscode, id) }, nil, refusal(iosdestructive.CodeSharedIPad)},
		{"missing unlock escrow", noUnlock, func(id uuid.UUID) destructive.Request { return request(destructive.CommandClearPasscode, id) }, nil, refusal(iosdestructive.CodeUnlockTokenUnavailable)},
		{"foreign unlock escrow identity", noUnlock, func(id uuid.UUID) destructive.Request { return request(destructive.CommandClearPasscode, id) }, func(_ uuid.UUID, channel string) {
			x.exec(t, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,'unlock',1,1,decode(repeat('00',12),'hex'),'x',decode(repeat('00',16),'hex'))`, uuid.New(), channel)
		}, refusal(iosdestructive.CodeUnlockTokenUnavailable)},
		{"missing erase right", noEraseRight, func(id uuid.UUID) destructive.Request { return request(destructive.CommandEraseDevice, id) }, nil, refusal(iosdestructive.CodeAccessRightMissing)},
		{"iOS PIN", iPhone, func(id uuid.UUID) destructive.Request { return macLock(id) }, nil, refusal(iosdestructive.CodeOptionUnavailable)},
		{"Return to Service never reachable", iPhone, func(id uuid.UUID) destructive.Request { return request(destructive.CommandEraseDevice, id) }, func(uuid.UUID, string) {}, nil},
		{"macOS 26", mac26, macLock, nil, refusal(iosdestructive.CodeUnsupportedPlatform)},
		{"Mac not known Apple silicon", intelUnknown, func(id uuid.UUID) destructive.Request { return request(destructive.CommandEraseDevice, id) }, nil, refusal(iosdestructive.CodeUnsupportedPlatform)},
		{"Mac ClearPasscode", mac, func(id uuid.UUID) destructive.Request { return request(destructive.CommandClearPasscode, id) }, nil, refusal(iosdestructive.CodeUnsupportedPlatform)},
		{"Mac Lock without PIN", mac, func(id uuid.UUID) destructive.Request { return request(destructive.CommandDeviceLock, id) }, nil, refusal(iosdestructive.CodeInvalidRequest)},
		{"Mac Erase with iOS option", mac, func(id uuid.UUID) destructive.Request {
			r := request(destructive.CommandEraseDevice, id)
			r.PreserveDataPlan = true
			return r
		}, nil, refusal(iosdestructive.CodeOptionUnavailable)},
		{"Mac user channel", mac, macLock, func(id uuid.UUID, _ string) {
			x.exec(t, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, id)
		}, refusal(iosdestructive.CodeUserEnrollment)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enrolment, channel := x.enrol(t, tc.target)
			if tc.setup != nil {
				tc.setup(enrolment, channel)
			}
			before, audits := x.counts(t)
			_, err := x.service.Enqueue(ctx, session, enrolment, tc.request(enrolment), key())
			if tc.want == nil {
				if err != nil {
					t.Fatalf("err=%v", err)
				}
				return
			}
			if !errors.Is(err, destructive.ErrIneligible) || !errors.Is(err, tc.want) {
				t.Fatalf("err=%v want %v", err, tc.want)
			}
			if after, afterAudits := x.counts(t); after != before || afterAudits != audits {
				t.Fatal("refusal had an effect")
			}
		})
	}
	// Inactive targets conflict: disabled, checked out, retired channel.
	for name, sql := range map[string]string{
		"disabled":    `UPDATE mdm_enrolments SET enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`,
		"checked out": `UPDATE mdm_enrolments SET enabled=false,checked_out=true,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`,
		"retired": `WITH receipt AS (INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
 SELECT gen_random_uuid(),sha256(id::text::bytea),$2,sha256(id::text::bytea),id,device_channel_id,clock_timestamp(),1,1,1,0 FROM mdm_enrolments WHERE id=$1 RETURNING id,device_channel_id)
 INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) SELECT device_channel_id,id,clock_timestamp() FROM receipt`,
	} {
		t.Run("inactive "+name, func(t *testing.T) {
			enrolment, _ := x.enrol(t, iPhone)
			if strings.Contains(sql, "$2") {
				x.exec(t, sql, enrolment, session.UserID)
			} else {
				x.exec(t, sql, enrolment)
			}
			if _, err := x.service.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key()); !errors.Is(err, destructive.ErrConflict) {
				t.Fatalf("err=%v want conflict", err)
			}
		})
	}
}

// A queued ClearPasscode whose escrow went stale (a new epoch's Authenticate
// deleted it) or that has no materialiser is parked with an alarm, never sent
// as its placeholder, and the next command is delivered in the same connect.
func TestDestructiveClearPasscodeWithStaleTokenParks(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	session := x.session(t, "admin")
	for name, materialiser := range map[string]mdmcommand.SecretMaterialiser{"stale escrow": x.materialiser(t), "no materialiser": nil} {
		t.Run(name, func(t *testing.T) {
			enrolment, channel := x.enrol(t, iPhone)
			queuedClear, err := x.service.Enqueue(ctx, session, enrolment, request(destructive.CommandClearPasscode, enrolment), key())
			if err != nil {
				t.Fatal(err)
			}
			// The command behind it is an ordinary one: a Lock would now be
			// selected ahead of the ClearPasscode and never reach the park.
			queue := mdmcommand.NewPostgresQueue(x.app)
			next := uuid.NewString()
			nextRaw, err := plist.Marshal(map[string]any{"CommandUUID": next, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"Model"}}})
			if err != nil {
				t.Fatal(err)
			}
			if err = queue.Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: enrolment, UUID: next, RequestType: "DeviceInformation", Raw: nextRaw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			if materialiser != nil {
				// The deletion the epoch-starting Authenticate performs.
				x.exec(t, `DELETE FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock'`, channel)
			}
			if materialiser != nil {
				queue = queue.WithSecretMaterialiser(materialiser)
			}
			reply := x.deliver(t, queue, enrolment)
			if reply.Command == nil || reply.Command.UUID != next {
				t.Fatalf("delivered %+v, want the next command after parking", reply.Command)
			}
			var parked bool
			if err = x.app.QueryRow(ctx, `SELECT q.state='parked' AND q.park_reason='secret-unavailable' AND EXISTS(SELECT 1 FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind='secret-unavailable') FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, queuedClear.CommandUUID.String()).Scan(&parked); err != nil || !parked {
				t.Fatalf("ClearPasscode parked=%t err=%v", parked, err)
			}
		})
	}
}

func TestDestructiveIdempotencyReplaysWithoutTheSecret(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	session := x.session(t, "admin")
	enrolment, _ := x.enrol(t, mac)
	lock := request(destructive.CommandDeviceLock, enrolment)
	lock.PIN = sentinelPIN
	k := key()
	first, err := x.service.Enqueue(ctx, session, enrolment, lock, k)
	if err != nil {
		t.Fatal(err)
	}
	// The receipt already exists. Neither replay nor changed-PIN conflict may
	// need a second pool slot while holding the queue transaction's slot.
	config := x.app.Config()
	config.MaxConns, config.MinConns = 1, 0
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service := destructive.NewService(pool, audit.NewPostgresAppender(), x.factory)
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed_PIN=%t", changed), func(t *testing.T) {
			r := lock
			if changed {
				r.PIN = "000000"
			}
			bounded, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			replay, err := service.Enqueue(bounded, session, enrolment, r, k)
			if changed {
				if !errors.Is(err, destructive.ErrConflict) {
					t.Fatalf("changed PIN under one key err=%v", err)
				}
			} else if err != nil || replay != first {
				t.Fatalf("replay=%+v err=%v first=%+v", replay, err, first)
			}
		})
	}
	if commands, audits := x.counts(t); commands != 1 || audits != 1 {
		t.Fatalf("replay effects commands=%d audits=%d", commands, audits)
	}
	// The receipt holds only a keyed digest: the PIN appears in no form.
	assertNoLeak(t, x, sentinelPIN)
	if _, err = x.service.Enqueue(ctx, session, enrolment, request(destructive.CommandEraseDevice, enrolment), k); !errors.Is(err, destructive.ErrConflict) {
		t.Fatalf("differing request under one key err=%v", err)
	}
}

func TestDestructiveReplayRechecksAuthorityAfterCustodyWait(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	session := x.session(t, "admin")
	enrolment, _ := x.enrol(t, mac)
	r := request(destructive.CommandDeviceLock, enrolment)
	r.PIN = sentinelPIN
	k := key()
	if _, err := x.service.Enqueue(ctx, session, enrolment, r, k); err != nil {
		t.Fatal(err)
	}
	blocker, err := x.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	var blockerPID int
	if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid() FROM instance_dek_envelopes FOR UPDATE`).Scan(&blockerPID); err != nil {
		t.Fatal(err)
	}
	config := x.app.Config()
	config.ConnConfig.RuntimeParams["application_name"] = "destructive-custody-wait-" + uuid.NewString()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service := destructive.NewService(pool, audit.NewPostgresAppender(), x.factory)
	// The session is valid at entry but expires while PostgreSQL demonstrably
	// blocks the digest on the envelope. No mocked clock or private hook.
	x.exec(t, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1`, session.ID)
	done := make(chan error, 1)
	go func() {
		_, err := service.Enqueue(ctx, session, enrolment, r, k)
		done <- err
	}()
	// Always release the blocker and join the worker, even if an assertion fails.
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cleanupCancel()
		_ = blocker.Rollback(cleanupCtx)
		cancel()
		select {
		case err := <-done:
			_ = err // Cleanup joins the worker; the main path asserts its result.
		case <-time.After(2 * time.Second):
			t.Error("enqueue did not stop after cancellation")
		}
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	waitUntil := func(query string, args ...any) {
		t.Helper()
		for {
			var ready bool
			if err := x.h.MigrationPool().QueryRow(ctx, query, args...).Scan(&ready); err != nil {
				t.Fatal(err)
			}
			if ready {
				return
			}
			select {
			case <-ticker.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	waitUntil(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND $2=ANY(pg_blocking_pids(pid)))`, config.ConnConfig.RuntimeParams["application_name"], blockerPID)
	var stillValid bool
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT idle_expires_at>clock_timestamp() FROM sessions WHERE id=$1`, session.ID).Scan(&stillValid); err != nil || !stillValid {
		t.Fatalf("session must still be valid when custody wait is observed: valid=%t err=%v", stillValid, err)
	}
	waitUntil(`SELECT idle_expires_at<=clock_timestamp() FROM sessions WHERE id=$1`, session.ID)
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		done <- err // leave the result available for the deferred join
		if !errors.Is(err, destructive.ErrForbidden) {
			t.Fatalf("expired during custody wait: got %v, want forbidden", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if commands, audits := x.counts(t); commands != 1 || audits != 1 {
		t.Fatalf("replay effects commands=%d audits=%d", commands, audits)
	}
}

// assertNoLeak searches every durable table a value could reach for each
// sentinel as text, base64 and hex.
func assertNoLeak(t *testing.T, x *harness, sentinels ...string) {
	t.Helper()
	for _, sentinel := range sentinels {
		if sentinel == "" {
			continue
		}
		for _, form := range []string{sentinel, base64.StdEncoding.EncodeToString([]byte(sentinel)), hex.EncodeToString([]byte(sentinel))} {
			var leaked int
			if err := x.app.QueryRow(context.Background(), `SELECT
 (SELECT count(*) FROM audit_events WHERE data::text LIKE '%'||$1||'%')
 +(SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%'||$1||'%')
 +(SELECT count(*) FROM mdm_remote_operation_receipts WHERE convert_from(response_json,'UTF8') LIKE '%'||$1||'%')
 +(SELECT count(*) FROM mdm_command_result_history WHERE position(convert_to($1,'UTF8') IN raw_payload)>0)
 +(SELECT count(*) FROM mdm_command_results WHERE position(convert_to($1,'UTF8') IN raw_payload)>0)`, form).Scan(&leaked); err != nil {
				t.Fatal(err)
			}
			if leaked != 0 {
				t.Fatalf("sentinel form %q leaked into %d durable rows", form, leaked)
			}
		}
		if sentinel == sentinelPIN || sentinel == sentinelToken {
			var raw int
			if err := x.app.QueryRow(context.Background(), `SELECT count(*) FROM mdm_commands WHERE position(convert_to($1,'UTF8') IN raw_payload)>0`, sentinel).Scan(&raw); err != nil || raw != 0 {
				t.Fatalf("secret in mdm_commands.raw_payload rows=%d err=%v", raw, err)
			}
		}
	}
}

// Ciphertext that fails authentication (a corrupt or tampered sealed body or
// escrow row) is permanent: it parks the entry with the secret-unavailable
// alarm instead of failing every connect until the command expires.
func TestDestructiveTamperedSecretParks(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	session := x.session(t, "admin")
	queue := mdmcommand.NewPostgresQueue(x.app).WithSecretMaterialiser(x.materialiser(t))
	for _, tc := range []struct {
		name   string
		target target
		build  func(uuid.UUID) destructive.Request
		tamper string
	}{
		{"sealed Mac Lock body", mac, func(id uuid.UUID) destructive.Request {
			r := request(destructive.CommandDeviceLock, id)
			r.PIN = sentinelPIN
			return r
		}, `UPDATE mdm_sealed_command_bodies SET tag=decode(repeat('00',16),'hex')`},
		{"unlock escrow", iPhone, func(id uuid.UUID) destructive.Request { return request(destructive.CommandClearPasscode, id) }, `UPDATE mdm_device_escrow SET tag=decode(repeat('00',16),'hex') WHERE token_kind='unlock'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enrolment, _ := x.enrol(t, tc.target)
			queued, err := x.service.Enqueue(ctx, session, enrolment, tc.build(enrolment), key())
			if err != nil {
				t.Fatal(err)
			}
			x.exec(t, tc.tamper)
			deliverCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			reply, err := queue.ReportAndNext(deliverCtx, enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil {
				t.Fatalf("tampered secret failed the connect: %v", err)
			}
			if reply.Command != nil {
				t.Fatalf("delivered %+v", reply.Command)
			}
			var parked bool
			if err = x.app.QueryRow(ctx, `SELECT q.state='parked' AND q.park_reason='secret-unavailable' FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, queued.CommandUUID.String()).Scan(&parked); err != nil || !parked {
				t.Fatalf("parked=%t err=%v", parked, err)
			}
			// Parking drops the sealed body with the entry's last chance to be sent.
			if remaining := x.sealedBodies(t, queued.CommandUUID); remaining != 0 {
				t.Fatalf("sealed bodies after park=%d", remaining)
			}
		})
	}
}

// A Mac DeviceLock is always delivered from its sealed body. If that body is
// missing, the PIN-free queued payload is never sent: the entry parks with the
// secret-unavailable alarm, with or without a materialiser, and the next
// command is delivered in the same connect.
func TestDestructiveMacLockWithoutSealedBodyParks(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	session := x.session(t, "admin")
	for name, materialiser := range map[string]mdmcommand.SecretMaterialiser{"materialiser": x.materialiser(t), "no materialiser": nil} {
		t.Run(name, func(t *testing.T) {
			enrolment, _ := x.enrol(t, mac)
			lock := request(destructive.CommandDeviceLock, enrolment)
			lock.PIN = sentinelPIN
			queuedLock, err := x.service.Enqueue(ctx, session, enrolment, lock, key())
			if err != nil {
				t.Fatal(err)
			}
			erase, err := x.service.Enqueue(ctx, session, enrolment, request(destructive.CommandEraseDevice, enrolment), key())
			if err != nil {
				t.Fatal(err)
			}
			x.exec(t, `DELETE FROM mdm_sealed_command_bodies WHERE command_id=(SELECT id FROM mdm_commands WHERE command_uuid=$1)`, queuedLock.CommandUUID.String())
			queue := mdmcommand.NewPostgresQueue(x.app)
			if materialiser != nil {
				queue = queue.WithSecretMaterialiser(materialiser)
			}
			reply := x.deliver(t, queue, enrolment)
			if reply.Command == nil || reply.Command.UUID != erase.CommandUUID.String() {
				t.Fatalf("delivered a command other than the Erase (Lock sent=%t)", reply.Command != nil && reply.Command.UUID == queuedLock.CommandUUID.String())
			}
			var parked bool
			if err = x.app.QueryRow(ctx, `SELECT q.state='parked' AND q.park_reason='secret-unavailable' AND EXISTS(SELECT 1 FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind='secret-unavailable') FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, queuedLock.CommandUUID.String()).Scan(&parked); err != nil || !parked {
				t.Fatalf("Mac Lock parked=%t err=%v", parked, err)
			}
		})
	}
}

func (x *harness) sealedBodies(t *testing.T, commandUUID uuid.UUID) int {
	t.Helper()
	var count int
	if err := x.app.QueryRow(context.Background(), `SELECT count(*) FROM mdm_sealed_command_bodies b JOIN mdm_commands c ON c.id=b.command_id WHERE c.command_uuid=$1`, commandUUID.String()).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// The expiry sweep parks an undelivered Mac Lock and drops its sealed body in
// the same transaction, so an expired PIN outlives nothing.
func TestDestructiveExpiredMacLockDropsTheSealedBody(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	session := x.session(t, "admin")
	enrolment, _ := x.enrol(t, mac)
	lock := request(destructive.CommandDeviceLock, enrolment)
	lock.PIN = sentinelPIN
	queued, err := x.service.Enqueue(ctx, session, enrolment, lock, key())
	if err != nil {
		t.Fatal(err)
	}
	if remaining := x.sealedBodies(t, queued.CommandUUID); remaining != 1 {
		t.Fatalf("sealed bodies before expiry=%d", remaining)
	}
	x.exec(t, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, queued.CommandUUID.String())
	alarms, err := mdmcommand.NewPostgresQueue(x.app).ParkExpired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 1 || alarms[0].CommandUUID != queued.CommandUUID.String() || alarms[0].Reason != "expired" {
		t.Fatalf("expiry alarms=%+v", alarms)
	}
	if remaining := x.sealedBodies(t, queued.CommandUUID); remaining != 0 {
		t.Fatalf("sealed bodies after expiry=%d", remaining)
	}
}

// A revoked session is refused before any effect, even while it is otherwise
// fresh and its role holds device.destructive.
func TestDestructiveRevokedSessionIsRefused(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	session := x.session(t, "owner")
	enrolment, _ := x.enrol(t, iPhone)
	x.exec(t, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, session.ID)
	if _, err := x.service.Enqueue(context.Background(), session, enrolment, request(destructive.CommandDeviceLock, enrolment), key()); !errors.Is(err, destructive.ErrForbidden) {
		t.Fatalf("revoked session err=%v", err)
	}
	if commands, audits := x.counts(t); commands != 0 || audits != 0 {
		t.Fatalf("revoked session effects commands=%d audits=%d", commands, audits)
	}
}
