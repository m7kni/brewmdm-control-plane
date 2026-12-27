package recoverylock_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

type harness struct {
	h       *testdb.Harness
	app     *pgxpool.Pool
	manager *brewcrypto.InstanceDEKManager
	service *recoverylock.Service
	queue   *mdmcommand.PostgresQueue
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
	wrapping := sha256.Sum256([]byte("ephemeral synthetic recovery lock fixture wrapping"))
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
	service := recoverylock.NewService(h.ApplicationPool(), manager, audit.NewPostgresAppender())
	route := mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{"SetRecoveryLock": service, "VerifyRecoveryLock": service}}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool()).WithSecretMaterialiser(route)
	return &harness{h: h, app: h.ApplicationPool(), manager: manager, service: service, queue: queue}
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
	rights                        int64
}

var (
	appleSiliconMac = target{platform: "macos", family: "Mac", os: "macOS", version: "15.1", appleSilicon: true, enrolmentType: "device", rights: 8191}
	intelMac        = target{platform: "macos", family: "Mac", os: "macOS", version: "15.1", appleSilicon: false, enrolmentType: "device", rights: 8191}
	iPhone          = target{platform: "ios", family: "iPhone", os: "iOS", version: "18.0", appleSilicon: nil, enrolmentType: "device", rights: 8191}
	// Every issued right except DeviceLockAndRemovePasscode (bit 2, value 4).
	macWithoutLockRight = target{platform: "macos", family: "Mac", os: "macOS", version: "15.1", appleSilicon: true, enrolmentType: "device", rights: 8191 &^ 4}
	oldMac              = target{platform: "macos", family: "Mac", os: "macOS", version: "11.4", appleSilicon: true, enrolmentType: "device", rights: 8191}
)

// enrol seeds one active device-channel enrolment with a current
// Authenticate generation.
func (x *harness) enrol(t *testing.T, f target) (uuid.UUID, string) {
	t.Helper()
	id := uuid.New()
	channel := "recovery-lock-" + id.String()
	x.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,apple_silicon,authentication_generation) VALUES($1,$2,$3,$4,$5,$6,$7)`, channel, f.platform, f.family, f.os, f.version, f.appleSilicon, uuid.New())
	x.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,$3,true,true,'com.apple.mgmt.test','magic','aa',1)`, id, channel, f.enrolmentType)
	x.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, f.rights)
	return id, channel
}

func key() string { return "recovery-lock-" + uuid.NewString() }

func change(operation string) recoverylock.ChangeRequest {
	return recoverylock.ChangeRequest{Operation: operation}
}

// deliver polls as the device and returns the selected command body.
func (x *harness) deliver(t *testing.T, enrolment uuid.UUID) mdmcommand.Reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	reply, err := x.queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

// answer reports one result for the delivered command.
func (x *harness) answer(t *testing.T, enrolment uuid.UUID, commandUUID, status string, reply map[string]any) mdmcommand.Reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	body := map[string]any{"CommandUUID": commandUUID, "Status": status}
	for k, v := range reply {
		body[k] = v
	}
	raw, err := plist.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	next, err := x.queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{CommandUUID: commandUUID, Status: status, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	return next
}

type delivered struct {
	CommandUUID string
	Command     map[string]any
}

func decode(t *testing.T, body []byte) delivered {
	t.Helper()
	var d delivered
	if err := plist.Unmarshal(body, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func (x *harness) reveal(t *testing.T, session auth.Session, enrolment, credential uuid.UUID) recoverylock.Reveal {
	t.Helper()
	revealed, err := x.service.Reveal(context.Background(), session, enrolment, credential, "device_recovery")
	if err != nil {
		t.Fatalf("reveal: %v", err)
	}
	return revealed
}

func (x *harness) status(t *testing.T, session auth.Session, enrolment uuid.UUID) recoverylock.Status {
	t.Helper()
	status, err := x.service.Status(context.Background(), session, enrolment)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func (x *harness) readiness(t *testing.T, session auth.Session, enrolment uuid.UUID) recoverylock.LockReadiness {
	t.Helper()
	readiness, err := x.service.Readiness(context.Background(), session, enrolment)
	if err != nil {
		t.Fatal(err)
	}
	return readiness
}

func (x *harness) state(t *testing.T, credential uuid.UUID) string {
	t.Helper()
	var state string
	if err := x.app.QueryRow(context.Background(), `SELECT state FROM mdm_recovery_lock_custody WHERE id=$1`, credential).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

// complete drives one set or rotation through SetRecoveryLock and its
// VerifyRecoveryLock, returning the two delivered bodies.
func (x *harness) complete(t *testing.T, enrolment uuid.UUID, verified bool) (delivered, delivered) {
	t.Helper()
	reply := x.deliver(t, enrolment)
	if reply.Command == nil || reply.Command.RequestType != "SetRecoveryLock" {
		t.Fatalf("delivered %+v, want SetRecoveryLock", reply.Command)
	}
	set := decode(t, reply.Body)
	next := x.answer(t, enrolment, set.CommandUUID, "Acknowledged", nil)
	if next.Command == nil || next.Command.RequestType != "VerifyRecoveryLock" {
		t.Fatalf("after acknowledgement delivered %+v, want VerifyRecoveryLock", next.Command)
	}
	verify := decode(t, next.Body)
	x.answer(t, enrolment, verify.CommandUUID, "Acknowledged", map[string]any{"PasswordVerified": verified})
	return set, verify
}

// TestRecoveryLockCustodyLifecycleKeepsPasswordsOutOfEveryDurableCopy is the
// canary: set, rotate and clear through the real connect queue, then search
// every durable table, audit, receipt and response for each password.
func TestRecoveryLockCustodyLifecycleKeepsPasswordsOutOfEveryDurableCopy(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	enrolment, _ := x.enrol(t, appleSiliconMac)
	var responses [][]byte
	record := func(value any) {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		responses = append(responses, raw)
	}

	if got := x.readiness(t, owner, enrolment); got.RecoveryLock.Credential != recoverylock.CredentialNone || got.RecoveryLock.Ready {
		t.Fatalf("initial readiness %+v", got)
	}
	receipt, err := x.service.RequestChange(ctx, owner, enrolment, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	record(receipt)
	var raw []byte
	if err = x.app.QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1 AND requested_by_user_id=$2 AND request_authority='secret-owner'`, receipt.CommandUUID.String(), owner.UserID).Scan(&raw); err != nil || string(raw) != "BREWMDM-SEALED:SetRecoveryLock" {
		t.Fatalf("queued body %q err=%v, want the sealed placeholder", raw, err)
	}
	if got := x.readiness(t, owner, enrolment); got.RecoveryLock.Credential != recoverylock.CredentialPending || got.RecoveryLock.Ready {
		t.Fatalf("pending readiness %+v", got)
	}
	first := x.reveal(t, owner, enrolment, receipt.CredentialID)
	record(first)
	set, verify := x.complete(t, enrolment, true)
	if set.Command["NewPassword"] != first.Password || set.Command["CurrentPassword"] != nil {
		t.Fatalf("first set body keys %v", keys(set.Command))
	}
	if verify.Command["Password"] != first.Password {
		t.Fatal("verification did not present the new password")
	}
	if got := x.state(t, receipt.CredentialID); got != recoverylock.StateCurrent {
		t.Fatalf("after verification state=%s", got)
	}
	ready := x.readiness(t, owner, enrolment)
	record(ready)
	if ready.RecoveryLock.Credential != recoverylock.CredentialCurrent || !ready.RecoveryLock.Ready {
		t.Fatalf("verified readiness %+v", ready)
	}

	rotation, err := x.service.RequestChange(ctx, owner, enrolment, change(recoverylock.OperationRotate), key())
	if err != nil {
		t.Fatal(err)
	}
	record(rotation)
	second := x.reveal(t, owner, enrolment, rotation.CredentialID)
	record(second)
	if second.Password == first.Password {
		t.Fatal("rotation reused the password")
	}
	set, _ = x.complete(t, enrolment, true)
	if set.Command["CurrentPassword"] != first.Password || set.Command["NewPassword"] != second.Password {
		t.Fatal("rotation did not present the current and new passwords")
	}
	if x.state(t, receipt.CredentialID) != recoverylock.StateSuperseded || x.state(t, rotation.CredentialID) != recoverylock.StateCurrent {
		t.Fatal("rotation did not supersede the earlier version")
	}
	if _, err = x.service.Reveal(ctx, owner, enrolment, receipt.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("superseded reveal err=%v", err)
	}

	clearing, err := x.service.RequestChange(ctx, owner, enrolment, change(recoverylock.OperationClear), key())
	if err != nil {
		t.Fatal(err)
	}
	record(clearing)
	reply := x.deliver(t, enrolment)
	clearBody := decode(t, reply.Body)
	if clearBody.Command["NewPassword"] != "" || clearBody.Command["CurrentPassword"] != second.Password {
		t.Fatal("clear did not present the current password with an empty new one")
	}
	if next := x.answer(t, enrolment, clearBody.CommandUUID, "Acknowledged", nil); next.Command != nil {
		t.Fatalf("clear queued %s", next.Command.RequestType)
	}
	// The cleared password stays revealable until the device reports the
	// lock off (BMC-0443).
	if x.state(t, clearing.CredentialID) != recoverylock.StateCleared || x.state(t, rotation.CredentialID) != recoverylock.StateRetiring {
		t.Fatal("clear did not settle custody")
	}
	status := x.status(t, owner, enrolment)
	record(status)
	if status.Readiness.Credential != recoverylock.CredentialCleared || status.Readiness.Ready || len(status.Credentials) != 3 {
		t.Fatalf("cleared status %+v", status)
	}
	retiring := x.reveal(t, owner, enrolment, rotation.CredentialID)
	record(retiring)
	if retiring.Password != second.Password || retiring.State != recoverylock.StateRetiring {
		t.Fatal("the cleared password was not revealable before the device confirmed the clear")
	}
	x.report(t, enrolment, false, true)

	// A new set settles the confirmed retirement; then the Mac re-enrols
	// without erase, keeps its lock, and an Owner adopts the stale password.
	third, err := x.service.RequestChange(ctx, owner, enrolment, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	record(third)
	thirdPassword := x.reveal(t, owner, enrolment, third.CredentialID)
	record(thirdPassword)
	x.complete(t, enrolment, true)
	if x.state(t, rotation.CredentialID) != recoverylock.StateSuperseded {
		t.Fatal("the confirmed clear did not retire the cleared password")
	}
	var channel string
	if err = x.app.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	x.reauthenticate(t, enrolment, channel)
	x.report(t, enrolment, true, true)
	adoption, err := x.service.RequestChange(ctx, owner, enrolment, adopt(third.CredentialID), key())
	if err != nil {
		t.Fatal(err)
	}
	record(adoption)
	if err = x.app.QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1`, adoption.CommandUUID.String()).Scan(&raw); err != nil || string(raw) != "BREWMDM-SEALED:VerifyRecoveryLock" {
		t.Fatalf("queued adoption body %q err=%v, want the sealed placeholder", raw, err)
	}
	adoptBody := decode(t, x.deliver(t, enrolment).Body)
	if adoptBody.Command["Password"] != thirdPassword.Password {
		t.Fatal("adoption did not present the stale stored password")
	}
	x.answer(t, enrolment, adoptBody.CommandUUID, "Acknowledged", map[string]any{"PasswordVerified": true})
	adopted := x.reveal(t, owner, enrolment, adoption.CredentialID)
	record(adopted)
	if adopted.Password != thirdPassword.Password || !adopted.GenerationCurrent || adopted.State != recoverylock.StateCurrent {
		t.Fatalf("adopted reveal state=%s generationCurrent=%v", adopted.State, adopted.GenerationCurrent)
	}
	record(x.readiness(t, owner, enrolment))
	fourth, err := x.service.RequestChange(ctx, owner, enrolment, change(recoverylock.OperationRotate), key())
	if err != nil {
		t.Fatal(err)
	}
	record(fourth)
	fourthPassword := x.reveal(t, owner, enrolment, fourth.CredentialID)
	record(fourthPassword)
	set, _ = x.complete(t, enrolment, true)
	if set.Command["CurrentPassword"] != thirdPassword.Password || set.Command["NewPassword"] != fourthPassword.Password {
		t.Fatal("rotation after adoption did not present the adopted and new passwords")
	}
	record(x.status(t, owner, enrolment))

	var auditCount int
	if err = x.app.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type LIKE 'mdm.recovery-lock.%'`).Scan(&auditCount); err != nil || auditCount != 6+7+6 {
		t.Fatalf("recovery lock audit events=%d err=%v, want 6 requests, 7 resolutions, 6 reveals", auditCount, err)
	}
	dump := x.dumpDurable(t)
	// The dump must see custody rows, and forms must find a secret embedded
	// in a larger base64 value at every alignment, or the search proves nothing.
	if !bytes.Contains(dump, []byte(receipt.CredentialID.String())) {
		t.Fatal("the durable dump does not include the custody table")
	}
	for offset := 0; offset < 3; offset++ {
		embedded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", offset) + first.Password + "suffix"))
		found := false
		for _, form := range forms(first.Password) {
			found = found || strings.Contains(embedded, form)
		}
		if !found {
			t.Fatalf("forms miss a base64-embedded password at offset %d", offset)
		}
	}
	for _, password := range []string{first.Password, second.Password, thirdPassword.Password, fourthPassword.Password} {
		for _, form := range forms(password) {
			if bytes.Contains(dump, []byte(form)) {
				t.Fatalf("a Recovery Lock password reached durable storage as %q", form)
			}
			for _, response := range responses {
				if bytes.Contains(response, []byte(form)) && !revealResponse(response) {
					t.Fatal("a value-free response carried a Recovery Lock password")
				}
			}
		}
	}
}

func revealResponse(raw []byte) bool { return bytes.Contains(raw, []byte(`"password":`)) }

func keys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// forms is every encoding a secret could take inside a stored value: text,
// text without separators, hex (bytea renders as hex), and base64 at each of
// the three byte alignments it can have inside a larger encoded value (the
// characters that also encode neighbouring bytes are dropped).
func forms(secret string) []string {
	out := []string{secret, strings.ReplaceAll(secret, "-", ""), hex.EncodeToString([]byte(secret)), base64.StdEncoding.EncodeToString([]byte(secret))}
	for offset := 0; offset < 3; offset++ {
		encoded := base64.StdEncoding.EncodeToString(append(make([]byte, offset), secret...))
		start := 0
		if offset > 0 {
			start = 4
		}
		// The last group may also encode bytes after the secret.
		end := len(encoded) - 4
		out = append(out, encoded[start:end], base64.RawURLEncoding.EncodeToString(append(make([]byte, offset), secret...))[start:end])
	}
	return out
}

// dumpDurable renders every row of every public base table, found through
// information_schema rather than a fixed list, plus every command and result
// body decoded as text.
func (x *harness) dumpDurable(t *testing.T) []byte {
	t.Helper()
	ctx := context.Background()
	var out bytes.Buffer
	rows, err := x.h.MigrationPool().Query(ctx, `SELECT quote_ident(table_name) FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY table_name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var table string
		if err = rows.Scan(&table); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, table)
	}
	rows.Close()
	if len(tables) < 100 {
		t.Fatalf("information_schema listed only %d public tables", len(tables))
	}
	for _, table := range tables {
		rows, err := x.h.MigrationPool().Query(ctx, `SELECT to_jsonb(t)::text FROM public.`+table+` t`)
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		for rows.Next() {
			var row string
			if err := rows.Scan(&row); err != nil {
				t.Fatal(err)
			}
			out.WriteString(row)
			out.WriteByte('\n')
		}
		rows.Close()
	}
	rows, err = x.h.MigrationPool().Query(ctx, `SELECT convert_from(raw_payload,'UTF8') FROM mdm_commands UNION ALL SELECT convert_from(raw_payload,'UTF8') FROM mdm_command_result_history UNION ALL SELECT convert_from(raw_payload,'UTF8') FROM mdm_command_results`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		out.WriteString(row)
	}
	rows.Close()
	return out.Bytes()
}

func (x *harness) counts(t *testing.T) [3]int {
	t.Helper()
	var c [3]int
	if err := x.app.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_recovery_lock_custody),(SELECT count(*) FROM audit_events WHERE event_type LIKE 'mdm.recovery-lock.%')`).Scan(&c[0], &c[1], &c[2]); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestRecoveryLockRefusesWithoutEffect covers role, freshness, revoked
// sessions, wrong devices and unsupported targets: each refusal leaves no
// command, custody version or audit event.
func TestRecoveryLockRefusesWithoutEffect(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	mac, _ := x.enrol(t, appleSiliconMac)
	for _, role := range []string{"operator", "auditor"} {
		before := x.counts(t)
		if _, err := x.service.RequestChange(ctx, x.session(t, role), mac, change(recoverylock.OperationSet), key()); !errors.Is(err, recoverylock.ErrForbidden) {
			t.Fatalf("%s change err=%v", role, err)
		}
		if after := x.counts(t); after != before {
			t.Fatalf("%s refusal effects %v -> %v", role, before, after)
		}
	}
	stale := x.session(t, "owner")
	x.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, stale.ID)
	revoked := x.session(t, "owner")
	x.exec(t, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, revoked.ID)
	unproved := x.session(t, "owner")
	x.exec(t, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, unproved.ID)
	// The aged-proof refusal is the step-up one, so the console prompts in
	// place (#1550).
	if signal := auth.WithStepUpSignal(ctx); !errors.Is(func() error {
		_, err := x.service.RequestChange(signal, stale, mac, change(recoverylock.OperationSet), key())
		return err
	}(), recoverylock.ErrForbidden) || !auth.StepUpRequired(signal) {
		t.Fatal("stale Recovery Lock change was not refused as step-up-required")
	}
	for name, session := range map[string]auth.Session{"stale": stale, "revoked": revoked, "without an identity": unproved} {
		before := x.counts(t)
		if _, err := x.service.RequestChange(ctx, session, mac, change(recoverylock.OperationSet), key()); !errors.Is(err, recoverylock.ErrForbidden) {
			t.Fatalf("%s session change err=%v", name, err)
		}
		if after := x.counts(t); after != before {
			t.Fatalf("%s refusal effects %v -> %v", name, before, after)
		}
	}
	owner := x.session(t, "owner")
	for name, f := range map[string]target{"intel": intelMac, "iphone": iPhone, "missing right": macWithoutLockRight, "below 11.5": oldMac} {
		enrolment, _ := x.enrol(t, f)
		before := x.counts(t)
		if _, err := x.service.RequestChange(ctx, owner, enrolment, change(recoverylock.OperationSet), key()); !errors.Is(err, recoverylock.ErrIneligible) {
			t.Fatalf("%s change err=%v", name, err)
		}
		if after := x.counts(t); after != before {
			t.Fatalf("%s refusal effects %v -> %v", name, before, after)
		}
	}
	userEnrolment, _ := x.enrol(t, target{platform: "macos", family: "Mac", os: "macOS", version: "15.1", appleSilicon: true, enrolmentType: "user-enrollment-device", rights: 8191})
	if _, err := x.service.RequestChange(ctx, owner, userEnrolment, change(recoverylock.OperationSet), key()); !errors.Is(err, recoverylock.ErrIneligible) {
		t.Fatalf("user enrolment change err=%v", err)
	}

	// Rotate and clear need a held version; a verify needs an uncertain one.
	for _, operation := range []string{recoverylock.OperationRotate, recoverylock.OperationClear} {
		if _, err := x.service.RequestChange(ctx, owner, mac, change(operation), key()); !errors.Is(err, recoverylock.ErrConflict) {
			t.Fatalf("%s without a version err=%v", operation, err)
		}
	}
	receipt, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = x.service.RequestChange(ctx, owner, mac, recoverylock.ChangeRequest{Operation: recoverylock.OperationVerify, CredentialID: receipt.CredentialID}, key()); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("verify of a pending version err=%v", err)
	}
	if _, err = x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key()); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("second open change err=%v", err)
	}

	// Wrong device: another Mac's enrolment cannot reveal this version.
	other, _ := x.enrol(t, appleSiliconMac)
	before := x.counts(t)
	if _, err = x.service.Reveal(ctx, owner, other, receipt.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrNotFound) {
		t.Fatalf("wrong-device reveal err=%v", err)
	}
	for _, role := range []string{"operator", "auditor"} {
		if _, err = x.service.Reveal(ctx, x.session(t, role), mac, receipt.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrForbidden) {
			t.Fatalf("%s reveal err=%v", role, err)
		}
	}
	if _, err = x.service.Reveal(ctx, revoked, mac, receipt.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrForbidden) {
		t.Fatalf("revoked reveal err=%v", err)
	}
	if _, err = x.service.Reveal(ctx, owner, mac, receipt.CredentialID, "free text"); !errors.Is(err, recoverylock.ErrInvalid) {
		t.Fatalf("free-text reason err=%v", err)
	}
	if after := x.counts(t); after != before {
		t.Fatalf("reveal refusals effects %v -> %v", before, after)
	}
	if got := x.reveal(t, x.session(t, "admin"), mac, receipt.CredentialID); got.Password == "" {
		t.Fatal("Admin did not receive the pending password")
	}
	// A status read is fleet.read; a role without it is refused.
	if _, err = x.service.Status(ctx, x.session(t, "auditor"), mac); err != nil {
		t.Fatalf("auditor status err=%v", err)
	}
}

// TestRecoveryLockIdempotencyReplaysAndConflicts proves an Idempotency-Key
// replays the receipt and refuses a different request.
func TestRecoveryLockIdempotencyReplaysAndConflicts(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, _ := x.enrol(t, appleSiliconMac)
	k := key()
	first, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), k)
	if err != nil {
		t.Fatal(err)
	}
	again, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), k)
	if err != nil || again != first {
		t.Fatalf("replay %+v err=%v, want %+v", again, err, first)
	}
	if _, err = x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationClear), k); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("changed request err=%v", err)
	}
	if got := x.counts(t); got[1] != 1 {
		t.Fatalf("custody versions=%d after a replay", got[1])
	}
}

// TestRecoveryLockFailedAndUncertainChangesNeverReplaceTheHeldPassword covers
// a refused set (previous version stays current), an unconfirmed
// verification (uncertain, readiness blocked) and its resolution by a second
// verification.
func TestRecoveryLockFailedAndUncertainChangesNeverReplaceTheHeldPassword(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, _ := x.enrol(t, appleSiliconMac)
	initial, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)

	refused, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationRotate), key())
	if err != nil {
		t.Fatal(err)
	}
	set := decode(t, x.deliver(t, mac).Body)
	if next := x.answer(t, mac, set.CommandUUID, "Error", map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 1, "ErrorDomain": "synthetic"}}}); next.Command != nil {
		t.Fatalf("a refused set queued %s", next.Command.RequestType)
	}
	if x.state(t, refused.CredentialID) != recoverylock.StateFailed || x.state(t, initial.CredentialID) != recoverylock.StateCurrent {
		t.Fatal("a refused rotation replaced the held password")
	}
	if got := x.readiness(t, owner, mac); !got.RecoveryLock.Ready {
		t.Fatalf("readiness after a refused rotation %+v", got)
	}
	if _, err = x.service.Reveal(ctx, owner, mac, refused.CredentialID, "device_recovery"); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("failed version reveal err=%v", err)
	}

	unconfirmed, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationRotate), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, false)
	if x.state(t, unconfirmed.CredentialID) != recoverylock.StateUncertain || x.state(t, initial.CredentialID) != recoverylock.StateCurrent {
		t.Fatal("an unconfirmed verification did not leave the change uncertain")
	}
	if got := x.readiness(t, owner, mac); got.RecoveryLock.Credential != recoverylock.CredentialUncertain || got.RecoveryLock.Ready {
		t.Fatalf("uncertain readiness %+v", got)
	}
	// Both passwords stay revealable while the device may hold either.
	x.reveal(t, owner, mac, initial.CredentialID)
	candidate := x.reveal(t, owner, mac, unconfirmed.CredentialID)

	if _, err = x.service.RequestChange(ctx, owner, mac, recoverylock.ChangeRequest{Operation: recoverylock.OperationVerify, CredentialID: unconfirmed.CredentialID}, key()); err != nil {
		t.Fatal(err)
	}
	verify := decode(t, x.deliver(t, mac).Body)
	if verify.Command["Password"] != candidate.Password {
		t.Fatal("re-verification did not present the uncertain password")
	}
	x.answer(t, mac, verify.CommandUUID, "Acknowledged", map[string]any{"PasswordVerified": true})
	if x.state(t, unconfirmed.CredentialID) != recoverylock.StateCurrent || x.state(t, initial.CredentialID) != recoverylock.StateSuperseded {
		t.Fatal("a confirmed re-verification did not make the candidate current")
	}
	if got := x.readiness(t, owner, mac); !got.RecoveryLock.Ready {
		t.Fatalf("readiness after re-verification %+v", got)
	}
}

func TestRecoveryLockDisclosureAcrossExpiryAndVerification(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := t.Context()
	owner := x.session(t, "owner")
	mac, _ := x.enrol(t, appleSiliconMac)
	request := func(r recoverylock.ChangeRequest) recoverylock.Receipt {
		t.Helper()
		receipt, err := x.service.RequestChange(ctx, owner, mac, r, key())
		if err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	checkDisclosure := func(id uuid.UUID, want string) {
		t.Helper()
		var state string
		for _, credential := range x.status(t, owner, mac).Credentials {
			if credential.CredentialID == id {
				state = credential.State
			}
		}
		if state != want {
			t.Errorf("status state = %q, want %q", state, want)
		}
		if got := x.reveal(t, owner, mac, id).State; got != want {
			t.Errorf("reveal state = %q, want %q", got, want)
		}
		var audited string
		if err := x.h.MigrationPool().QueryRow(ctx, `SELECT data->>'credentialState' FROM audit_events
WHERE event_type='mdm.recovery-lock.password-revealed' AND data->>'credentialId'=$1
ORDER BY occurred_at DESC LIMIT 1`, id.String()).Scan(&audited); err != nil || audited != want {
			t.Errorf("audit state = %q, want %q: %v", audited, want, err)
		}
	}

	initial := request(change(recoverylock.OperationSet))
	x.complete(t, mac, true)
	rotation := request(change(recoverylock.OperationRotate))
	if got := x.deliver(t, mac).Command; got == nil || got.UUID != rotation.CommandUUID.String() {
		t.Fatal("rotation not delivered")
	}
	checkDisclosure(initial.CredentialID, recoverylock.StateCurrent)
	x.exec(t, `UPDATE mdm_commands SET created_at=statement_timestamp()-interval '2 hours', expires_at=statement_timestamp()-interval '1 hour' WHERE command_uuid=$1`, rotation.CommandUUID.String())
	if _, err := x.queue.ParkExpired(ctx); err != nil {
		t.Fatal(err)
	}
	checkDisclosure(initial.CredentialID, recoverylock.StateUncertain)
	checkDisclosure(rotation.CredentialID, recoverylock.StateUncertain)

	// A later attempt remains uncertain, but the Mac then confirms the
	// earlier rotation. Verification, not request order, establishes currency.
	request(change(recoverylock.OperationRotate))
	x.complete(t, mac, false)
	verify := request(recoverylock.ChangeRequest{Operation: recoverylock.OperationVerify, CredentialID: rotation.CredentialID})
	if got := x.deliver(t, mac).Command; got == nil || got.UUID != verify.CommandUUID.String() {
		t.Fatal("verification not delivered")
	}
	x.answer(t, mac, verify.CommandUUID.String(), "Acknowledged", map[string]any{"PasswordVerified": true})
	checkDisclosure(rotation.CredentialID, recoverylock.StateCurrent)
}

// TestRecoveryLockReenrolmentStalesEveryHeldCredential is AC3: a new
// Authenticate generation makes the held Recovery Lock version and the
// escrowed Activation Lock bypass code stale. Readiness refuses both, an open
// change from the earlier generation is never delivered, and a rotation
// cannot present the obsolete password.
func TestRecoveryLockReenrolmentStalesEveryHeldCredential(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, channel := x.enrol(t, appleSiliconMac)
	held, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)
	x.escrowBypassCode(t, mac, channel)
	if got := x.readiness(t, owner, mac); !got.RecoveryLock.Ready || !got.ActivationLock.Ready {
		t.Fatalf("readiness before re-enrolment %+v", got)
	}

	// An open rotation from the earlier generation, then a new Authenticate.
	open, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationRotate), key())
	if err != nil {
		t.Fatal(err)
	}
	x.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	if reply := x.deliver(t, mac); reply.Command != nil {
		t.Fatalf("an earlier generation's change was delivered: %s", reply.Command.RequestType)
	}
	var parked string
	if err = x.app.QueryRow(ctx, `SELECT q.park_reason FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, open.CommandUUID.String()).Scan(&parked); err != nil || parked != mdmcommand.SecretParkReason {
		t.Fatalf("stale change park_reason=%q err=%v", parked, err)
	}
	got := x.readiness(t, owner, mac)
	if got.RecoveryLock.Credential != recoverylock.CredentialStale || got.RecoveryLock.Ready || got.ActivationLock.Credential != recoverylock.CredentialStale || got.ActivationLock.Ready {
		t.Fatalf("readiness after re-enrolment %+v", got)
	}
	status := x.status(t, owner, mac)
	for _, credential := range status.Credentials {
		if credential.GenerationCurrent {
			t.Fatalf("version %s still reads as current-generation", credential.CredentialID)
		}
	}
	// The earlier password stays revealable for recovery, and says it is stale.
	revealed := x.reveal(t, owner, mac, held.CredentialID)
	if revealed.GenerationCurrent || revealed.State != recoverylock.StateCurrent {
		t.Fatalf("stale reveal %+v", revealed)
	}
	// No rotation can present the obsolete password, and a device that
	// reports a lock it holds a password for no version of cannot be set.
	if _, err = x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationRotate), key()); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("rotation across generations err=%v", err)
	}
	// A refusal writes nothing; readers already see the earlier generation's
	// open change, parked before it was ever sent, as failed, and the next
	// accepted change settles it.
	for _, credential := range x.status(t, owner, mac).Credentials {
		if credential.CredentialID == open.CredentialID && (credential.State != recoverylock.StateFailed || credential.Revealable) {
			t.Fatalf("the earlier generation's open change reads %+v", credential)
		}
	}
	x.exec(t, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) SELECT $1,c.id,'SecurityInfo','SecurityInfo/SecurityInfo/IsRecoveryLockEnabled','true'::jsonb,clock_timestamp() FROM mdm_commands c WHERE c.command_uuid=$2`, mac, held.CommandUUID.String())
	if _, err = x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key()); !errors.Is(err, recoverylock.ErrIneligible) {
		t.Fatalf("set over an unknown lock err=%v", err)
	}
	x.exec(t, `UPDATE mdm_inventory_facts SET value='false'::jsonb WHERE enrolment_id=$1`, mac)
	fresh, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	set, _ := x.complete(t, mac, true)
	if set.Command["CurrentPassword"] != nil {
		t.Fatal("a set in the new generation presented the obsolete password")
	}
	if x.state(t, open.CredentialID) != recoverylock.StateFailed {
		t.Fatalf("the earlier generation's open change was not settled: %s", x.state(t, open.CredentialID))
	}
	if x.state(t, fresh.CredentialID) != recoverylock.StateCurrent || x.state(t, held.CredentialID) != recoverylock.StateSuperseded {
		t.Fatal("the new generation's version did not replace the stale one")
	}
	if got := x.readiness(t, owner, mac); !got.RecoveryLock.Ready || got.ActivationLock.Ready {
		t.Fatalf("readiness after a new-generation set %+v", got)
	}
}

// escrowBypassCode records a bypass code from the device's current generation
// through the Activation Lock escrow path.
func (x *harness) escrowBypassCode(t *testing.T, enrolment uuid.UUID, channel string) {
	t.Helper()
	ctx := context.Background()
	prepared, err := activationlock.Prepare(ctx, x.manager, []byte("SYNTHETIC-BYPASS-CODE"))
	if err != nil {
		t.Fatal(err)
	}
	command, commandUUID := uuid.New(), uuid.New()
	x.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'ActivationLockBypassCode',convert_to('BREWMDM-SEALED:ActivationLockBypassCode','UTF8'),clock_timestamp()+interval '1 day')`, command, commandUUID.String())
	tx, err := x.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = activationlock.Record(ctx, tx, prepared, activationlock.RecordInput{DeviceChannelID: channel, EnrolmentID: enrolment, CommandID: command, CommandUUID: commandUUID, ReceivedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestRecoveryLockCommandBodiesRefusePlaintext proves the database refuses a
// plaintext Recovery Lock command body whatever writes it.
func TestRecoveryLockCommandBodiesRefusePlaintext(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	for _, tc := range []struct{ requestType, constraint string }{
		{"SetRecoveryLock", "mdm_commands_closed_sealed_body_check"},
		{"VerifyRecoveryLock", "mdm_commands_recovery_lock_verify_sealed_check"},
	} {
		raw, err := plist.Marshal(map[string]any{"CommandUUID": uuid.NewString(), "Command": map[string]any{"RequestType": tc.requestType, "Password": "SYNTHETIC-PLAINTEXT"}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = x.app.Exec(context.Background(), `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 hour')`, uuid.New(), uuid.NewString(), tc.requestType, raw)
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != "23514" || pgerr.ConstraintName != tc.constraint {
			t.Fatalf("%s plaintext body err=%v, want %s", tc.requestType, err, tc.constraint)
		}
	}
	// The application role cannot rewrite a sealed password or its identity.
	_, err := x.app.Exec(context.Background(), `UPDATE mdm_recovery_lock_custody SET ciphertext=decode('00','hex')`)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "42501" {
		t.Fatalf("ciphertext update err=%v, want permission denied", err)
	}
}

// TestRecoveryLockChangeSentBeforeReenrolmentIsUncertain covers a set the
// device received but never answered before a new Authenticate cleared its
// queue: the device may hold the new password, so the version is uncertain,
// revealable and never ready.
func TestRecoveryLockChangeSentBeforeReenrolmentIsUncertain(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, channel := x.enrol(t, appleSiliconMac)
	receipt, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	if reply := x.deliver(t, mac); reply.Command == nil || reply.Command.RequestType != "SetRecoveryLock" {
		t.Fatalf("delivered %+v", reply.Command)
	}
	// Authenticate starts a new generation and clears the queue.
	x.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	x.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, mac)
	var found bool
	for _, credential := range x.status(t, owner, mac).Credentials {
		if credential.CredentialID == receipt.CredentialID {
			found = true
			if credential.State != recoverylock.StateUncertain || !credential.Revealable || credential.GenerationCurrent {
				t.Fatalf("sent version reads %+v", credential)
			}
		}
	}
	if !found {
		t.Fatal("the sent version is missing from status")
	}
	if got := x.readiness(t, owner, mac); got.RecoveryLock.Ready || got.RecoveryLock.Credential != recoverylock.CredentialStale {
		t.Fatalf("readiness %+v", got)
	}
	if revealed := x.reveal(t, owner, mac, receipt.CredentialID); revealed.State != recoverylock.StateUncertain || revealed.GenerationCurrent {
		t.Fatalf("reveal %+v", revealed)
	}
}

// TestRecoveryLockIgnoresUserChannelEnrolmentsOnTheSameDevice: a Mac's
// active user-channel enrolment shares its device channel but never stands in
// for the device enrolment custody is bound to.
func TestRecoveryLockIgnoresUserChannelEnrolmentsOnTheSameDevice(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	device, user := uuid.New(), uuid.New()
	channel := "recovery-lock-" + device.String()
	x.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,apple_silicon,authentication_generation) VALUES($1,'macos','Mac','macOS','15.1',true,$2)`, channel, uuid.New())
	// The user-channel enrolment is written first, so an unfiltered lookup
	// meets it before the device enrolment.
	x.exec(t, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, "user-"+user.String(), channel)
	x.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$3,$4,'user',true,true,'com.apple.mgmt.test','magic','aa',1)`, user, channel+":user-"+user.String(), channel, "user-"+user.String())
	x.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, device, channel)
	x.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, device)
	receipt, err := x.service.RequestChange(ctx, owner, device, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatalf("set beside a user-channel enrolment: %v", err)
	}
	x.complete(t, device, true)
	if got := x.readiness(t, owner, device); got.RecoveryLock.Credential != recoverylock.CredentialCurrent || !got.RecoveryLock.Ready {
		t.Fatalf("readiness beside a user-channel enrolment %+v", got)
	}
	if revealed := x.reveal(t, owner, device, receipt.CredentialID); !revealed.GenerationCurrent {
		t.Fatal("a current-generation reveal reads as stale beside a user-channel enrolment")
	}
}

// TestRecoveryLockSupportResolvesOnceDeviceInformationIsAnswered: Authenticate
// leaves the chip family unknown, so the read model says hardware-unknown
// until the Mac answers DeviceInformation with IsAppleSilicon.
func TestRecoveryLockSupportResolvesOnceDeviceInformationIsAnswered(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	unreported := target{platform: "macos", family: "Mac", os: "macOS", version: "15.1", appleSilicon: nil, enrolmentType: "device", rights: 8191}
	enrolment, channel := x.enrol(t, unreported)
	before := x.status(t, owner, enrolment)
	if before.Support != deviceread.LockUnknown || before.Reason == nil || *before.Reason != deviceread.LockReasonHardwareUnknown {
		t.Fatalf("support before DeviceInformation = %q (%v), want unknown (hardware-unknown)", before.Support, before.Reason)
	}
	commandUUID := uuid.NewString()
	if err := x.queue.Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "DeviceInformation", Raw: []byte("queued-command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if reply := x.deliver(t, enrolment); reply.Command == nil || reply.Command.UUID != commandUUID {
		t.Fatalf("delivered %+v, want the DeviceInformation command", reply.Command)
	}
	x.answer(t, enrolment, commandUUID, "Acknowledged", map[string]any{
		"UDID":           channel,
		"QueryResponses": map[string]any{"UDID": channel, "Model": "MacBookPro18,2", "ProductName": "MacBookPro18,2", "OSVersion": "15.1", "IsSupervised": true, "IsAppleSilicon": true},
	})
	after := x.status(t, owner, enrolment)
	if after.Support != deviceread.LockSupported || after.Reason != nil {
		t.Fatalf("support after DeviceInformation = %q (%v), want supported", after.Support, after.Reason)
	}
}

// TestRecoveryLockVerifyRefusesAnUncertainClear: a clear has no password to
// verify, so re-verifying an uncertain clear is a conflict, never a database
// constraint failure.
func TestRecoveryLockVerifyRefusesAnUncertainClear(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	mac, _ := x.enrol(t, appleSiliconMac)
	if _, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationSet), key()); err != nil {
		t.Fatal(err)
	}
	x.complete(t, mac, true)
	clearing, err := x.service.RequestChange(ctx, owner, mac, change(recoverylock.OperationClear), key())
	if err != nil {
		t.Fatal(err)
	}
	if reply := x.deliver(t, mac); reply.Command == nil || reply.Command.RequestType != "SetRecoveryLock" {
		t.Fatalf("delivered %+v", reply.Command)
	}
	// Sent, then expired unanswered: the device may or may not have cleared.
	x.exec(t, `UPDATE mdm_enrolment_queue q SET state='parked', parked_at=clock_timestamp(), park_reason='expired' FROM mdm_commands c WHERE c.id=q.command_id AND c.command_uuid=$1`, clearing.CommandUUID.String())
	before := x.counts(t)
	if _, err = x.service.RequestChange(ctx, owner, mac, recoverylock.ChangeRequest{Operation: recoverylock.OperationVerify, CredentialID: clearing.CredentialID}, key()); !errors.Is(err, recoverylock.ErrConflict) {
		t.Fatalf("verify of an uncertain clear err=%v, want ErrConflict", err)
	}
	if after := x.counts(t); after != before {
		t.Fatalf("refused verify effects %v -> %v", before, after)
	}
}

// TestRecoveryLockRefusesTheUserChannelEnrolmentID: custody is bound to the
// device-channel enrolment, so a change or reveal addressed to a user-channel
// enrolment on the same Mac is refused without effect.
func TestRecoveryLockRefusesTheUserChannelEnrolmentID(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	owner := x.session(t, "owner")
	device, channel := x.enrol(t, appleSiliconMac)
	user := uuid.New()
	x.exec(t, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, "user-"+user.String(), channel)
	x.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$3,$4,'user',true,true,'com.apple.mgmt.test','magic','aa',1)`, user, channel+":user-"+user.String(), channel, "user-"+user.String())
	x.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, user)
	receipt, err := x.service.RequestChange(ctx, owner, device, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	before := x.counts(t)
	for _, operation := range []string{recoverylock.OperationSet, recoverylock.OperationRotate, recoverylock.OperationClear} {
		if _, err = x.service.RequestChange(ctx, owner, user, change(operation), key()); err == nil {
			t.Fatalf("%s through the user-channel enrolment was accepted", operation)
		}
	}
	if _, err = x.service.RequestChange(ctx, owner, user, recoverylock.ChangeRequest{Operation: recoverylock.OperationVerify, CredentialID: receipt.CredentialID}, key()); err == nil {
		t.Fatal("verify through the user-channel enrolment was accepted")
	}
	if _, err = x.service.RequestChange(ctx, owner, user, adopt(receipt.CredentialID), key()); err == nil {
		t.Fatal("adopt through the user-channel enrolment was accepted")
	}
	if _, err = x.service.Reveal(ctx, owner, user, receipt.CredentialID, "device_recovery"); err == nil {
		t.Fatal("reveal through the user-channel enrolment was accepted")
	}
	if after := x.counts(t); after != before {
		t.Fatalf("user-channel refusals effects %v -> %v", before, after)
	}
}

func TestClosedRecoveryChangeWaitsForDevice(t *testing.T) {
	for _, expiry := range []bool{false, true} {
		x := newHarness(t)
		owner, other := x.session(t, "owner"), x.session(t, "owner")
		id, _ := x.enrol(t, appleSiliconMac)
		oldReceipt, err := x.service.RequestChange(t.Context(), owner, id, change(recoverylock.OperationSet), key())
		if err != nil {
			t.Fatal(err)
		}
		x.complete(t, id, true)
		old := oldReceipt.CredentialID
		set := func(who auth.Session) (recoverylock.Receipt, error) {
			return x.service.RequestChange(t.Context(), who, id, change(recoverylock.OperationRotate), key())
		}
		r, err := set(owner)
		if err != nil {
			t.Fatal(err)
		}
		if x.deliver(t, id).Command == nil {
			t.Fatal("no set")
		}
		x.exec(t, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner.UserID)
		if x.deliver(t, id).Command != nil {
			t.Fatal("repeat")
		}
		if _, err := x.queue.ParkExpired(t.Context()); err != nil {
			t.Fatal(err)
		}
		// RequestChange runs custody settlement before deciding on a second change.
		if _, err := set(other); !errors.Is(err, recoverylock.ErrConflict) {
			t.Fatalf("second change: %v", err)
		}
		status := x.status(t, other, id)
		if status.Readiness.Ready || status.Readiness.Credential != recoverylock.CredentialUncertain {
			t.Errorf("readiness with answer outstanding: %+v", status.Readiness)
		}
		if len(status.Credentials) != 2 || status.Credentials[0].State != recoverylock.StateUncertain || status.Credentials[1].State != recoverylock.StateUncertain {
			t.Error("both possible passwords must be uncertain")
		}
		revealed := x.reveal(t, other, id, old)
		if revealed.State != "uncertain" {
			t.Errorf("reveal state = %s", revealed.State)
		}
		var auditState string
		if err := x.h.MigrationPool().QueryRow(t.Context(), `SELECT data->>'credentialState' FROM audit_events WHERE event_type='mdm.recovery-lock.password-revealed' AND actor_user_id=$1 ORDER BY occurred_at DESC LIMIT 1`, other.UserID).Scan(&auditState); err != nil || auditState != "uncertain" {
			t.Errorf("audit state = %s: %v", auditState, err)
		}
		if expiry {
			x.exec(t, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, r.CommandUUID.String())
			if got := x.readiness(t, other, id).RecoveryLock; got.Ready || got.Credential != recoverylock.CredentialUncertain {
				t.Fatalf("expired: %+v", got)
			}
			continue
		}
		next := x.answer(t, id, r.CommandUUID.String(), "Acknowledged", nil)
		if next.Command == nil || next.Command.RequestType != "VerifyRecoveryLock" {
			t.Fatal("missing verification")
		}
		x.answer(t, id, next.Command.UUID, "Acknowledged", map[string]any{"PasswordVerified": true})
		if got := x.state(t, r.CredentialID); got != recoverylock.StateCurrent {
			t.Fatalf("late: %s", got)
		}
	}
}

func TestRecoveryChangeRecordsAdmittedUse(t *testing.T) {
	x := newHarness(t)
	actor := x.session(t, "owner").UserID
	id, _ := x.enrol(t, appleSiliconMac)

	token, use := uuid.New(), uuid.New()
	x.exec(t, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'custody request',sha256(uuid_send($1)),$2,now(),now()+interval '1 hour')`, token, actor)
	x.exec(t, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations'),($1,'agent:device-secrets')`, token)
	x.exec(t, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /test',now())`, use, actor, token)
	delegated := auth.Session{UserID: actor, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use}}
	ctx := audit.WithAgentUse(auth.WithAdmittedAgent(t.Context(), delegated), use)

	r, err := x.service.RequestChange(ctx, delegated, id, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	var recorded uuid.UUID
	if err := x.app.QueryRow(ctx, `SELECT agent_use_id FROM mdm_commands WHERE command_uuid=$1`, r.CommandUUID.String()).Scan(&recorded); err != nil || recorded != use {
		t.Fatalf("recorded credential: %v", err)
	}
}

func TestClosedUnsentRecoveryChangeSettles(t *testing.T) {
	x := newHarness(t)
	owner, other := x.session(t, "owner"), x.session(t, "owner")
	id, _ := x.enrol(t, appleSiliconMac)
	oldReceipt, err := x.service.RequestChange(t.Context(), owner, id, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	x.complete(t, id, true)
	old := oldReceipt.CredentialID
	set := func(who auth.Session) (recoverylock.Receipt, error) {
		return x.service.RequestChange(t.Context(), who, id, change(recoverylock.OperationRotate), key())
	}
	r, err := set(owner)
	if err != nil {
		t.Fatal(err)
	}
	x.exec(t, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner.UserID)
	if x.deliver(t, id).Command != nil {
		t.Fatal("repeat")
	}
	if _, err := x.queue.ParkExpired(t.Context()); err != nil {
		t.Fatal(err)
	}
	// RequestChange runs custody settlement before deciding on a second change.

	status := x.status(t, other, id)
	states := map[uuid.UUID]string{}
	for _, c := range status.Credentials {
		states[c.CredentialID] = c.State
	}
	if states[old] != "current" || states[r.CredentialID] != "failed" {
		t.Errorf("unsent change old=%s proposed=%s", states[old], states[r.CredentialID])
	}
	if _, err := set(other); err != nil {
		t.Fatalf("second change after unsent closure: %v", err)
	}
}
