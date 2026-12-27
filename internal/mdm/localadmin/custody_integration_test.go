package localadmin_test

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

type harness struct {
	h       *testdb.Harness
	app     *pgxpool.Pool
	service *localadmin.Service
	queue   *mdmcommand.PostgresQueue
}

const server = "ade-server-local-admin"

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
	wrapping := sha256.Sum256([]byte("ephemeral synthetic local admin fixture wrapping"))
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
	service := localadmin.NewService(h.ApplicationPool(), manager, audit.NewPostgresAppender())
	route := mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{"AccountConfiguration": service, "SetAutoAdminPassword": service}}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool()).WithSecretMaterialiser(route)
	x := &harness{h: h, app: h.ApplicationPool(), service: service, queue: queue}
	x.exec(t, `INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES($1,'v1')`, server)
	return x
}

func (x *harness) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := x.h.MigrationPool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// seedReplica runs one fixture insert whose foreign-key provenance (ADE
// token custody, issued profile rights, bridge events) is outside this
// package's contract. CHECK constraints and unique indexes still apply.
func (x *harness) seedReplica(t *testing.T, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	tx, err := x.h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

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

func (x *harness) profile(t *testing.T, platform string, await bool) string {
	t.Helper()
	id := strings.ToUpper(strings.ReplaceAll(uuid.NewString(), "-", ""))
	definition, _ := json.Marshal(map[string]any{"profile_name": "Synthetic " + platform + " profile", "url": "https://mdm.example.invalid/mdm/v1/ade/enroll", "is_mandatory": true, "is_supervised": true, "is_mdm_removable": false, "await_device_configured": await, "skip_setup_items": []string{}})
	x.exec(t, `INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition) VALUES($1,$2,$3,15,0,$4)`, server, id, platform, definition)
	return id
}

// enrol seeds one active macOS device-channel enrolment with a current
// Authenticate generation, admitted through an active ADE bridge under the
// given profile.
func (x *harness) enrol(t *testing.T, profile, platform string) (uuid.UUID, string) {
	t.Helper()
	id := uuid.New()
	channel := "LOCAL-ADMIN-" + strings.ToUpper(id.String())
	serial := "SER" + strings.ToUpper(id.String()[:8])
	family, osName := "Mac", "macOS"
	if platform == "ios" {
		family, osName = "iPhone", "iOS"
	}
	x.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,$2,$3,$4,'15.1',$5,$6)`, channel, platform, family, osName, uuid.New(), serial)
	x.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, id, channel)
	x.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
	if profile == "" {
		return id, channel
	}
	challenge := sha256.Sum256([]byte("challenge" + id.String()))
	digest := sha256.Sum256([]byte("digest" + id.String()))
	x.seedReplica(t, `INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline)
VALUES($1,$2,'postgres:mdm-ade-token',$3,$4,$5,$6,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$7,$7,$7,'{}'::jsonb,8191,now(),now()+interval '15 minutes')`, challenge[:], server, uuid.New(), profile, serial, channel, digest[:])
	x.seedReplica(t, `INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at)
VALUES($1,$2,$3,$4,1,'active',$5,$5,$4,$6,clock_timestamp())`, challenge[:], server, serial, channel, digest[:], id)
	return id, channel
}

func name(s string) *string { return &s }

// put saves a policy from a read of its current revision.
func (x *harness) put(t *testing.T, session auth.Session, profile string, p localadmin.Policy) localadmin.ProfilePolicy {
	t.Helper()
	var revision int64
	if err := x.h.MigrationPool().QueryRow(context.Background(), `SELECT COALESCE((SELECT revision FROM mdm_ade_local_admin_policies WHERE server_id=$1 AND profile_uuid=$2),0)`, server, profile).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	saved, err := x.service.PutPolicy(context.Background(), session, localadmin.ProfileKey{ServerID: server, ProfileUUID: profile}, p, revision)
	if err != nil {
		t.Fatalf("put policy: %v", err)
	}
	if saved.Revision != revision+1 {
		t.Fatalf("saved revision %d, want %d", saved.Revision, revision+1)
	}
	return saved
}

func (x *harness) channelOf(t *testing.T, enrolment uuid.UUID) string {
	t.Helper()
	var channel string
	if err := x.h.MigrationPool().QueryRow(context.Background(), `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	return channel
}

// prepare runs the TokenUpdate's pre-transaction step for the enrolment's
// device channel; a nil hook means no creation can happen and nothing was
// sealed.
func (x *harness) prepare(t *testing.T, enrolment uuid.UUID) func(context.Context, pgx.Tx, uuid.UUID) (bool, error) {
	t.Helper()
	hook, err := x.service.PrepareAccountConfiguration(context.Background(), x.channelOf(t, enrolment))
	if err != nil {
		t.Fatal(err)
	}
	return hook
}

// runHook runs a prepared hook in its own transaction, as the TokenUpdate does.
func (x *harness) runHook(t *testing.T, enrolment uuid.UUID, hook func(context.Context, pgx.Tx, uuid.UUID) (bool, error)) bool {
	t.Helper()
	ctx := context.Background()
	tx, err := x.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queued, err := hook(ctx, tx, enrolment)
	if err != nil {
		t.Fatalf("queue account configuration: %v", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return queued
}

// queueCreation is the activating TokenUpdate's AccountConfiguration step:
// the pre-check and seal, then the hook in a transaction.
func (x *harness) queueCreation(t *testing.T, enrolment uuid.UUID) bool {
	t.Helper()
	hook := x.prepare(t, enrolment)
	if hook == nil {
		return false
	}
	return x.runHook(t, enrolment, hook)
}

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

func (x *harness) answer(t *testing.T, enrolment uuid.UUID, commandUUID, status string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": status})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = x.queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{CommandUUID: commandUUID, Status: status, Raw: raw}); err != nil {
		t.Fatal(err)
	}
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

func (x *harness) status(t *testing.T, session auth.Session, enrolment uuid.UUID) localadmin.Status {
	t.Helper()
	status, err := x.service.Status(context.Background(), session, enrolment)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	return status
}

func (x *harness) reveal(t *testing.T, session auth.Session, enrolment, credential uuid.UUID) localadmin.Reveal {
	t.Helper()
	revealed, err := x.service.Reveal(context.Background(), session, enrolment, credential, "device_recovery")
	if err != nil {
		t.Fatalf("reveal: %v", err)
	}
	return revealed
}

// hashMatches proves a delivered passwordHash is PBKDF2-SHA512 of password.
func hashMatches(t *testing.T, raw any, password string) bool {
	t.Helper()
	data, ok := raw.([]byte)
	if !ok {
		t.Fatalf("passwordHash is %T, not data", raw)
	}
	var outer map[string]map[string]any
	if err := plist.Unmarshal(data, &outer); err != nil {
		t.Fatal(err)
	}
	inner := outer["SALTED-SHA512-PBKDF2"]
	salt, _ := inner["salt"].([]byte)
	entropy, _ := inner["entropy"].([]byte)
	iterations, _ := inner["iterations"].(uint64)
	want, err := pbkdf2.Key(sha512.New, password, salt, int(min(iterations, 1<<20)), len(entropy)) //nolint:gosec // Bounded above.
	return err == nil && len(entropy) == 128 && bytes.Equal(want, entropy)
}

// durableSecretFree checks that no stored command body, result or audit event
// holds the password or any bytes of the delivered hash.
func (x *harness) durableSecretFree(t *testing.T, password string, hash []byte) {
	t.Helper()
	ctx := context.Background()
	var outer map[string]map[string]any
	if err := plist.Unmarshal(hash, &outer); err != nil {
		t.Fatal(err)
	}
	entropy, _ := outer["SALTED-SHA512-PBKDF2"]["entropy"].([]byte)
	salt, _ := outer["SALTED-SHA512-PBKDF2"]["salt"].([]byte)
	if len(entropy) != 128 || len(salt) != 32 {
		t.Fatal("delivered hash has no entropy or salt to search for")
	}
	// Raw entropy bytes, their base64 (plist <data> and JSON both use it),
	// the salt, and the password, in every durable store a command, reply,
	// sealed body, inventory fact or audit event can reach.
	// The delivered plist carries the whole hash as base64 <data>, so its own
	// base64 is searched too, from the middle: its start encodes the XML
	// prolog every plist shares, which identifies nothing.
	encodedHash := base64.StdEncoding.EncodeToString(hash)
	middle := len(encodedHash) / 2
	needles := [][]byte{[]byte(password), entropy[:32], []byte(base64.StdEncoding.EncodeToString(entropy)[:40]), salt, []byte(base64.StdEncoding.EncodeToString(salt)[:40]),
		[]byte(encodedHash[middle : middle+40])}
	for _, needle := range needles {
		var leaks int
		if err := x.h.MigrationPool().QueryRow(ctx, `SELECT
  (SELECT count(*) FROM mdm_commands WHERE position($1::bytea IN raw_payload)>0)
 +(SELECT count(*) FROM mdm_command_results WHERE position($1::bytea IN raw_payload)>0)
 +(SELECT count(*) FROM mdm_command_result_history WHERE position($1::bytea IN raw_payload)>0)
 +(SELECT count(*) FROM mdm_sealed_command_bodies WHERE position($1::bytea IN ciphertext)>0)
 +(SELECT count(*) FROM mdm_inventory_facts WHERE position($1::bytea IN convert_to(value::text,'UTF8'))>0)
 +(SELECT count(*) FROM audit_events WHERE position($1::bytea IN convert_to(data::text,'UTF8'))>0)`, needle).Scan(&leaks); err != nil {
			t.Fatal(err)
		}
		if leaks != 0 {
			t.Fatalf("%d durable rows carry managed administrator credential material", leaks)
		}
	}
	var placeholders int
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE request_type IN ('AccountConfiguration','SetAutoAdminPassword') AND raw_payload<>convert_to('BREWMDM-SEALED:'||request_type,'UTF8')`).Scan(&placeholders); err != nil || placeholders != 0 {
		t.Fatalf("non-placeholder managed administrator command bodies: %d %v", placeholders, err)
	}
}

func TestPolicyOffersAllFourRoleCombinationsToAdministrators(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	viewer := x.session(t, "auditor")
	mac := x.profile(t, "macos", true)
	noAwait := x.profile(t, "macos", false)
	phone := x.profile(t, "ios", true)
	ctx := context.Background()
	policy := localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30}
	if _, err := x.service.PutPolicy(ctx, viewer, localadmin.ProfileKey{ServerID: server, ProfileUUID: mac}, policy, 0); !errors.Is(err, localadmin.ErrForbidden) {
		t.Fatalf("non-Owner policy save: %v", err)
	}
	for _, profile := range []string{noAwait, phone} {
		if _, err := x.service.PutPolicy(ctx, owner, localadmin.ProfileKey{ServerID: server, ProfileUUID: profile}, policy, 0); !errors.Is(err, localadmin.ErrIneligible) {
			t.Fatalf("profile that cannot take AccountConfiguration: %v", err)
		}
	}
	if _, err := x.service.PutPolicy(ctx, owner, localadmin.ProfileKey{ServerID: server, ProfileUUID: mac}, localadmin.Policy{}, 0); !errors.Is(err, localadmin.ErrInvalid) {
		t.Fatalf("defaulted policy: %v", err)
	}
	for _, primary := range []string{localadmin.PrimaryStandard, localadmin.PrimaryAdministrator} {
		for _, hidden := range []bool{false, true} {
			want := localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", FullName: name("Fleet Admin"), Hidden: hidden, PrimaryAccount: primary}, RotationIntervalDays: 14}
			saved := x.put(t, owner, mac, want)
			if saved.Policy == nil || saved.Policy.PrimaryAccount != primary || saved.Policy.Hidden != hidden {
				t.Fatalf("saved %+v", saved.Policy)
			}
			read, err := x.service.ListPolicies(ctx, viewer)
			if err != nil {
				t.Fatal(err)
			}
			var found bool
			for _, p := range read.Profiles {
				if p.ProfileUUID == mac {
					found = p.Policy != nil && p.Policy.PrimaryAccount == primary && p.Policy.Hidden == hidden && p.AwaitDeviceConfigured
				}
				if p.ProfileUUID == phone {
					t.Fatal("an iOS profile was offered a managed administrator policy")
				}
			}
			if !found {
				t.Fatalf("policy %s/%v not read back", primary, hidden)
			}
		}
	}
	var audits int
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.local-admin.policy-saved' AND strpos(data::text,'fleetadmin')=0 AND data->>'serverId'=$1 AND data->>'profileUuid'=$2`, server, mac).Scan(&audits); err != nil || audits != 4 {
		t.Fatalf("value-free policy audits %d %v", audits, err)
	}
}

func TestAccountConfigurationCreatesTheManagedAdministratorFromSealedCustody(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	for _, tc := range []struct {
		primary string
		hidden  bool
	}{{localadmin.PrimaryStandard, true}, {localadmin.PrimaryStandard, false}, {localadmin.PrimaryAdministrator, true}, {localadmin.PrimaryAdministrator, false}} {
		profile := x.profile(t, "macos", true)
		x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", FullName: name("Fleet Admin"), Hidden: tc.hidden, PrimaryAccount: tc.primary}, RotationIntervalDays: 30})
		enrolment, _ := x.enrol(t, profile, "macos")
		if !x.queueCreation(t, enrolment) {
			t.Fatal("AccountConfiguration was not queued")
		}
		if x.queueCreation(t, enrolment) {
			t.Fatal("a second AccountConfiguration was queued for one enrolment")
		}
		reply := x.deliver(t, enrolment)
		d := decode(t, reply.Body)
		if d.Command["RequestType"] != "AccountConfiguration" {
			t.Fatalf("delivered %v", d.Command["RequestType"])
		}
		if d.Command["SetPrimarySetupAccountAsRegularUser"] != (tc.primary == localadmin.PrimaryStandard) || d.Command["SkipPrimarySetupAccountCreation"] != false {
			t.Fatalf("primary account choice: %+v", d.Command)
		}
		for _, absent := range []string{"PrimaryAccountUserName", "PrimaryAccountFullName", "ManagedLocalUserShortName"} {
			if _, ok := d.Command[absent]; ok {
				t.Fatalf("%s defaulted", absent)
			}
		}
		accounts, _ := d.Command["AutoSetupAdminAccounts"].([]any)
		if len(accounts) != 1 {
			t.Fatalf("admin accounts %v", d.Command["AutoSetupAdminAccounts"])
		}
		item, _ := accounts[0].(map[string]any)
		if item["shortName"] != "fleetadmin" || item["fullName"] != "Fleet Admin" || item["hidden"] != tc.hidden {
			t.Fatalf("admin item %+v", item)
		}
		status := x.status(t, owner, enrolment)
		if len(status.Credentials) != 1 || status.Credentials[0].State != localadmin.StatePending || status.Account == nil || status.Account.PrimaryAccount != tc.primary {
			t.Fatalf("pending status %+v", status)
		}
		revealed := x.reveal(t, owner, enrolment, status.Credentials[0].CredentialID)
		if !hashMatches(t, item["passwordHash"], revealed.Password) {
			t.Fatal("delivered hash does not match the escrowed password")
		}
		x.answer(t, enrolment, d.CommandUUID, "Acknowledged")
		status = x.status(t, owner, enrolment)
		if status.Credentials[0].State != localadmin.StateCurrent || status.CredentialID == nil || status.RotationDueAt == nil || status.RotationDue {
			t.Fatalf("acknowledged status %+v", status)
		}
		x.durableSecretFree(t, revealed.Password, item["passwordHash"].([]byte))
	}
}

func TestNoPolicyOrNonMacQueuesNothing(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	bare := x.profile(t, "macos", true)
	enrolment, _ := x.enrol(t, bare, "macos")
	if x.queueCreation(t, enrolment) {
		t.Fatal("queued without a policy")
	}
	direct, _ := x.enrol(t, "", "macos")
	if x.queueCreation(t, direct) {
		t.Fatal("queued for a non-ADE enrolment")
	}
	status := x.status(t, owner, direct)
	if status.RotationBlock == nil || *status.RotationBlock != localadmin.BlockedNoManagedAccount {
		t.Fatalf("unsupported existing-device rotation not reported: %+v", status)
	}
	if _, err := x.service.RequestRotation(context.Background(), owner, direct, "local-admin-"+uuid.NewString()); !errors.Is(err, localadmin.ErrIneligible) {
		t.Fatalf("rotation of an administrator MDM never created: %v", err)
	}
}

// created returns an enrolment whose managed administrator is current.
func (x *harness) created(t *testing.T, owner auth.Session) (uuid.UUID, uuid.UUID) {
	t.Helper()
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", Hidden: true, PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
	enrolment, _ := x.enrol(t, profile, "macos")
	if !x.queueCreation(t, enrolment) {
		t.Fatal("not queued")
	}
	d := decode(t, x.deliver(t, enrolment).Body)
	x.answer(t, enrolment, d.CommandUUID, "Acknowledged")
	status := x.status(t, owner, enrolment)
	if status.CredentialID == nil {
		t.Fatalf("no current version: %+v", status)
	}
	return enrolment, *status.CredentialID
}

const guid = "F7C60A02-E0AB-4C87-8356-E0CC11568043"

// reportAccounts stores the device's own DeviceInformation answer naming the
// managed administrator's GUID, as the inventory projection keeps it.
func (x *harness) reportAccounts(t *testing.T, enrolment uuid.UUID, short string) {
	t.Helper()
	command := uuid.New()
	x.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation','x',clock_timestamp()+interval '1 day')`, command, uuid.NewString())
	x.exec(t, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation',$3,to_jsonb($4::text),clock_timestamp()),($1,$2,'DeviceInformation',$5,to_jsonb($6::text),clock_timestamp())`,
		enrolment, command, localadmin.AutoSetupAdminAccountsFactPrefix+"0/GUID", guid, localadmin.AutoSetupAdminAccountsFactPrefix+"0/shortName", short)
}

func credentialState(status localadmin.Status, id uuid.UUID) (localadmin.Credential, bool) {
	for _, c := range status.Credentials {
		if c.CredentialID == id {
			return c, true
		}
	}
	return localadmin.Credential{}, false
}

func TestFailedRotationKeepsTheWorkingAdministratorRecoverable(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	viewer := x.session(t, "auditor")
	ctx := context.Background()
	enrolment, first := x.created(t, owner)
	if status := x.status(t, owner, enrolment); status.RotationBlock == nil || *status.RotationBlock != localadmin.BlockedAccountUnknown {
		t.Fatalf("rotation without a device-reported GUID: %+v", status.RotationBlock)
	}
	if _, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); !errors.Is(err, localadmin.ErrIneligible) {
		t.Fatalf("rotation without a GUID: %v", err)
	}
	x.reportAccounts(t, enrolment, "someoneelse")
	if _, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); !errors.Is(err, localadmin.ErrIneligible) {
		t.Fatalf("rotation by another account's GUID: %v", err)
	}
	x.exec(t, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1`, enrolment)
	x.reportAccounts(t, enrolment, "fleetadmin")
	if _, err := x.service.RequestRotation(ctx, viewer, enrolment, "local-admin-"+uuid.NewString()); !errors.Is(err, localadmin.ErrForbidden) {
		t.Fatalf("non-Owner rotation: %v", err)
	}
	key := "local-admin-" + uuid.NewString()
	receipt, err := x.service.RequestRotation(ctx, owner, enrolment, key)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := x.service.RequestRotation(ctx, owner, enrolment, key); err != nil || replay != receipt {
		t.Fatalf("idempotent replay %+v %v", replay, err)
	}
	if _, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); !errors.Is(err, localadmin.ErrConflict) {
		t.Fatalf("second open rotation: %v", err)
	}
	d := decode(t, x.deliver(t, enrolment).Body)
	if d.Command["RequestType"] != "SetAutoAdminPassword" || d.Command["GUID"] != guid {
		t.Fatalf("rotation body %+v", d.Command)
	}
	rotated := x.reveal(t, owner, enrolment, receipt.CredentialID)
	if !hashMatches(t, d.Command["passwordHash"], rotated.Password) {
		t.Fatal("rotation hash does not match the escrowed new password")
	}
	x.answer(t, enrolment, d.CommandUUID, "Error")
	status := x.status(t, owner, enrolment)
	failed, _ := credentialState(status, receipt.CredentialID)
	kept, _ := credentialState(status, first)
	if failed.State != localadmin.StateFailed || failed.Revealable || kept.State != localadmin.StateCurrent || !kept.Revealable || status.CredentialID == nil || *status.CredentialID != first {
		t.Fatalf("refused rotation lost the working administrator: %+v", status)
	}
	if _, err := x.service.Reveal(ctx, owner, enrolment, receipt.CredentialID, "device_recovery"); !errors.Is(err, localadmin.ErrConflict) {
		t.Fatalf("a refused password was revealable: %v", err)
	}
	original := x.reveal(t, owner, enrolment, first)

	// A rotation sent but never answered is uncertain: the device may hold
	// either password, so both stay revealable and a new rotation is allowed.
	second, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	secondBody := decode(t, x.deliver(t, enrolment).Body)
	secondPassword := x.reveal(t, owner, enrolment, second.CredentialID)
	if !hashMatches(t, secondBody.Command["passwordHash"], secondPassword.Password) {
		t.Fatal("second rotation hash does not match its escrowed password")
	}
	x.exec(t, `UPDATE mdm_enrolment_queue SET state='parked', parked_at=clock_timestamp(), park_reason='expired', updated_at=clock_timestamp() WHERE command_id=(SELECT command_id FROM mdm_ade_local_admin_custody WHERE id=$1)`, second.CredentialID)
	status = x.status(t, owner, enrolment)
	unanswered, _ := credentialState(status, second.CredentialID)
	kept, _ = credentialState(status, first)
	if unanswered.State != localadmin.StateUncertain || !unanswered.Revealable || kept.State != localadmin.StateUncertain || !kept.Revealable || status.CredentialID != nil || status.RotationBlock != nil {
		t.Fatalf("unanswered rotation state %+v", status)
	}
	third, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString())
	if err != nil {
		t.Fatalf("rotation after an uncertain one: %v", err)
	}
	thirdBody := decode(t, x.deliver(t, enrolment).Body)
	thirdPassword := x.reveal(t, owner, enrolment, third.CredentialID)
	if !hashMatches(t, thirdBody.Command["passwordHash"], thirdPassword.Password) {
		t.Fatal("third rotation hash does not match its escrowed password")
	}
	x.answer(t, enrolment, thirdBody.CommandUUID, "Acknowledged")
	status = x.status(t, owner, enrolment)
	now, _ := credentialState(status, third.CredentialID)
	old, _ := credentialState(status, first)
	if now.State != localadmin.StateCurrent || old.State != localadmin.StateSuperseded || !old.Revealable || *status.CredentialID != third.CredentialID {
		t.Fatalf("acknowledged rotation %+v", status)
	}
	if again := x.reveal(t, owner, enrolment, first); again.Password != original.Password || again.State != localadmin.StateSuperseded {
		t.Fatal("superseded password not kept for secure-token recovery")
	}
	// Each rotation's password is checked with its own delivered hash.
	x.durableSecretFree(t, rotated.Password, d.Command["passwordHash"].([]byte))
	x.durableSecretFree(t, secondPassword.Password, secondBody.Command["passwordHash"].([]byte))
	x.durableSecretFree(t, thirdPassword.Password, thirdBody.Command["passwordHash"].([]byte))
}

func TestRevealRequiresDeviceSecretsAndAuditsWithoutTheValue(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	operator := x.session(t, "operator")
	ctx := context.Background()
	enrolment, credential := x.created(t, owner)
	if _, err := x.service.Reveal(ctx, operator, enrolment, credential, "device_recovery"); !errors.Is(err, localadmin.ErrForbidden) {
		t.Fatalf("reveal without device-secrets.reveal: %v", err)
	}
	if _, err := x.service.Reveal(ctx, owner, enrolment, credential, "because"); !errors.Is(err, localadmin.ErrInvalid) {
		t.Fatalf("free-text reason: %v", err)
	}
	other, _ := x.enrol(t, "", "macos")
	if _, err := x.service.Reveal(ctx, owner, other, credential, "device_recovery"); !errors.Is(err, localadmin.ErrNotFound) {
		t.Fatalf("reveal through another enrolment: %v", err)
	}
	var before int
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.local-admin.password-revealed'`).Scan(&before); err != nil || before != 0 {
		t.Fatalf("refused reveals audited: %d %v", before, err)
	}
	revealed := x.reveal(t, owner, enrolment, credential)
	if revealed.ShortName != "fleetadmin" || revealed.State != localadmin.StateCurrent || !revealed.GenerationCurrent {
		t.Fatalf("reveal %+v", revealed)
	}
	var raw []byte
	var actor, subject uuid.UUID
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT data, actor_user_id, subject_id FROM audit_events WHERE event_type='mdm.local-admin.password-revealed'`).Scan(&raw, &actor, &subject); err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	if len(data) != 6 || data["credentialId"] != credential.String() || data["reasonCode"] != "device_recovery" || data["stepUp"] != "fresh-native-owner" || actor.String() != owner.UserID || subject != enrolment {
		t.Fatalf("reveal audit %s", raw)
	}
	if strings.Contains(string(raw), revealed.Password) {
		t.Fatal("audit carries the password")
	}
	// The audit constraint refuses a value-bearing event outright.
	_, err := x.h.MigrationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.local-admin.password-revealed',$1,$2,clock_timestamp(),$3)`,
		actor, enrolment, `{"schemaVersion":1,"credentialId":"`+credential.String()+`","credentialState":"current","generationCurrent":true,"reasonCode":"other","stepUp":"fresh-native-owner","password":"x"}`)
	if err == nil {
		t.Fatal("a reveal audit with a password field was admitted")
	}
}

func TestDeliveryParksWhenTheGenerationChanged(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryAdministrator}, RotationIntervalDays: 30})
	enrolment, channel := x.enrol(t, profile, "macos")
	if !x.queueCreation(t, enrolment) {
		t.Fatal("not queued")
	}
	x.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	if reply := x.deliver(t, enrolment); len(reply.Body) != 0 {
		t.Fatalf("a stale-generation AccountConfiguration was delivered: %s", reply.Body)
	}
	var parked string
	if err := x.h.MigrationPool().QueryRow(context.Background(), `SELECT q.park_reason FROM mdm_enrolment_queue q JOIN mdm_ade_local_admin_custody c ON c.command_id=q.command_id WHERE c.enrolment_id=$1`, enrolment).Scan(&parked); err != nil || parked != mdmcommand.SecretParkReason {
		t.Fatalf("park reason %q %v", parked, err)
	}
	status := x.status(t, owner, enrolment)
	if len(status.Credentials) != 1 || status.Credentials[0].State != localadmin.StateFailed || status.Credentials[0].Revealable {
		t.Fatalf("never-sent creation must fail closed: %+v", status)
	}
}

// The Mac's own DeviceInformation answer, received through the connect queue
// and kept by the inventory projection, is what names the account to rotate:
// before it arrives rotation reports account-guid-unknown, after it rotation
// queues SetAutoAdminPassword for exactly that GUID.
func TestDeviceInformationAutoSetupAdminAccountsUnblocksRotation(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := context.Background()
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", Hidden: true, PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
	enrolment, channel := x.enrol(t, profile, "macos")
	if !x.queueCreation(t, enrolment) {
		t.Fatal("not queued")
	}
	created := decode(t, x.deliver(t, enrolment).Body)
	x.answer(t, enrolment, created.CommandUUID, "Acknowledged")
	if status := x.status(t, owner, enrolment); status.RotationBlock == nil || *status.RotationBlock != localadmin.BlockedAccountUnknown {
		t.Fatalf("before DeviceInformation: %+v", status.RotationBlock)
	}
	commandID, commandUUID := uuid.New(), uuid.NewString()
	request, _ := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"AutoSetupAdminAccounts", "OSVersion"}}})
	x.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',$3,clock_timestamp()+interval '1 day')`, commandID, commandUUID, request)
	x.exec(t, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, commandID)
	if d := decode(t, x.deliver(t, enrolment).Body); d.CommandUUID != commandUUID {
		t.Fatalf("delivered %v", d.Command["RequestType"])
	}
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": "Acknowledged", "UDID": channel, "QueryResponses": map[string]any{
		"OSVersion":              "15.1",
		"AutoSetupAdminAccounts": []any{map[string]any{"GUID": guid, "shortName": "fleetadmin"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	reportCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err = x.queue.ReportAndNext(reportCtx, enrolment, mdmcommand.Result{CommandUUID: commandUUID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	if status := x.status(t, owner, enrolment); status.RotationBlock != nil {
		t.Fatalf("after DeviceInformation the rotation is still blocked: %s", *status.RotationBlock)
	}
	if _, err = x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	d := decode(t, x.deliver(t, enrolment).Body)
	if d.Command["RequestType"] != "SetAutoAdminPassword" || d.Command["GUID"] != guid {
		t.Fatalf("rotation body %+v", d.Command["RequestType"])
	}
}

// A wiped Mac that runs Setup Assistant again keeps its enrolment id but gets
// a new MDM Authenticate generation (Authenticate also clears its queue). It
// gets a new AccountConfiguration, and status and rotation describe the new
// generation's managed administrator, never the earlier one.
func TestReEnrolledADEMacGetsANewAccountConfigurationPerGeneration(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := context.Background()
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", Hidden: true, PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
	enrolment, channel := x.enrol(t, profile, "macos")
	if !x.queueCreation(t, enrolment) {
		t.Fatal("first creation not queued")
	}
	first := decode(t, x.deliver(t, enrolment).Body)
	x.answer(t, enrolment, first.CommandUUID, "Acknowledged")
	x.reportAccounts(t, enrolment, "fleetadmin")
	if status := x.status(t, owner, enrolment); status.RotationBlock != nil {
		t.Fatalf("first generation rotation blocked: %s", *status.RotationBlock)
	}
	// The wipe and second Setup Assistant run: a new Authenticate generation
	// on the same enrolment, which clears the queue.
	x.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	x.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment)
	// Until the Mac reports the account again in its new generation, the
	// earlier one is not relied on.
	status := x.status(t, owner, enrolment)
	if status.CredentialID != nil || status.RotationBlock == nil || *status.RotationBlock != localadmin.BlockedAccountUnknown {
		t.Fatalf("an earlier generation's account was relied on: %+v", status)
	}
	if _, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); !errors.Is(err, localadmin.ErrIneligible) {
		t.Fatalf("rotation of an earlier generation's account: %v", err)
	}
	if !x.queueCreation(t, enrolment) {
		t.Fatal("the re-enrolled Mac got no AccountConfiguration")
	}
	if x.queueCreation(t, enrolment) {
		t.Fatal("a second AccountConfiguration was queued in one generation")
	}
	second := decode(t, x.deliver(t, enrolment).Body)
	if second.Command["RequestType"] != "AccountConfiguration" {
		t.Fatalf("delivered %v", second.Command["RequestType"])
	}
	x.answer(t, enrolment, second.CommandUUID, "Acknowledged")
	status = x.status(t, owner, enrolment)
	if status.Account == nil || status.CredentialID == nil || status.RotationBlock == nil || *status.RotationBlock != localadmin.BlockedAccountUnknown {
		t.Fatalf("new generation status: %+v", status)
	}
	x.exec(t, `DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1`, enrolment)
	x.reportAccounts(t, enrolment, "fleetadmin")
	if _, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); err != nil {
		t.Fatalf("rotation in the new generation: %v", err)
	}
}

// A generation change and a new live version that commit between the device
// facts read and the versions read must not make the live version look
// failed: the versions are judged against the generation and enrolment in
// their own snapshot.
func TestALiveVersionIsJudgedAgainstItsOwnSnapshot(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
	enrolment, channel := x.enrol(t, profile, "macos")
	states, err := localadmin.StatesAcrossACommit(context.Background(), x.app, channel, func() {
		x.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
		if !x.queueCreation(t, enrolment) {
			t.Fatal("not queued")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != 1 || states[0] != localadmin.StatePending {
		t.Fatalf("a live version committed between reads reads as %v", states)
	}
}

// A Mac that re-enrols without a wipe keeps the managed administrator MDM
// created earlier: it gets no new AccountConfiguration (Setup Assistant does
// not run), and once its new generation's DeviceInformation names the account
// again, rotation targets it.
func TestReEnrolmentWithoutWipeKeepsRotatingTheEarlierAccount(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := context.Background()
	enrolment, _ := x.created(t, owner)
	var channel string
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	x.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	x.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment)
	if status := x.status(t, owner, enrolment); status.Account == nil || status.RotationBlock == nil || *status.RotationBlock != localadmin.BlockedAccountUnknown {
		t.Fatalf("re-enrolled Mac before it reports its accounts: %+v", status)
	}
	x.reportAccounts(t, enrolment, "fleetadmin")
	if status := x.status(t, owner, enrolment); status.RotationBlock != nil {
		t.Fatalf("re-enrolment without a wipe blocks rotation: %s", *status.RotationBlock)
	}
	if _, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); err != nil {
		t.Fatalf("rotation after re-enrolment without a wipe: %v", err)
	}
	d := decode(t, x.deliver(t, enrolment).Body)
	if d.Command["RequestType"] != "SetAutoAdminPassword" || d.Command["GUID"] != guid {
		t.Fatalf("rotation body %+v", d.Command["RequestType"])
	}
}

func TestADEPrimaryAccountWithAndWithoutManagedAdministrator(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	user, identity := uuid.New(), uuid.New()
	x.exec(t, `INSERT INTO users(id,state,display_name,display_name_source,display_name_updated_at) VALUES($1,'active','Example User','scim',clock_timestamp())`, user)
	x.exec(t, `INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,'person',$2 FROM oidc_connections`, identity, user)
	for _, managed := range []bool{false, true} {
		profile := x.profile(t, "macos", true)
		if managed {
			x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
		}
		enrolment, _ := x.enrol(t, profile, "macos")
		x.exec(t, `INSERT INTO mdm_ade_sign_in_policies(server_id,profile_uuid,prefill_primary_account,lock_primary_account,revision,updated_by,updated_at) VALUES($1,$2,true,false,1,$3,now())`, server, profile, owner.UserID)
		x.exec(t, `INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,state,user_id,oidc_identity_id,authority_digest,challenge_sha256,started_at,expires_at,authenticated_at,issued_at)
 SELECT gen_random_uuid(),server_id,serial_number,claimed_udid,intended_profile_uuid,machineinfo_sha256,'issued',$1,$2,sha256('proof'),challenge_sha256,now(),now()+interval '5 minutes',now(),now() FROM mdm_ade_profile_provenance WHERE intended_profile_uuid=$3`, user, identity, profile)
		if !x.queueCreation(t, enrolment) || x.queueCreation(t, enrolment) {
			t.Fatal("expected exactly one AccountConfiguration")
		}
		d := decode(t, x.deliver(t, enrolment).Body)
		_, admin := d.Command["AutoSetupAdminAccounts"]
		if admin != managed || d.Command["PrimaryAccountFullName"] != "Example User" || d.Command["DontAutoPopulatePrimaryAccountInfo"] != false {
			t.Fatal("wrong combined account command")
		}
		x.answer(t, enrolment, d.CommandUUID, "Acknowledged")
		var state string
		if err := x.app.QueryRow(t.Context(), `SELECT state FROM mdm_ade_primary_account_prefills WHERE enrolment_id=$1`, enrolment).Scan(&state); err != nil || state != "acknowledged" {
			t.Fatal("pre-fill was not acknowledged")
		}
	}
}

func TestClosedAdminChangeWaitsForDevice(t *testing.T) {
	for _, expiry := range []bool{false, true} {
		x := newHarness(t)
		owner, other := x.session(t, "owner"), x.session(t, "owner")
		id, old := x.created(t, owner)
		x.reportAccounts(t, id, "fleetadmin")
		rotate := func(who auth.Session) (localadmin.Receipt, error) {
			return x.service.RequestRotation(t.Context(), who, id, "local-admin-"+uuid.NewString())
		}
		r, err := rotate(owner)
		if err != nil {
			t.Fatal(err)
		}
		if x.deliver(t, id).Command == nil {
			t.Fatal("no rotation")
		}
		x.exec(t, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner.UserID)
		if x.deliver(t, id).Command != nil {
			t.Fatal("repeat")
		}
		if _, err := x.service.SweepRotations(t.Context(), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if _, err := rotate(other); err == nil {
			t.Fatal("second rotation accepted")
		}
		status := x.status(t, other, id)
		if status.CredentialID != nil || len(status.Credentials) != 2 || status.Credentials[0].State != localadmin.StateUncertain || status.Credentials[1].State != localadmin.StateUncertain {
			t.Error("both possible passwords must be uncertain")
		}
		revealed := x.reveal(t, other, id, old)
		if revealed.State != "uncertain" {
			t.Errorf("reveal state = %s", revealed.State)
		}
		var auditState string
		if err := x.h.MigrationPool().QueryRow(t.Context(), `SELECT data->>'credentialState' FROM audit_events WHERE event_type='mdm.local-admin.password-revealed' AND actor_user_id=$1 ORDER BY occurred_at DESC LIMIT 1`, other.UserID).Scan(&auditState); err != nil || auditState != "uncertain" {
			t.Errorf("audit state = %s: %v", auditState, err)
		}
		if expiry {
			x.exec(t, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, r.CommandUUID.String())
			if c, ok := credentialState(x.status(t, other, id), r.CredentialID); !ok || c.State != localadmin.StateUncertain {
				t.Fatalf("expired: %s", c.State)
			}
			continue
		}
		x.answer(t, id, r.CommandUUID.String(), "Acknowledged")
		if c, ok := credentialState(x.status(t, other, id), r.CredentialID); !ok || c.State != localadmin.StateCurrent {
			t.Fatalf("late: %s", c.State)
		}
	}
}

func TestClosedUnsentAdminChangeSettles(t *testing.T) {
	x := newHarness(t)
	owner, other := x.session(t, "owner"), x.session(t, "owner")
	id, old := x.created(t, owner)
	x.reportAccounts(t, id, "fleetadmin")
	rotate := func(who auth.Session) (localadmin.Receipt, error) {
		return x.service.RequestRotation(t.Context(), who, id, "local-admin-"+uuid.NewString())
	}
	r, err := rotate(owner)
	if err != nil {
		t.Fatal(err)
	}
	x.exec(t, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner.UserID)
	if x.deliver(t, id).Command != nil {
		t.Fatal("repeat")
	}
	if _, err := x.service.SweepRotations(t.Context(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	status := x.status(t, other, id)
	states := map[uuid.UUID]string{}
	for _, c := range status.Credentials {
		states[c.CredentialID] = c.State
	}
	if states[old] != "current" || states[r.CredentialID] != "failed" {
		t.Errorf("unsent change old=%s proposed=%s", states[old], states[r.CredentialID])
	}
	if _, err := rotate(other); err != nil {
		t.Fatalf("second change after unsent closure: %v", err)
	}
}

func TestExpiredUnacknowledgedRotationMarksPriorPasswordUncertain(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := t.Context()
	enrolment, first := x.created(t, owner)
	x.reportAccounts(t, enrolment, "fleetadmin")
	original := x.reveal(t, owner, enrolment, first)
	if original.State != localadmin.StateCurrent {
		t.Fatalf("initial reveal state = %s, want %s", original.State, localadmin.StateCurrent)
	}

	// Control: an expired rotation that was never delivered failed before
	// reaching the Mac, so the prior password stays confirmed current.
	unsent, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	x.exec(t, `UPDATE mdm_commands SET created_at=statement_timestamp()-interval '2 hours', expires_at=statement_timestamp()-interval '1 hour'
WHERE id=(SELECT command_id FROM mdm_ade_local_admin_custody WHERE id=$1)`, unsent.CredentialID)
	if _, err := x.queue.ParkExpired(ctx); err != nil {
		t.Fatal(err)
	}
	status := x.status(t, owner, enrolment)
	prior, _ := credentialState(status, first)
	neverSent, _ := credentialState(status, unsent.CredentialID)
	if status.CredentialID == nil || *status.CredentialID != first || prior.State != localadmin.StateCurrent || neverSent.State != localadmin.StateFailed {
		t.Fatalf("unsent expired rotation changed current password: current=%v prior=%s unsent=%s", status.CredentialID, prior.State, neverSent.State)
	}

	// An ordinary sent rotation that expires without a reply leaves both
	// passwords uncertain, clears currentCredentialId and audits reveals of
	// the prior password as uncertain.
	second, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if x.deliver(t, enrolment).Command == nil {
		t.Fatal("expected rotation command delivery")
	}
	x.exec(t, `UPDATE mdm_commands SET created_at=statement_timestamp()-interval '2 hours', expires_at=statement_timestamp()-interval '1 hour'
WHERE id=(SELECT command_id FROM mdm_ade_local_admin_custody WHERE id=$1)`, second.CredentialID)
	if _, err := x.queue.ParkExpired(ctx); err != nil {
		t.Fatal(err)
	}
	countUncertainReveals := func() int {
		t.Helper()
		var n int
		if err := x.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.local-admin.password-revealed' AND subject_id=$1 AND data->>'credentialId'=$2 AND data->>'credentialState'=$3`, enrolment, first.String(), localadmin.StateUncertain).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	checkUncertain := func(label string) {
		t.Helper()
		st := x.status(t, owner, enrolment)
		gotPrior, okPrior := credentialState(st, first)
		gotExpired, okExpired := credentialState(st, second.CredentialID)
		if !okPrior || !okExpired || st.CredentialID != nil || gotPrior.State != localadmin.StateUncertain || !gotPrior.Revealable || gotExpired.State != localadmin.StateUncertain || !gotExpired.Revealable {
			t.Fatalf("%s: status current=%v prior=%s(revealable=%v) expired=%s(revealable=%v), want current=<nil> and both uncertain",
				label, st.CredentialID, gotPrior.State, gotPrior.Revealable, gotExpired.State, gotExpired.Revealable)
		}
		before := countUncertainReveals()
		revealed := x.reveal(t, owner, enrolment, first)
		if revealed.Password != original.Password || revealed.State != localadmin.StateUncertain || !revealed.GenerationCurrent {
			t.Fatalf("%s: prior reveal state = %s, want %s", label, revealed.State, localadmin.StateUncertain)
		}
		if after := countUncertainReveals(); after != before+1 {
			t.Fatalf("%s: uncertain reveal audits = %d, want %d", label, after, before+1)
		}
	}
	checkUncertain("before settle")

	// Queueing and failing a follow-up rotation settles the expired attempt
	// to stored state 'uncertain'; the prior password must remain uncertain
	// until a later change is acknowledged.
	if _, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	var settledState string
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT state FROM mdm_ade_local_admin_custody WHERE id=$1`, second.CredentialID).Scan(&settledState); err != nil || settledState != localadmin.StateUncertain {
		t.Fatalf("settled state = %q (%v), want %q", settledState, err, localadmin.StateUncertain)
	}
	checkUncertain("settled while next rotation pending")
	thirdDelivered := decode(t, x.deliver(t, enrolment).Body)
	x.answer(t, enrolment, thirdDelivered.CommandUUID, "Error")
	checkUncertain("settled after refused follow-up rotation")

	// A later acknowledged rotation confirms a new current password and
	// supersedes the uncertain versions.
	fourth, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	fourthDelivered := decode(t, x.deliver(t, enrolment).Body)
	x.answer(t, enrolment, fourthDelivered.CommandUUID, "Acknowledged")
	status = x.status(t, owner, enrolment)
	confirmed, okConfirmed := credentialState(status, fourth.CredentialID)
	priorAfter, _ := credentialState(status, first)
	expiredAfter, _ := credentialState(status, second.CredentialID)
	if !okConfirmed || status.CredentialID == nil || *status.CredentialID != fourth.CredentialID || confirmed.State != localadmin.StateCurrent || priorAfter.State != localadmin.StateSuperseded || expiredAfter.State != localadmin.StateSuperseded {
		t.Fatalf("after acknowledged rotation: current=%v confirmed=%s prior=%s expired=%s", status.CredentialID, confirmed.State, priorAfter.State, expiredAfter.State)
	}
}
