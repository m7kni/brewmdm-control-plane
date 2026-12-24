package schema_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-protocol/go/accountdriven"
)

// TestBacklogFoundationMigration walks migration 253 (fragment
// 000000001675). Each probe is refused or absent on the predecessor and holds
// after the step, and the upgraded catalog equals a fresh install.
// Account-driven enrolment's rights fences (#361) are exercised in
// internal/mdm/checkin; this test pins its lifetimes to the limits file.
func TestBacklogFoundationMigration(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("CREATE TABLE device_attachments"))
	})
	if index < 1 {
		t.Fatal("missing backlog foundation migration after an immutable predecessor")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	app, admin := h.ApplicationPool(), h.AdminPool()
	actor := uuid.New()
	mustExec(ctx, t, admin, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	timers := seedRevealTimers(ctx, t, admin)
	material, choice := uuid.New(), uuid.New()
	mustExec(ctx, t, admin, `INSERT INTO mdm_beta_publication_material(id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,'fixture-server',$2,'macOS','fixture-period',1,1,$3,decode('01','hex'),$4)`, material, uuid.New(), bytes.Repeat([]byte{1}, 12), bytes.Repeat([]byte{2}, 16))
	mustExec(ctx, t, admin, `INSERT INTO mdm_beta_publication_choices(id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period) VALUES($1,'fixture-server',$2,'FIXTURESERIAL1','fixture-profile','macOS','fixture-period')`, choice, uuid.New())

	// Predecessor: every probe is refused or absent.
	for _, probe := range privilegeProbes {
		if got := privilege(ctx, t, app, probe.query); got {
			t.Errorf("predecessor %s = true, want false", probe.name)
		}
	}
	for _, event := range auditProbes(actor) {
		wantCode(t, "predecessor "+event.name, insertAudit(ctx, app, event), "23514")
	}
	mustExec(ctx, t, app, `UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp() WHERE id=$1`, material)
	mustExec(ctx, t, app, `UPDATE mdm_beta_publication_material SET withdrawn_at=NULL WHERE id=$1`, material)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if upgraded := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(upgraded, fresh) {
		t.Fatal("upgraded catalog differs from a fresh install")
	}

	for _, probe := range privilegeProbes {
		if got := privilege(ctx, t, app, probe.query); !got {
			t.Errorf("upgraded %s = false, want true", probe.name)
		}
	}
	for _, event := range auditProbes(actor) {
		wantCode(t, "upgraded "+event.name, insertAudit(ctx, app, event), "")
		if event.bad != "" {
			bad := event
			bad.data = event.bad
			wantCode(t, "upgraded malformed "+event.name, insertAudit(ctx, app, bad), "23514")
		}
	}

	// #1721: withdrawal is write-once and a retired choice stays retired.
	mustExec(ctx, t, app, `UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp() WHERE id=$1`, material)
	_, err = app.Exec(ctx, `UPDATE mdm_beta_publication_material SET withdrawn_at=NULL WHERE id=$1`, material)
	wantCode(t, "reinstating withdrawn material", err, "23514")
	_, err = app.Exec(ctx, `UPDATE mdm_beta_publication_material SET withdrawn_at=withdrawn_at - interval '1 day' WHERE id=$1`, material)
	wantCode(t, "re-dating withdrawn material", err, "23514")
	mustExec(ctx, t, app, `UPDATE mdm_beta_publication_choices SET active=false WHERE id=$1`, choice)
	_, err = app.Exec(ctx, `UPDATE mdm_beta_publication_choices SET active=true WHERE id=$1`, choice)
	wantCode(t, "reviving a retired choice", err, "23514")
	const insertChoice = `INSERT INTO mdm_beta_publication_choices(id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period,policy_mode) VALUES($1,'fixture-server',$2,$3,$4,'macOS',$5,$6)`
	mustExec(ctx, t, app, insertChoice, uuid.New(), nil, "FIXTURESERIAL1", nil, nil, "disallow")
	mustExec(ctx, t, app, insertChoice, uuid.New(), uuid.New(), "FIXTURESERIAL2", "fixture-profile", "fixture-period", "require")
	for _, refused := range []struct {
		name, mode       string
		revision         any
		profile, seeding any
	}{
		{"an offer without a programme", "offer", uuid.New(), nil, nil},
		{"a require without a credential revision", "require", nil, "fixture-profile", "fixture-period"},
		{"a disallow naming a seeding period", "disallow", nil, nil, "fixture-period"},
		{"a disallow naming a programme profile", "disallow", nil, "fixture-profile", nil},
		{"a disallow naming a credential revision", "disallow", uuid.New(), nil, nil},
	} {
		_, err = app.Exec(ctx, insertChoice, uuid.New(), refused.revision, "FIXTURESERIAL3", refused.profile, refused.seeding, refused.mode)
		wantCode(t, refused.name, err, "23514")
	}

	// #2948: a built-in issuer holds no challenge; an external one must.
	configuration := uuid.New()
	mustExec(ctx, t, admin, `INSERT INTO mdm_service_certificate_configurations(id,slug,created_by_user_id,created_at) VALUES($1,'fixture-network',$2,clock_timestamp())`, configuration, actor)
	const insertRevision = `INSERT INTO mdm_service_certificate_revisions(configuration_id,revision,challenge_id,settings,created_by_user_id,created_at,issuer) VALUES($1,$2,NULL,'{}'::jsonb,$3,clock_timestamp(),$4)`
	mustExec(ctx, t, app, insertRevision, configuration, 1, actor, "built-in")
	_, err = app.Exec(ctx, insertRevision, configuration, 2, actor, "external")
	wantCode(t, "an external issuer without a challenge", err, "23514")

	// #2943: erasing a revoked device removes its attachments and alarms.
	device := uuid.New()
	mustExec(ctx, t, admin, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at,platform,homebrew_prefix) VALUES($1,'Attachment fixture','test','revoked',$2,clock_timestamp(),clock_timestamp(),'macos','/opt/homebrew')`, device, actor)
	mustExec(ctx, t, app, `INSERT INTO device_attachments(id,device_id,file_name,media_type,byte_size,sha256,content,uploaded_by_user_id,uploaded_at) VALUES($1,$2,'receipt.pdf','application/pdf',3,sha256('abc'),'abc'::bytea,$3,clock_timestamp())`, uuid.New(), device, actor)
	mustExec(ctx, t, app, `INSERT INTO device_purchasing_expiry_alarms(device_id,kind,ends_on,recorded_at) VALUES($1,'warranty',current_date,clock_timestamp())`, device)
	_, err = app.Exec(ctx, `INSERT INTO device_attachments(id,device_id,file_name,media_type,byte_size,sha256,content,uploaded_by_user_id,uploaded_at) VALUES($1,$2,'short.pdf','application/pdf',4,sha256('abc'),'abc'::bytea,$3,clock_timestamp())`, uuid.New(), device, actor)
	wantCode(t, "an attachment shorter than its declared size", err, "23514")
	mustExec(ctx, t, app, `SELECT erase_revoked_device($1)`, device)
	var left int
	if err := admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM device_attachments WHERE device_id=$1)+(SELECT count(*) FROM device_purchasing_expiry_alarms WHERE device_id=$1)`, device).Scan(&left); err != nil || left != 0 {
		t.Fatalf("erasure left %d attachment or alarm rows: %v", left, err)
	}

	// #361: the ceremony and token lifetimes restate the account-driven limits file.
	assertAccountDrivenLifetimes(ctx, t, admin)
	const insertCeremony = `INSERT INTO mdm_account_driven_ceremonies(state,mode,model_family,request_sha256,signer_sha256,anchor_sha256,start_sha256,expires_at) VALUES('challenged','BYOD','iPhone',sha256('request'),sha256('signer'),sha256('anchor'),sha256($1::bytea),clock_timestamp()+make_interval(secs => $2))`
	lifetime := float64(accountdriven.AccountDrivenV1CeremonyLifetimeSeconds)
	mustExec(ctx, t, app, insertCeremony, []byte("within"), lifetime)
	_, err = app.Exec(ctx, insertCeremony, []byte("beyond"), lifetime+1)
	wantCode(t, "a ceremony outliving the limits file", err, "23514")

	// #340: only the timer equal to the current key's acceptance is cleared.
	for channel, want := range timers {
		var got *time.Time
		if err := admin.QueryRow(ctx, `SELECT first_revealed_at FROM mdm_filevault_status WHERE device_channel_id=$1`, channel).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if (got == nil) != (want == nil) || (got != nil && !got.Equal(*want)) {
			t.Errorf("%s first_revealed_at = %v, want %v", channel, got, want)
		}
	}
}

// assertAccountDrivenLifetimes reads every interval literal in the ceremony
// table's checks and wants exactly the two lifetimes the limits file pins.
func assertAccountDrivenLifetimes(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='mdm_account_driven_ceremonies'::regclass AND contype='c'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	literal := regexp.MustCompile(`'(\d{2}):(\d{2}):(\d{2})'::interval`)
	found := map[uint64]bool{}
	for rows.Next() {
		var definition string
		if err := rows.Scan(&definition); err != nil {
			t.Fatal(err)
		}
		for _, match := range literal.FindAllStringSubmatch(definition, -1) {
			var seconds uint64
			for _, part := range match[1:] {
				value, _ := strconv.ParseUint(part, 10, 64)
				seconds = seconds*60 + value
			}
			found[seconds] = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[uint64]bool{accountdriven.AccountDrivenV1CeremonyLifetimeSeconds: true, accountdriven.AccountDrivenV1TokenLifetimeSeconds: true}
	if fmt.Sprint(found) != fmt.Sprint(want) {
		t.Fatalf("ceremony interval literals = %v, want the limits file's %v", found, want)
	}
}

type privilegeProbe struct{ name, query string }

var privilegeProbes = []privilegeProbe{
	{"grant bounds update (#2679)", `SELECT has_column_privilege('brewmdm_app','api_token_preauthorization_grants','placement','UPDATE')`},
	{"grant delete (#2679)", `SELECT has_table_privilege('brewmdm_app','api_token_preauthorization_grants','DELETE')`},
	{"beta choice insert (#1721)", `SELECT has_any_column_privilege('brewmdm_app','mdm_beta_publication_choices','INSERT')`},
	{"beta choice retire (#1721)", `SELECT has_column_privilege('brewmdm_app','mdm_beta_publication_choices','active','UPDATE')`},
	{"device attachments (#2943)", `SELECT to_regclass('public.device_attachments') IS NOT NULL AND has_table_privilege('brewmdm_app','device_attachments','INSERT') AND has_table_privilege('brewmdm_app','device_attachments','DELETE') AND NOT has_table_privilege('brewmdm_app','device_attachments','UPDATE')`},
	{"expiry alarms (#2943)", `SELECT to_regclass('public.device_purchasing_expiry_alarms') IS NOT NULL AND has_table_privilege('brewmdm_app','device_purchasing_expiry_alarms','INSERT')`},
	{"subscription groups (#2904)", `SELECT to_regclass('public.notification_subscription_groups') IS NOT NULL AND has_table_privilege('brewmdm_app','notification_subscription_groups','DELETE')`},
	{"install removal queue (#2897)", `SELECT EXISTS (SELECT 1 FROM information_schema.column_privileges WHERE grantee='brewmdm_app' AND table_name='mdm_apps_books_installs' AND column_name='removal_queue_id' AND privilege_type='UPDATE')`},
	{"install generation (#3338)", `SELECT EXISTS (SELECT 1 FROM information_schema.column_privileges WHERE grantee='brewmdm_app' AND table_name='mdm_apps_books_installs' AND column_name='queued_authentication_generation' AND privilege_type='UPDATE')`},
	{"assignment install mode (#2896)", `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='mdm_apps_books_group_assignments' AND column_name IN ('install_mode','remove_on_unassign','remove_on_unenroll') HAVING count(*)=3)`},
	{"catalogue scripts (#2944)", `SELECT EXISTS (SELECT 1 FROM information_schema.column_privileges WHERE grantee='brewmdm_app' AND table_name='mdm_package_catalogue_items' AND column_name='postinstall_script_id' AND privilege_type='UPDATE')`},
	{"account-driven ceremonies (#361)", `SELECT to_regclass('public.mdm_account_driven_ceremonies') IS NOT NULL AND has_table_privilege('brewmdm_app','mdm_account_driven_issuances','INSERT') AND NOT has_table_privilege('brewmdm_app','mdm_account_driven_issuances','UPDATE')`},
	{"issued rights kind (#361)", `SELECT count(*)=3 FROM information_schema.columns WHERE column_name='rights_kind' AND table_name IN ('mdm_issued_profile_rights','mdm_issued_access_rights','mdm_issued_access_rights_archive')`},
	{"compliance user message (#2922)", `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='compliance_check_policy_revisions' AND column_name='user_message')`},
	{"notification events (#2904, #2943)", `SELECT count(*)=4 FROM notification_event_catalogue WHERE event_type IN ('device.warranty.ending','device.lease.ending','catalogue.delivery-failed','catalogue.retry-exhausted')`},
}

type auditProbe struct {
	name, eventType string
	actor, subject  *uuid.UUID
	data, bad       string
}

func auditProbes(actor uuid.UUID) []auditProbe {
	subject := uuid.New()
	session := `"sessionId":"` + uuid.NewString() + `"`
	agent := `"agentCredentialId":"` + uuid.NewString() + `","agentUseId":"` + uuid.NewString() + `"`
	id := func() string { return uuid.NewString() }
	s := subject.String()
	return []auditProbe{
		{name: "grant changed", eventType: "api-token.preauthorization-grant.changed", actor: &actor, subject: &subject,
			data: `{"schemaVersion":1,"tokenId":"` + s + `","change":"withdrawn",` + session + "}",
			bad:  `{"schemaVersion":1,"tokenId":"` + s + `","change":"withdrawn",` + agent + "}"},
		{name: "beta choice", eventType: "mdm.beta-programme.choice-set", actor: &actor, subject: &subject,
			data: `{"schemaVersion":1,"choiceId":"` + s + `","policyMode":"require",` + agent + "}",
			bad:  `{"schemaVersion":1,"choiceId":"` + s + `","policyMode":"require","serialNumber":"FIXTURESERIAL1",` + session + "}"},
		{name: "device licences", eventType: "mdm.apps-books.device-licences-set", actor: &actor, subject: &subject,
			data: `{"schemaVersion":1,"unitId":"` + s + `","adamId":"123456","pricingParam":"STDQ","enabled":true,` + session + "}",
			bad:  `{"schemaVersion":1,"unitId":"` + s + `","adamId":"123456","pricingParam":"STDQ","enabled":"yes",` + session + "}"},
		{name: "removal queued", eventType: "mdm.apps-books.removal-queued", subject: &subject,
			data: `{"schemaVersion":1,"installId":"` + id() + `","commandUuid":"` + id() + `","adamId":"123456","reason":"unassigned"}`,
			bad:  `{"schemaVersion":1,"installId":"` + id() + `","commandUuid":"` + id() + `","adamId":"123456","reason":"unenrolled"}`},
		{name: "attachment added", eventType: "device.attachment.added", actor: &actor, subject: &subject,
			data: `{"schemaVersion":1,"attachmentId":"` + id() + `","byteSize":2048,"sha256":"` + string(bytes.Repeat([]byte("ab"), 32)) + `",` + session + "}",
			bad:  `{"schemaVersion":1,"attachmentId":"` + id() + `","byteSize":2048,"sha256":"` + string(bytes.Repeat([]byte("ab"), 32)) + `","fileName":"receipt.pdf",` + session + "}"},
		{name: "attachment removed", eventType: "device.attachment.removed", actor: &actor, subject: &subject,
			data: `{"schemaVersion":1,"attachmentId":"` + id() + `","byteSize":1,"sha256":"` + string(bytes.Repeat([]byte("0f"), 32)) + `",` + agent + "}"},
		{name: "issuer retired", eventType: "mdm.service-ca.issuing-retired", actor: &actor, subject: &subject,
			data: `{"schemaVersion":1,"issuerId":"` + s + `"}`,
			bad:  `{"schemaVersion":1,"issuerId":"` + id() + `"}`},
		{name: "certificate issued", eventType: "mdm.service-ca.certificate-issued", subject: &subject,
			data: `{"schemaVersion":1,"issuerId":"` + id() + `","serial":"0a1b2c","configurationId":"` + id() + `","revision":1,"generation":2,"protocol":"scep"}`,
			bad:  `{"schemaVersion":1,"issuerId":"` + id() + `","serial":"A1B","configurationId":"` + id() + `","revision":1,"generation":2,"protocol":"scep"}`},
		{name: "certificate revoked", eventType: "mdm.service-ca.certificate-revoked", subject: &subject,
			data: `{"schemaVersion":1,"issuerId":"` + id() + `","serial":"0a","reason":"cessation-of-operation"}`,
			bad:  `{"schemaVersion":1,"issuerId":"` + id() + `","serial":"0a","reason":"removed"}`},
		{name: "catalogue scripts", eventType: "mdm.package-catalogue.scripts-changed", actor: &actor, subject: &subject,
			data: `{"schemaVersion":1,"itemId":"` + s + `","preinstallScriptId":null,"postinstallScriptId":"` + id() + `","uninstallScriptId":null,` + session + "}",
			bad:  `{"schemaVersion":1,"itemId":"` + s + `","postinstallScriptId":"` + id() + `",` + session + "}"},
	}
}

func insertAudit(ctx context.Context, pool *pgxpool.Pool, probe auditProbe) error {
	_, err := pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`,
		probe.eventType, probe.actor, probe.subject, probe.data)
	return err
}

func privilege(ctx context.Context, t *testing.T, pool *pgxpool.Pool, query string) bool {
	t.Helper()
	var got bool
	if err := pool.QueryRow(ctx, query).Scan(&got); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return got
}

func mustExec(ctx context.Context, t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func wantCode(t *testing.T, name string, err error, code string) {
	t.Helper()
	var pgErr *pgconn.PgError
	switch {
	case code == "" && err != nil:
		t.Errorf("%s = %v, want success", name, err)
	case code != "" && (!errors.As(err, &pgErr) || pgErr.Code != code):
		t.Errorf("%s = %v, want SQLSTATE %s", name, err, code)
	}
}

// seedRevealTimers writes two FileVault status rows whose timers migration 250
// could have started: one equal to its current key's acceptance (no reveal
// since that key became current) and one later (a reveal). It returns the
// timer each row must hold after migration 253.
func seedRevealTimers(ctx context.Context, t *testing.T, pool *pgxpool.Pool) map[string]*time.Time {
	t.Helper()
	escrowKey := uuid.New()
	mustExec(ctx, t, pool, `INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',decode('01','hex'),decode(repeat('02',32),'hex'),1,1,decode(repeat('03',12),'hex'),decode('04','hex'),decode(repeat('05',16),'hex'))`, escrowKey)
	accepted := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	revealed := accepted.Add(time.Hour)
	want := map[string]*time.Time{}
	for channel, timer := range map[string]time.Time{"timer-unrevealed": accepted, "timer-revealed": revealed} {
		enrolment, command, escrow := uuid.New(), uuid.New(), uuid.New()
		mustExec(ctx, t, pool, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES($1,'macos','Mac',gen_random_uuid())`, channel)
		mustExec(ctx, t, pool, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, enrolment, channel)
		mustExec(ctx, t, pool, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo','issued',clock_timestamp()+interval '1 hour')`, command, command.String())
		mustExec(ctx, t, pool, `INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state,accepted_at) VALUES($1,$2,$3,2,'security_info',$4,$5,decode(repeat('06',32),'hex'),1,1,decode(repeat('07',12),'hex'),decode('08','hex'),decode(repeat('09',16),'hex'),'current',$6)`, escrow, channel, enrolment, command, escrowKey, accepted)
		mustExec(ctx, t, pool, `INSERT INTO mdm_filevault_status(device_channel_id,enrolment_id,state,current_escrow_id,revealed_since_rotation,first_revealed_at,updated_at) VALUES($1,$2,'escrowed_verified',$3,true,$4,$4)`, channel, enrolment, escrow, timer)
		if timer.Equal(accepted) {
			want[channel] = nil
		} else {
			kept := timer
			want[channel] = &kept
		}
	}
	return want
}
