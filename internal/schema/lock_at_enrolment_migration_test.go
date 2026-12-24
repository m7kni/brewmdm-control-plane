package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	lockAtEnrolmentStep        = "290"
	lockAtEnrolmentPredecessor = "f5d41f162c32716a92c651e4f6c336b0fc914c30c1228aa6884f5f04f30ada8a"
)

// Lock at enrolment (#4378) gives a server code a second authority, the setting.
// A code confirmed before the upgrade keeps the Owner it names.
func TestLockAtEnrolmentMigration(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == lockAtEnrolmentStep })
	if index < 1 || current.Steps[index].FromDigest != lockAtEnrolmentPredecessor {
		t.Fatalf("missing lock at enrolment transition %s", lockAtEnrolmentStep)
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))

	// Only custody is under test, so the device and ADE rows it names are left out.
	const columns = `INSERT INTO mdm_activation_lock_server_codes
 (id,device_channel_id,enrolment_id,authentication_generation,product_family,ade_server_id,ade_credential_version,serial_number,
  org_device_id,listing_generation,linkage_generation,dek_generation,aad_version,nonce,ciphertext,tag,sealed_at`
	const values = `) SELECT $1::uuid,'channel-'||($1::uuid)::text,gen_random_uuid(),gen_random_uuid(),'iPhone','inert-ade',gen_random_uuid(),'inert-serial',
  'inert-org-device',1,1,1,1,decode(repeat('00',12),'hex'),'\x01',decode(repeat('00',16),'hex'),clock_timestamp()`
	const owner, ownerValues = `,owner_user_id,owner_session_id,owner_authority_sha256`, `,gen_random_uuid(),gen_random_uuid(),sha256('fixture authority')`
	insert := func(id uuid.UUID, extraColumns, extraValues string) error {
		return pgx.BeginFunc(ctx, h.AdminPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, columns+extraColumns+values+extraValues, id)
			return err
		})
	}
	existing := uuid.New()
	wantCode(t, "seed an Owner's code", insert(existing, owner, ownerValues), "")
	var before string
	if err := h.AdminPool().QueryRow(ctx, `SELECT row_to_json(k)::text FROM mdm_activation_lock_server_codes k WHERE id=$1`, existing).Scan(&before); err != nil {
		t.Fatal(err)
	}

	// Nothing stored says which devices waiting by their last report were released.
	waiting := uuid.New()
	if err := pgx.BeginFunc(ctx, h.AdminPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO mdm_setup_assistant_states(enrolment_id,awaiting_configuration,observed_at,hold_started_at,hold_authentication_generation)
 VALUES($1,true,now(),now(),gen_random_uuid())`, waiting)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	var kept bool
	if err := h.AdminPool().QueryRow(ctx, `SELECT authority_kind='confirmed' AND setting_revision IS NULL AND to_jsonb(k)-ARRAY['authority_kind','setting_revision']=$2::jsonb
 FROM mdm_activation_lock_server_codes k WHERE id=$1`, existing, before).Scan(&kept); err != nil || !kept {
		t.Fatalf("the upgrade changed an Owner's code: kept=%v err=%v", kept, err)
	}

	if err := h.AdminPool().QueryRow(ctx, `SELECT activation_lock_closed_generation=hold_authentication_generation AND activation_lock_unavailable_generation IS NULL
 FROM mdm_setup_assistant_states WHERE enrolment_id=$1`, waiting).Scan(&kept); err != nil || !kept {
		t.Fatalf("the upgrade left an existing hold open to the setting: closed=%v err=%v", kept, err)
	}

	const constraint = "mdm_activation_lock_server_codes_authority_check"
	const setting = `,authority_kind,setting_revision`
	wantCode(t, "setting code", insert(uuid.New(), setting, `,'setting',3`), "")
	for name, row := range map[string][2]string{
		"no authority":              {"", ""},
		"setting with no revision":  {`,authority_kind`, `,'setting'`},
		"setting with revision 0":   {setting, `,'setting',0`},
		"setting naming an Owner":   {setting + owner, `,'setting',3` + ownerValues},
		"confirmed with a revision": {setting + owner, `,'confirmed',3` + ownerValues},
		"Owner without a session":   {`,owner_user_id,owner_authority_sha256`, `,gen_random_uuid(),sha256('fixture authority')`},
		"an authority that is none": {setting, `,'other',3`},
	} {
		requireReaderSetError(t, name, insert(uuid.New(), row[0], row[1]), "23514", constraint, "")
	}

	// The application may add the setting's audit facts only in their own shape.
	app, person := h.ApplicationPool(), uuid.New()
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, person)
	admitted := func(actor any, extra string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES('mdm.activation-lock.server-code-admitted',$1,gen_random_uuid(),clock_timestamp(),jsonb_build_object('schemaVersion',1,'serverCodeId',gen_random_uuid(),
 'confirmationId',gen_random_uuid(),'previousConfirmationId',NULL,'adeCredentialVersion',gen_random_uuid(),'lostMessageIncluded',false)||$2::jsonb)`, actor, extra)
		return err
	}
	session := `"sessionId":"` + uuid.NewString() + `"`
	wantCode(t, "audit the setting", admitted(nil, `{"settingRevision":3}`), "")
	wantCode(t, "audit a person", admitted(person, `{`+session+`}`), "")
	for name, bad := range map[string]error{
		"the setting with an actor":   admitted(person, `{"settingRevision":3}`),
		"the setting with a session":  admitted(nil, `{"settingRevision":3,`+session+`}`),
		"the setting retrying":        admitted(nil, `{"settingRevision":3,"previousConfirmationId":"`+uuid.NewString()+`"}`),
		"a revision that is text":     admitted(nil, `{"settingRevision":"3"}`),
		"a revision of 0":             admitted(nil, `{"settingRevision":0}`),
		"a session without its actor": admitted(nil, `{`+session+`}`),
	} {
		requireReaderSetError(t, "audit "+name, bad, "23514", "audit_events_mdm_activation_lock_server_code_check", "")
	}
}
