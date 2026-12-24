package schema_test

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestProfileAssetMediaMigration281(t *testing.T) {
	const predecessor = "7a19ea6e46b13aceb6c8ff078845f7ed3b81153bc652228d5d7f42cf5e9a80da"
	const origin = "https://profiles.example.test"
	const issuedMedia = "application/x-apple-aspen-config"
	const xmlMedia = "application/xml"
	const body = "<plist version=\"1.0\"><dict/></plist>\n"
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "281" })
	if index < 1 || current.Steps[index-1].ID != "280" || current.Steps[index].FromDigest != predecessor {
		t.Fatal("missing profile asset media transition from 280 to 281")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	migration, asset, app := h.MigrationPool(), h.AssetPool(), h.ApplicationPool()
	enrolment, profile, config, revision, assignment, action, data := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	cert := []byte("fixture-profile-media-certificate")
	mustExec(ctx, t, migration, `INSERT INTO mdm_devices(device_channel_id,authentication_generation,operating_system,os_version) VALUES('profile-media',gen_random_uuid(),'macOS','27.0');
 INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,'profile-media','profile-media','device',true,'topic','magic','aa',1);
 INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES(sha256($8::bytea),$8,now()+interval '1 hour','profile-media');
 INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('profile-media',sha256($8::bytea));
 INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test');
 INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($2,'com.example.profile',gen_random_uuid(),$9::bytea,sha256($9::bytea),ARRAY['com.example.payload'],'raw_upload');
 INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES
 ($3,'configuration','com.apple.configuration.legacy','com.brewmdm.profile.fixture','profile_route'),
 ($7,'asset','com.apple.asset.data','com.brewmdm.profile.fixture.asset','profile_route');
 INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($4,$3,'{"ProfileAssetReference":"com.brewmdm.profile.fixture.asset"}');
 UPDATE mdm_declarations SET current_revision_id=$4 WHERE id=$3;
 INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id) VALUES($5,$1,'com.example.profile',$2,true,'declarative','declarative_eligible',sha256('route'),1,'declarative_apply_pending',$3);
 INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$3,$1),(gen_random_uuid(),$7,$1);
 INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state) SELECT $6,$5,1,'declarative_apply',$2,$3,server_token,'pending' FROM mdm_declaration_revisions WHERE id=$4`, pgx.QueryExecModeSimpleProtocol, enrolment, profile, config, revision, assignment, action, data, cert, []byte(body))
	// Revisions are inserted, never edited, even for the negative controls.
	selectAsset := func(contentType string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		mustExec(ctx, t, migration, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)
 SELECT $1,$2,jsonb_build_object('Authentication',jsonb_build_object('Type','MDM'),'Reference',jsonb_build_object(
 'ContentType',$3::text,'DataURL',$4::text || '/mdm/v1/profiles/' || id::text,'Hash-SHA-256',encode(raw_sha256,'hex'),'Size',octet_length(raw_profile)))
 FROM mdm_profiles WHERE id=$5;
 UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2;
 UPDATE mdm_profile_route_actions SET asset_server_token=(SELECT server_token FROM mdm_declaration_revisions WHERE id=$1) WHERE id=$6`, pgx.QueryExecModeSimpleProtocol, id, data, contentType, origin, profile, action)
		return id
	}
	issued := selectAsset(issuedMedia)
	const recordSQL = `SELECT public.mdm_record_profile_fetch($1,$2,$3,$4,sha256($5::bytea))`
	record := func(want bool, der []byte, apply uuid.UUID, served string) {
		t.Helper()
		var ok bool
		if err := asset.QueryRow(ctx, recordSQL, der, profile, origin, apply, []byte(served)).Scan(&ok); err != nil || ok != want {
			t.Fatalf("receipt = %v, want %v: %v", ok, want, err)
		}
	}
	type issuedState struct {
		media, token, storedBytes string
		fetchedAt                 time.Time
	}
	snapshot := func() issuedState {
		t.Helper()
		var out issuedState
		if err := app.QueryRow(ctx, `SELECT r.payload#>>'{Reference,ContentType}',r.server_token,convert_from(p.raw_profile,'UTF8'),receipt.fetched_at
 FROM mdm_declaration_revisions r JOIN mdm_profile_fetch_receipts receipt ON receipt.action_id=$2
 JOIN mdm_profiles p ON p.id=receipt.profile_id WHERE r.id=$1`, issued, action).Scan(&out.media, &out.token, &out.storedBytes, &out.fetchedAt); err != nil {
			t.Fatal(err)
		}
		return out
	}
	record(true, cert, action, body)
	before := snapshot()
	if before.media != issuedMedia || before.storedBytes != body || before.token == "" {
		t.Fatal("issued fixture is not an as-issued reference with the original bytes")
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	record(true, cert, action, body)
	if after := snapshot(); after.media != before.media || after.token != before.token || after.storedBytes != before.storedBytes || !after.fetchedAt.Equal(before.fetchedAt) {
		t.Fatal("upgrade or repeat fetch changed issued media, token, bytes or receipt")
	}

	selectAsset("text/xml") // Apple lists alternatives; only the type the publisher emits is admitted here.
	record(false, cert, action, body)
	selectAsset(xmlMedia)
	record(false, []byte("other certificate"), action, body)
	record(false, cert, uuid.New(), body)
	record(false, cert, action, "different bytes")
	_, err := app.Exec(ctx, recordSQL, cert, profile, origin, action, []byte(body))
	requireReaderSetError(t, "app receipt writer", err, "42501", "", "")
	_, err = asset.Exec(ctx, `DELETE FROM mdm_profile_fetch_receipts`)
	requireReaderSetError(t, "asset receipt deletion", err, "42501", "", "")
	record(true, cert, action, body)
}
