package profiledelivery

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const testProfileOrigin = "https://assets.example.test"

func TestPostgresRepositoryServesOnlyTheConfiguredProfileOrigin(t *testing.T) {
	testProfileOriginBinding(t, false)
}

func TestProfileAssetUsesAssignedOriginAndCurrentToken(t *testing.T) {
	testProfileOriginBinding(t, true)
}

func testProfileOriginBinding(t *testing.T, asset bool) {
	t.Helper()
	ctx := context.Background()
	harness := startProfileDeliverySchema(t)
	enrolmentID, profileID, declarationID, revisionID, assignmentID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	channel := "profile-origin-" + uuid.NewString()
	credential := forwardedCertificateFixture(t)
	certificate, err := base64.StdEncoding.DecodeString(credential)
	if err != nil {
		t.Fatal(err)
	}
	certificateDigest := sha256.Sum256(certificate)
	raw := []byte("origin-profile-bytes")
	rawDigest := sha256.Sum256(raw)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,authentication_generation) VALUES($1,'macOS','15.0',gen_random_uuid());
INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($2,$1,$1,'device',true,'topic','magic','aa',1);
INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($3,$4,clock_timestamp()+interval '1 hour',$1);
INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$3);
INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($2,'test');
INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($5,'com.example.origin',$6,$7,$8,ARRAY['com.example.payload'],'raw_upload');
INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($9,'configuration','com.apple.configuration.legacy',$10,'profile_route');
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($11,$9,jsonb_build_object('ProfileURL',$12));
UPDATE mdm_declarations SET current_revision_id=$11 WHERE id=$9;
INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id) VALUES($13,$2,'com.example.origin',$5,true,'declarative','declarative_eligible',$14,1,'declarative_apply_pending',$9);
INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($15,$9,$2);
INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state) SELECT $16,$13,1,'declarative_apply',$5,$9,server_token,'pending' FROM mdm_declaration_revisions WHERE id=$11`, pgx.QueryExecModeSimpleProtocol, channel, enrolmentID, certificateDigest[:], certificate, profileID, uuid.New(), raw, rawDigest[:], declarationID, "com.brewmdm.profile."+assignmentID.String(), revisionID, testProfileOrigin+"/mdm/v1/profiles/"+profileID.String(), assignmentID, make([]byte, 32), uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if asset {
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin)
 SELECT $1,'asset','com.apple.asset.data',identifier||'.asset','profile_route' FROM mdm_declarations WHERE id=$2;
 INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) SELECT $3,$1,jsonb_build_object('Reference',jsonb_build_object('DataURL',$4::text,'Size',octet_length(raw_profile),'ContentType','application/x-apple-aspen-config','Hash-SHA-256',encode(raw_sha256,'hex')),'Authentication',jsonb_build_object('Type','MDM')) FROM mdm_profiles WHERE id=$5;
 UPDATE mdm_declarations SET current_revision_id=$3 WHERE id=$1;
 INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($6,$1,$7);
 INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) SELECT $8,$2,jsonb_build_object('ProfileAssetReference',identifier) FROM mdm_declarations WHERE id=$1;
 UPDATE mdm_declarations SET current_revision_id=$8 WHERE id=$2;
 UPDATE mdm_profile_route_actions SET declaration_server_token=(SELECT server_token FROM mdm_declaration_revisions WHERE id=$8),asset_server_token=repeat('0',64) WHERE declaration_id=$2`, pgx.QueryExecModeSimpleProtocol, uuid.New(), declarationID, uuid.New(), testProfileOrigin+profilePathPrefix+profileID.String(), profileID, uuid.New(), enrolmentID, uuid.New()); err != nil {
			t.Fatal(err)
		}
		if _, err := NewPostgresRepository(harness.AssetPool(), testProfileOrigin).Profile(ctx, profileID, certificate, certificateDigest); !errors.Is(err, ErrRefused) {
			t.Fatalf("stale asset token: %v", err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_profile_route_actions SET asset_server_token=(SELECT r.server_token FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.origin='profile_route' AND d.declaration_class='asset') WHERE declaration_id=$1`, declarationID); err != nil {
			t.Fatal(err)
		}
	}
	served, err := NewPostgresRepository(harness.AssetPool(), testProfileOrigin).Profile(ctx, profileID, certificate, certificateDigest)
	if err != nil || string(served.Bytes) != string(raw) {
		t.Fatalf("configured origin Profile() = %#v, %v", served, err)
	}
	for _, other := range []string{"https://assets.example.invalid", testProfileOrigin + ".other.test", "https://example.test"} {
		if _, err := NewPostgresRepository(harness.AssetPool(), other).Profile(ctx, profileID, certificate, certificateDigest); !errors.Is(err, ErrRefused) {
			t.Fatalf("origin %s error = %v, want refusal", other, err)
		}
	}
	if repository := NewPostgresRepository(harness.AssetPool(), ""); repository != nil {
		t.Fatal("repository without an origin was constructed")
	}

	handler := NewHandler(NewPostgresRepository(harness.AssetPool(), testProfileOrigin))
	fetch := func(t *testing.T, certificate string, status int, body string) {
		t.Helper()
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, testProfileOrigin+profilePathPrefix+profileID.String(), nil)
		if certificate != "" {
			request.Header.Set(certificateHeader, certificate)
		}
		handler.ServeHTTP(response, request)
		if response.Code != status || response.Body.String() != body || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("profile fetch status=%d, want %d with expected body and no-store", response.Code, status)
		}
		if status == http.StatusOK && response.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
			t.Fatalf("issued profile Content-Type = %q, want application/x-apple-aspen-config", response.Header().Get("Content-Type"))
		}
	}
	fetch(t, credential, http.StatusOK, string(raw))
	fetch(t, "", http.StatusBadRequest, "")
	fetch(t, forwardedCertificateFixture(t), http.StatusBadRequest, "")

	// Keep the certificate, association, enrolment and assignment intact. A
	// terminal retirement marker is independently sufficient to deny the read.
	actor, retirement := uuid.New(), uuid.New()
	lineage := sha256.Sum256([]byte("profile-delivery-lineage-fixture"))
	receiptDigest := sha256.Sum256(retirement[:])
	migration := harness.MigrationPool()
	if _, err := migration.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person;
INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($2,$7,$1,$7,$3,$4,clock_timestamp(),1,1,1,0);
INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($5,clock_timestamp()+interval '15 minutes',clock_timestamp());
INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($5,8191);
INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($6,$5)`, pgx.QueryExecModeSimpleProtocol, actor, retirement, enrolmentID, channel, lineage[:], certificateDigest[:], receiptDigest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := migration.Exec(ctx, `INSERT INTO mdm_retired_profile_lineages(challenge_sha256,retirement_id,retired_at) VALUES($1,$2,clock_timestamp())`, lineage[:], retirement); err != nil {
		t.Fatal(err)
	}
	t.Run("retired profile lineage", func(t *testing.T) { fetch(t, credential, http.StatusBadRequest, "") })
	if _, err := migration.Exec(ctx, `DELETE FROM mdm_retired_profile_lineages WHERE challenge_sha256=$1`, lineage[:]); err != nil {
		t.Fatal(err)
	}
	fetch(t, credential, http.StatusOK, string(raw))
	if _, err := migration.Exec(ctx, `INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES($1,$2,clock_timestamp())`, channel, retirement); err != nil {
		t.Fatal(err)
	}
	t.Run("retired device channel", func(t *testing.T) { fetch(t, credential, http.StatusBadRequest, "") })
}

func TestPostgresRepositoryBindsCertificateAssignmentGenerationAndVersion(t *testing.T) {
	ctx := context.Background()
	harness := startProfileDeliverySchema(t)
	pool := harness.ApplicationPool()
	enrolmentID, profileID, declarationID, revisionID, assignmentID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	channel := "profile-fetch-" + uuid.NewString()
	certificate := []byte("exact-certificate-der")
	certificateDigest := sha256.Sum256(certificate)
	raw := []byte("exact-profile-bytes")
	rawDigest := sha256.Sum256(raw)
	profileURL := testProfileOrigin + "/mdm/v1/profiles/" + profileID.String()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,authentication_generation) VALUES($1,'macOS','15.0',gen_random_uuid());
INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($2,$1,$1,'device',true,'topic','magic','aa',1);
INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($3,$4,clock_timestamp()+interval '1 hour',$1);
INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$3);
INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($2,'test');
INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($5,'com.example.profile',$6,$7,$8,ARRAY['com.example.payload'],'raw_upload');
INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($9,'configuration','com.apple.configuration.legacy',$10,'profile_route');
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($11,$9,jsonb_build_object('ProfileURL',$12));
UPDATE mdm_declarations SET current_revision_id=$11 WHERE id=$9;
INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id) VALUES($13,$2,'com.example.profile',$5,true,'declarative','declarative_eligible',$14,1,'declarative_apply_pending',$9)`, pgx.QueryExecModeSimpleProtocol, channel, enrolmentID, certificateDigest[:], certificate, profileID, uuid.New(), raw, rawDigest[:], declarationID, "com.brewmdm.profile."+assignmentID.String(), revisionID, profileURL, assignmentID, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state) SELECT $1,$2,1,'declarative_apply',$3,$4,server_token,'pending' FROM mdm_declaration_revisions WHERE id=$5`, uuid.New(), assignmentID, profileID, declarationID, revisionID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declarationID, enrolmentID); err != nil {
		t.Fatal(err)
	}
	repository := NewPostgresRepository(harness.AssetPool(), testProfileOrigin)
	profile, err := repository.Profile(ctx, profileID, certificate, certificateDigest)
	if err != nil || string(profile.Bytes) != string(raw) {
		t.Fatalf("Profile() = %#v, %v", profile, err)
	}
	if _, err := repository.Profile(ctx, uuid.New(), certificate, certificateDigest); !errors.Is(err, ErrRefused) {
		t.Fatalf("wrong profile error=%v", err)
	}
	for _, test := range []struct{ name, deny, restore string }{
		{"revoked identity", `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256=$1`, `UPDATE mdm_scep_identities SET revoked_at=NULL WHERE certificate_sha256=$1`},
		{"expired identity", `UPDATE mdm_scep_identities SET expires_at=clock_timestamp()-interval '1 second' WHERE certificate_sha256=$1`, `UPDATE mdm_scep_identities SET expires_at=clock_timestamp()+interval '1 hour' WHERE certificate_sha256=$1`},
		{"revoked association", `DELETE FROM mdm_certificate_auth_associations WHERE certificate_sha256=$1`, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) SELECT device_channel_id,certificate_sha256 FROM mdm_scep_identities WHERE certificate_sha256=$1`},
		{"checked-out enrolment", `UPDATE mdm_enrolments SET checked_out=true WHERE device_channel_id=(SELECT device_channel_id FROM mdm_scep_identities WHERE certificate_sha256=$1)`, `UPDATE mdm_enrolments SET checked_out=false WHERE device_channel_id=(SELECT device_channel_id FROM mdm_scep_identities WHERE certificate_sha256=$1)`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := harness.MigrationPool().Exec(ctx, test.deny, certificateDigest[:]); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := harness.MigrationPool().Exec(ctx, test.restore, certificateDigest[:]); err != nil {
					t.Errorf("restore profile fetch fixture: %v", err)
				}
			})
			if _, err := repository.Profile(ctx, profileID, certificate, certificateDigest); !errors.Is(err, ErrRefused) {
				t.Fatalf("refusal=%v", err)
			}
		})
		if _, err := repository.Profile(ctx, profileID, certificate, certificateDigest); err != nil {
			t.Fatalf("restored positive control after %s=%v", test.name, err)
		}
	}
	var canWrite, canReadSecrets bool
	if err := harness.AssetPool().QueryRow(ctx, `SELECT has_table_privilege(current_user,'mdm_profiles','INSERT'),has_table_privilege(current_user,'mdm_device_escrow','SELECT')`).Scan(&canWrite, &canReadSecrets); err != nil {
		t.Fatal(err)
	}
	if canWrite || canReadSecrets {
		t.Fatal("profile fetch role acquired write or escrow privilege")
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES('ambiguous-profile-certificate')`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('ambiguous-profile-certificate',$1)`, certificateDigest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Profile(ctx, profileID, certificate, certificateDigest); !errors.Is(err, ErrRefused) {
		t.Fatalf("ambiguous association=%v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id='ambiguous-profile-certificate'`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('profile-fetch-user',$1)`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET user_channel_id='profile-fetch-user',enrolment_type='user',normalised_id=device_channel_id||':profile-fetch-user' WHERE id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Profile(ctx, profileID, certificate, certificateDigest); !errors.Is(err, ErrRefused) {
		t.Fatalf("user channel=%v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET user_channel_id=NULL,enrolment_type='device',normalised_id=device_channel_id WHERE id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET generation=2 WHERE id=$1`, assignmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Profile(ctx, profileID, certificate, certificateDigest); !errors.Is(err, ErrRefused) {
		t.Fatalf("stale action generation error=%v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET generation=1 WHERE id=$1`, assignmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_profile_route_actions SET declaration_server_token='stale-token' WHERE assignment_id=$1`, assignmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Profile(ctx, profileID, certificate, certificateDigest); !errors.Is(err, ErrRefused) {
		t.Fatalf("stale declaration token error=%v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_profile_route_actions AS action SET declaration_server_token=revision.server_token FROM mdm_declaration_revisions AS revision WHERE action.assignment_id=$1 AND revision.id=$2`, assignmentID, revisionID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET desired_route='imperative',profile_declaration_id=NULL WHERE id=$1`, assignmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Profile(ctx, profileID, certificate, certificateDigest); !errors.Is(err, ErrRefused) {
		t.Fatalf("withdrawn assignment error=%v", err)
	}
}

func TestPostgresRepositoryRefusesTemplatedProfile(t *testing.T) {
	ctx := context.Background()
	harness := startProfileDeliverySchema(t)
	enrolmentID, profileID, declarationID, revisionID, assignmentID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	channel := "profile-template-" + uuid.NewString()
	certificate := []byte("template-profile-cert-der")
	certificateDigest := sha256.Sum256(certificate)
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadDisplayName</key><string>{{serial_number}}</string></dict></plist>`)
	rawDigest := sha256.Sum256(raw)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,authentication_generation) VALUES($1,'macOS','15.0',gen_random_uuid());
INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($2,$1,$1,'device',true,'topic','magic','aa',1);
INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($3,$4,clock_timestamp()+interval '1 hour',$1);
INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$3);
INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($2,'test');
INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($5,'com.example.templated',$6,$7,$8,ARRAY['com.example.payload'],'raw_upload');
INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($9,'configuration','com.apple.configuration.legacy',$10,'profile_route');
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($11,$9,jsonb_build_object('ProfileURL',$12));
UPDATE mdm_declarations SET current_revision_id=$11 WHERE id=$9;
INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id) VALUES($13,$2,'com.example.templated',$5,true,'declarative','declarative_eligible',$14,1,'declarative_apply_pending',$9);
INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($15,$9,$2);
INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state) SELECT $16,$13,1,'declarative_apply',$5,$9,server_token,'pending' FROM mdm_declaration_revisions WHERE id=$11`, pgx.QueryExecModeSimpleProtocol, channel, enrolmentID, certificateDigest[:], certificate, profileID, uuid.New(), raw, rawDigest[:], declarationID, "com.brewmdm.profile."+assignmentID.String(), revisionID, testProfileOrigin+"/mdm/v1/profiles/"+profileID.String(), assignmentID, make([]byte, 32), uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPostgresRepository(harness.AssetPool(), testProfileOrigin).Profile(ctx, profileID, certificate, certificateDigest); !errors.Is(err, ErrRefused) {
		t.Fatalf("templated profile on declarative asset host = %v, want %v", err, ErrRefused)
	}
}

func startProfileDeliverySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	// Profile delivery depends on the current profile-origin constraint and grants.
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}
