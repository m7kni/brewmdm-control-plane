package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestProvenanceDeliveryMigration276(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "276" })
	if index < 1 || current.Steps[index-1].ID != "275" {
		t.Fatal("missing provenance and delivery transition 275 to 276")
	}
	// Fresh and upgraded catalogues would agree even if a restatement lost
	// a branch. Compare every prior clause, allowing just the new event pair.
	prior := fingerprinttest.SnapshotSource(t, current, index)
	for _, name := range []string{"audit_events_event_type_check", "audit_events_actor_subject_check", "audit_events_check"} {
		marker := []byte("ALTER TABLE public.audit_events ADD CONSTRAINT " + name + " CHECK (")
		definition := func(sql []byte) []byte {
			t.Helper()
			pos := bytes.LastIndex(sql, marker)
			if pos < 0 {
				t.Fatalf("missing %s", name)
			}
			body, _, ok := bytes.Cut(sql[pos:], []byte("\n) NOT VALID;"))
			if !ok {
				t.Fatalf("unterminated %s", name)
			}
			return body
		}
		added := []byte("    'user.role-assigned',\n    'oidc.role-first-used',\n")
		next := definition(current.Steps[index].SQL)
		if bytes.Count(next, added) != 1 || !bytes.Equal(bytes.Replace(next, added, nil, 1), definition(prior.SQL)) {
			t.Fatalf("%s changed the prior audit vocabulary or its constraints", name)
		}
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	catalog := fingerprinttest.CatalogFingerprint(ctx, t, h)
	for _, path := range []string{"fresh", "upgrade275"} {
		t.Run(path, func(t *testing.T) {
			if path == "upgrade275" {
				h.Reset(t)
				fingerprinttest.Apply(ctx, t, h, prior)
			}
			app := h.ApplicationPool()
			exec := func(query string, args ...any) { t.Helper(); mustExec(ctx, t, app, query, args...) }
			reject := func(code, query string, args ...any) {
				t.Helper()
				_, err := app.Exec(ctx, query, args...)
				var pg *pgconn.PgError
				if !errors.As(err, &pg) || pg.Code != code {
					t.Fatalf("expected %s, got %v: %s", code, err, query)
				}
			}
			check := func(query string, args ...any) {
				t.Helper()
				var ok bool
				if err := app.QueryRow(ctx, query, args...).Scan(&ok); err != nil || !ok {
					t.Fatalf("invariant failed: %v: %s", err, query)
				}
			}
			actor, user, connection, identity, event := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
			exec(`INSERT INTO users(id,role,role_source) VALUES($1,'owner',NULL),($2,'auditor','local')`, actor, user)
			mustExec(ctx, t, h.MigrationPool(), `INSERT INTO oidc_connections(id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest)
 VALUES($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'::bytea),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'::bytea))`, connection)
			exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test','subject',$3)`, identity, connection, user)
			exec(`INSERT INTO audit_events(event_type,occurred_at) VALUES('foundation.started',now())`)
			if path == "upgrade275" {
				fingerprinttest.Apply(ctx, t, h, target)
				if !bytes.Equal(catalog, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
					t.Fatal("fresh and upgraded catalogues differ")
				}
			}
			check(`SELECT role='auditor' AND role_source='local' AND current_role_event_id IS NULL AND EXISTS(SELECT FROM audit_events WHERE event_type='foundation.started') FROM users WHERE id=$1`, user)
			const assign = `INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,'user.role-assigned',$2,$3,now(),jsonb_build_object('source','explicit','connectionId',$4::uuid,'identityId',$5::uuid,'preset','auditor') || $6::jsonb)`
			reject("23514", assign, event, actor, user, connection, identity, `{"claims":{}}`)
			reject("23514", assign, event, actor, user, connection, identity, `{"customRoleId":"00000000-0000-4000-8000-000000000001"}`)
			exec(assign, event, actor, user, connection, identity, `{}`)
			reject("42501", `UPDATE audit_events SET data='{}' WHERE id=$1`, event)
			const bind = `UPDATE users SET current_role_event_id=$1 WHERE id=$2`
			reject("23514", bind, event, actor)
			exec(bind, event, user)
			reject("23514", `UPDATE users SET role='operator' WHERE id=$1`, user)
			const use = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('oidc.role-first-used',$1,$1,now(),jsonb_build_object('assignmentEventId',$2::uuid,'identityId',$3::uuid))`
			reject("23514", use, user, event, uuid.New())
			exec(use, user, event, identity)
			reject("23505", use, user, event, identity)
			exec(`DELETE FROM audit_events WHERE id=$1`, event)
			check(`SELECT current_role_event_id IS NULL AND role='auditor' FROM users WHERE id=$1`, user)
			reject("23514", use, user, event, identity)

			check(`SELECT has_column_privilege('mdm_rts_successor_handoffs','profile_auth_generation','UPDATE') AND NOT has_column_privilege('mdm_rts_successor_handoffs','profile_issuance_id','UPDATE') AND NOT has_table_privilege('mdm_rts_successor_handoffs','UPDATE')`)
			enrol, generation, receipt, profile, command, handoff := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
			exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation,platform,model_family,operating_system,os_version) VALUES('return-test',$1,'ios','iPhone','iOS','27.0')`, generation)
			exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'return-test','return-test','device','topic','fixture','00',true,1)`, enrol)
			exec(`INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES(sha256('challenge'::bytea),now()+interval '15 minutes')`)
			exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES(sha256('challenge'::bytea),8191)`)
			exec(`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at) VALUES($1,sha256('key'::bytea),$2,sha256('request'::bytea),sha256('challenge'::bytea),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),sha256('profile'::bytea),8191,now(),now()+interval '15 minutes')`, receipt, actor)
			exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) SELECT sha256(v),v,now()+interval '1 day' FROM (VALUES('old'::bytea),('new'::bytea)) s(v)`)
			exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES(sha256('new'::bytea),sha256('challenge'::bytea))`)
			exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'test.example.wifi',$1,'wifi',sha256('wifi'::bytea),ARRAY['com.apple.wifi.managed'],'raw_upload')`, profile)
			exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,gen_random_uuid()::text,'EraseDevice','<?xml version="1.0"?><plist><dict/></plist>',now()+interval '1 day')`, command)
			const queue = `INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,predecessor_authentication_generation,predecessor_certificate_sha256,wifi_profile_id,wifi_profile_sha256,successor_rights_mask,approved_by,approved_session_id,created_at,expires_at,profile_issuance_id,preserve_apps) VALUES($1,$2,'profile',$3,'return-test',$4,sha256('old'::bytea),$5,sha256('wifi'::bytea),8191,$6,gen_random_uuid(),now(),now()+interval '10 minutes',$7,$8)`
			reject("23514", queue, handoff, command, enrol, generation, profile, actor, nil, false)
			reject("23514", queue, handoff, command, enrol, generation, profile, actor, receipt, true)
			exec(queue, handoff, command, enrol, generation, profile, actor, receipt, false)
			reject("23514", `INSERT INTO mdm_rts_successor_bootstrap_escrow VALUES($1,1,1,decode(repeat('00',12),'hex'),'x',decode(repeat('00',16),'hex'),now())`, handoff)
			const authenticate = `UPDATE mdm_rts_successor_handoffs SET successor_certificate_sha256=sha256('new'::bytea),profile_auth_generation=$2 WHERE id=$1`
			successor := uuid.New()
			reject("23514", authenticate, handoff, successor)
			exec(`UPDATE mdm_rts_successor_handoffs SET state='delivered',delivered_at=now(),successor_challenge_sha256=sha256('challenge'::bytea) WHERE id=$1`, handoff)
			reject("23514", authenticate, handoff, generation)
			reject("23514", authenticate, handoff, successor)
			exec(`UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id='return-test'`, successor)
			exec(authenticate, handoff, successor)
			reject("23514", authenticate, handoff, uuid.New())
			const complete = `UPDATE mdm_rts_successor_handoffs SET state='completed',terminal_at=now(),successor_authentication_generation=$2 WHERE id=$1`
			reject("23514", complete, handoff, uuid.New())
			exec(complete, handoff, successor)
			check(`SELECT state='completed' AND profile_auth_generation=$2 AND successor_authentication_generation=$2 FROM mdm_rts_successor_handoffs WHERE id=$1`, handoff, successor)

			for _, table := range []string{"third_party_patcher_definition_deliveries", "third_party_patcher_file_observations"} {
				check(`SELECT has_table_privilege($1::text,'SELECT') AND has_table_privilege($1::text,'INSERT') AND NOT has_any_column_privilege($1::text,'UPDATE') AND NOT has_table_privilege($1::text,'DELETE,TRUNCATE,REFERENCES,TRIGGER')`, table)
			}
			// Exercise only the immediate ADE transition. TestSignedADEReturnFreshEscrow
			// covers the committed bridge with its full deferred admission history.
			tx, err := app.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			seedADE := func(query string, args ...any) {
				t.Helper()
				if _, err := tx.Exec(ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			custody, ade := uuid.New(), uuid.New()
			seedADE(`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,1,1,decode(repeat('00',12),'hex'),'x',decode(repeat('00',16),'hex'))`, custody)
			seedADE(`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline)
 VALUES(sha256('challenge'::bytea),'fixture','postgres:mdm-ade-token',$1,'profile','fixture','return-test','brewmdm.ade.machineinfo.signed-claim-lineage.v1',sha256('info'::bytea),sha256('signer'::bytea),sha256('anchor'::bytea),'{}',8191,now(),now()+interval '15 minutes')`, custody)
			seedADE(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) SELECT $1,gen_random_uuid()::text,request_type,raw_payload,expires_at FROM mdm_commands WHERE id=$2`, ade, command)
			seedADE(`INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,predecessor_authentication_generation,predecessor_certificate_sha256,predecessor_ade_challenge_sha256,wifi_profile_id,wifi_profile_sha256,approved_by,approved_session_id,created_at,expires_at,preserve_apps)
 SELECT gen_random_uuid(),$1,'ade',predecessor_enrolment_id,device_channel_id,profile_auth_generation,successor_certificate_sha256,successor_challenge_sha256,wifi_profile_id,wifi_profile_sha256,approved_by,approved_session_id,now(),now()+interval '1 day',true FROM mdm_rts_successor_handoffs WHERE id=$2`, ade, handoff)
			seedADE(`UPDATE mdm_rts_successor_handoffs SET state='delivered',delivered_at=now() WHERE command_id=$1`, ade)
			var untouched bool
			if err := tx.QueryRow(ctx, `SELECT mode='ade' AND state='delivered' AND preserve_apps AND profile_auth_generation IS NULL AND profile_issuance_id IS NULL FROM mdm_rts_successor_handoffs WHERE command_id=$1`, ade).Scan(&untouched); err != nil || !untouched {
				t.Fatalf("ADE delivery changed: %v", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			item, revision := uuid.New(), uuid.New()
			exec(`INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,created_by_user_id,created_at,delivery_route) VALUES($1,'Definitions','test.example.definitions','ABCDE12345',$2,now(),'definitions')`, item, actor)
			const admit = `INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,signer_team_id,signer_common_name,signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,definition_files)
 VALUES($1,$2,1,sha256('definitions'::bytea),11,'1','ABCDE12345','Example',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$3,now(),$4)`
			reject("23514", admit, revision, item, actor, `[]`)
			exec(admit, revision, item, actor, `[
 {"path":"Installomator.sh","size":1,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uid":0,"gid":0,"mode":493},
 {"path":"fragments/functions.sh","size":2,"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","uid":0,"gid":0,"mode":420},
 {"path":"fragments/labels/example.sh","size":3,"sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","uid":0,"gid":0,"mode":420}]`)
			reject("42501", `UPDATE mdm_package_catalogue_revisions SET definition_files='[]' WHERE id=$1`, revision)
			_, err = app.Exec(ctx, `INSERT INTO third_party_patcher_definition_deliveries(id,enrolment_id,patcher_generation,patcher_assignment_id,patcher_publication,definition_revision_id,created_at) VALUES(gen_random_uuid(),$1,$2,gen_random_uuid(),1,$3,now())`, enrol, successor, revision)
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "patcher_definition_approved" {
				t.Fatalf("expected unapproved definition refusal, got %v", err)
			}
		})
	}
}
