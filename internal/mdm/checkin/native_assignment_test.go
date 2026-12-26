package checkin

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
)

func TestSignedMacActivationBindsOnlyTheCurrentDirectoryIdentity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		changeIssuer bool
	}{{"current", false}, {"previous-issuer", true}} {
		t.Run(tc.name, func(t *testing.T) {
			graph := newOwnedCheckinGraph(t)
			f := graph.f
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			user, identity := uuid.New(), uuid.New()
			signer := sha256.Sum256(f.cert.Raw)
			exec(`INSERT INTO oidc_connections (issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest)
VALUES ('https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'))`)
			exec(`INSERT INTO users(id,state) VALUES($1,'active')`, user)
			exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,'employee',$2 FROM oidc_connections`, identity, user)
			exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
VALUES(gen_random_uuid(),'employee','employee@example.test',$1,$2,'https://issuer.example.test','employee',true,clock_timestamp(),clock_timestamp())`, user, identity)
			exec(`INSERT INTO user_enrolment_sign_ins(id,user_id,oidc_identity_id,authority_digest,token_digest,created_at,expires_at,profile_challenge_sha256,profile_issued_at)
SELECT gen_random_uuid(),$1,$2,sha256('fixture-authority'),sha256('fixture-session'),clock_timestamp(),clock_timestamp()+interval '30 minutes',challenge_sha256,clock_timestamp()
FROM mdm_issued_profile_identities WHERE certificate_sha256=$3`, user, identity, signer[:])
			requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "ProductName": "VirtualMac2,1", "OSVersion": "26.0"}, 200)
			if tc.changeIssuer {
				// A retained identity can still have the active connection ID.
				exec(`UPDATE oidc_connections SET issuer='https://current.example.test', updated_at=clock_timestamp()`)
			}
			token := raceToken(t, f.channel, "employee")
			requireSignedStatus(f.ctx, t, graph.transport, token, 200)
			requireSignedStatus(f.ctx, t, graph.transport, token, 200)
			var target uuid.UUID
			if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1 AND enabled AND token_update_tally=2`, f.channel).Scan(&target); err != nil {
				t.Fatal(err)
			}
			view, err := deviceassignment.ReadNative(f.ctx, f.pool, target, 10)
			if err != nil || len(view.History) != 0 {
				t.Fatalf("activation replay: history=%v err=%v", view.History, err)
			}
			if tc.changeIssuer {
				if view.Holder != deviceassignment.HolderUnassigned || view.Current != nil {
					t.Fatal("activation assigned a retained identity from the previous issuer")
				}
				return
			}
			current := view.Current
			if current == nil || !current.Verified || current.Source != deviceassignment.SourceEnrolment || current.DirectoryUserID == nil || *current.DirectoryUserID != identity.String() {
				t.Fatalf("signed-in holder: %#v", current)
			}
			person, err := deviceassignment.ReadDirectoryUser(f.ctx, f.pool, identity.String())
			if err != nil || person.Provider != "https://issuer.example.test" || person.SubjectID != "employee" || person.CurrentDevices != 1 {
				t.Fatalf("directory person: %#v err=%v", person, err)
			}
			devices, err := deviceassignment.ListDirectoryUserDevices(f.ctx, f.pool, person, nil, 10)
			if err != nil || len(devices) != 1 || devices[0].ID != current.ID || devices[0].TargetKind != "enrolment" || devices[0].DeviceID != target.String() {
				t.Fatalf("employee devices: %#v err=%v", devices, err)
			}
			var once bool
			if err := f.pool.QueryRow(f.ctx, `SELECT count(*)=1 AND bool_and(data->>'assignmentId'=$3 AND actor_user_id=$2) AND (SELECT NOT EXISTS(SELECT FROM access_assignments WHERE user_id=$2) FROM users WHERE id=$2)
FROM audit_events WHERE event_type='mdm.directory-assignment.set' AND subject_id=$1`, target, user, current.ID).Scan(&once); err != nil || !once {
				t.Fatalf("expected one assignment attributed to the roleless employee: %v", err)
			}
		})
	}
}
