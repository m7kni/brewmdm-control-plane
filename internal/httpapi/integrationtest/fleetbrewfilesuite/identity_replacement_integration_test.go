package fleetbrewfilesuite

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
)

func TestOwnerOTAIdentityReplacement(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.MDMEnrolmentLifecycle = &httpapi.MDMEnrolmentLifecycleRoutesConfig{Sessions: kit.sessions, Service: enrolmentProfileLifecycle(kit), ExpectedOrigin: agentKitOrigin}
	})
	const path = "/api/v1/mdm/enrolment-identity-renewals"
	const event = "mdm.enrolment.identity-replacement-requested"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, agent := range []bool{false, true} {
		issued := kit.console("POST", "/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`, uuid.NewString())
		if issued.Code != 201 {
			t.Fatalf("issue HTTP %d", issued.Code)
		}
		var profile enrolmentlife.IssueResult
		kit.decode(issued, &profile)
		clear(profile.Profile)
		id := uuid.New()
		channel := "ota-" + id.String()
		der := []byte(channel)
		predecessor := sha256.Sum256(der)
		exec(`INSERT INTO mdm_devices(device_channel_id,serial_number,platform,model_family,model_identifier,apple_silicon,operating_system,os_version,authentication_generation) VALUES($1,$1,'macos','Mac','Mac15,6',true,'macOS','26.0',gen_random_uuid())`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'com.apple.mgmt.synthetic-agent-enrolment','magic','00',1)`, id, channel)
		exec(`UPDATE mdm_scep_challenges SET consumed_at=clock_timestamp() WHERE digest=(SELECT challenge_sha256 FROM mdm_profile_issuance_receipts WHERE id=$1)`, profile.Receipt.IssuanceID)
		exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')`, predecessor[:], der, channel)
		exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) SELECT $1,challenge_sha256 FROM mdm_profile_issuance_receipts WHERE id=$2`, predecessor[:], profile.Receipt.IssuanceID)
		exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, predecessor[:])
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
		revision := sha256.Sum256(append([]byte("brewmdm.ota-identity/v1\x00"), predecessor[:]...))
		current := hex.EncodeToString(revision[:])
		body := `{"enrolmentId":"` + id.String() + `","targetProtocol":"acme","expectedIdentity":"` + current + `"}`
		send := func(payload, key string, want int) *httptest.ResponseRecorder {
			t.Helper()
			var w *httptest.ResponseRecorder
			if agent {
				w = kit.bearer(kit.grant.Secret, "POST", path, payload, key)
			} else {
				w = kit.console("POST", path, payload, key)
			}
			if w.Code != want {
				t.Fatalf("OTA identity renewal HTTP %d, want %d", w.Code, want)
			}
			return w
		}
		send(strings.Replace(body, current, strings.Repeat("f", 64), 1), uuid.NewString(), 409)
		send(strings.Replace(body, "acme", "scep", 1), uuid.NewString(), 400)
		key := uuid.NewString()
		if !agent {
			exec(`CREATE FUNCTION refuse_replacement_fixture() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture rollback'; END $$;
 CREATE TRIGGER refuse_replacement_fixture BEFORE INSERT ON audit_events FOR EACH ROW WHEN (NEW.event_type='mdm.enrolment.identity-replacement-requested') EXECUTE FUNCTION refuse_replacement_fixture()`)
			send(body, key, 503)
			exec(`DROP TRIGGER refuse_replacement_fixture ON audit_events; DROP FUNCTION refuse_replacement_fixture()`)
			var n int
			if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, id).Scan(&n); err != nil || n != 0 {
				t.Fatalf("queue after rollback %d: %v", n, err)
			}
		}
		first := send(body, key, 200)
		var receipt struct {
			CommandID uuid.UUID `json:"commandId"`
		}
		kit.decode(first, &receipt)
		if agent {
			kit.domainEvent("POST "+path, event, id.String())
		}
		var session, credential, use string
		err := kit.pool.QueryRow(kit.ctx, `SELECT COALESCE(data->>'sessionId',''),COALESCE(data->>'agentCredentialId',''),COALESCE(data->>'agentUseId','') FROM audit_events log JOIN mdm_identity_renewal_attempts a ON a.command_id::text=log.data->>'commandId' JOIN mdm_enrolment_queue q USING(command_id,enrolment_id) WHERE log.event_type=$1 AND log.subject_id=$2 AND log.actor_user_id=$3 AND a.command_id=$4 AND a.target_protocol='acme' AND a.reason='protocol-migration' AND a.predecessor_sha256=$5 AND q.state='queued'`, event, id, kit.owner.UserID, receipt.CommandID, predecessor[:]).Scan(&session, &credential, &use)
		if err != nil {
			t.Fatal(err)
		}
		if agent {
			if session != "" || credential != kit.grant.Token.ID || use != kit.lastUse("POST "+path).String() {
				t.Fatal("agent attribution")
			}
		} else if session != kit.owner.ID || credential != "" || use != "" {
			t.Fatal("session attribution")
		}
		var replay struct {
			CommandID uuid.UUID `json:"commandId"`
		}
		kit.decode(send(body, key, 200), &replay)
		if replay.CommandID != receipt.CommandID {
			t.Fatal("replay queued a second command")
		}
		send(body, uuid.NewString(), 409)
		send(strings.Replace(body, current, strings.Repeat("a", 64), 1), key, 409)
	}
}
