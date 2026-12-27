package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

// Delivery and profile issuance are storage preconditions. Both device epochs
// use signed HTTP for authentication, activation and bootstrap escrow.
func TestSignedADEReturnFreshEscrow(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"active", "expired", "stale-generation", "other-challenge"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, seeded, id := activeADEBridge(ctx, t)
			f := graph.f
			set := func(value string) map[string]any {
				return map[string]any{"MessageType": "SetBootstrapToken", "UDID": f.channel, "BootstrapToken": []byte(value)}
			}
			requireSignedStatus(ctx, t, graph.transport, set("before-return"), 200)
			successor, certificate := issuedSignerTransport(t, f.h, graph.server)
			seedOwnedIssuedBridge(t, graph, seeded, certificate)
			signer := sha256.Sum256(certificate.Raw)
			expected := signer
			if scenario == "other-challenge" {
				_, other := issuedSignerTransport(t, f.h, graph.server)
				expected = sha256.Sum256(other.Raw)
			}
			exec := func(query string, args ...any) {
				t.Helper()
				tag, err := f.h.MigrationPool().Exec(ctx, query, args...)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("fixture write: %v (%d rows)", err, tag.RowsAffected())
				}
			}
			actor, profile, command, handoff := uuid.New(), uuid.New(), uuid.New(), uuid.New()
			exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor)
			exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$1,$3,sha256($3),ARRAY['com.apple.wifi.managed'],'raw_upload')`, profile, "test.example.wifi."+profile.String(), wifiCanary)
			exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'EraseDevice',$3,now()+interval '1 day')`, command, uuid.NewString(), []byte(`<?xml version="1.0"?><plist version="1.0"><dict/></plist>`))
			exec(`INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,
 predecessor_authentication_generation,predecessor_certificate_sha256,predecessor_ade_challenge_sha256,wifi_profile_id,wifi_profile_sha256,
 approved_by,approved_session_id,created_at,expires_at,state,delivered_at,successor_challenge_sha256)
 SELECT $1,$2,'ade',$3,d.device_channel_id,CASE WHEN $4 THEN $5 ELSE d.authentication_generation END,b.current_certificate_sha256,b.challenge_sha256,p.id,p.raw_sha256,
 $6,$7,now()-interval '2 minutes',CASE WHEN $8 THEN now()-interval '10 seconds' ELSE now()+interval '1 hour' END,'delivered',now()-interval '1 minute',i.challenge_sha256
 FROM mdm_devices d JOIN mdm_ade_enrolment_bridges b USING(device_channel_id) CROSS JOIN mdm_profiles p CROSS JOIN mdm_issued_profile_identities i
 WHERE b.state='active' AND b.actual_enrolment_id=$3 AND p.id=$9 AND i.certificate_sha256=$10`, handoff, command, id, scenario == "stale-generation", uuid.New(), actor, uuid.New(), scenario == "expired", profile, expected[:])
			requireSignedStatus(ctx, t, successor, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
			empty := func() {
				t.Helper()
				var clean bool
				if err := f.pool.QueryRow(ctx, `SELECT state='delivered' AND successor_authentication_generation IS NULL AND NOT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=h.device_channel_id AND token_kind='bootstrap') FROM mdm_rts_successor_handoffs h WHERE id=$1`, handoff).Scan(&clean); err != nil || !clean {
					t.Fatal("return escrow changed before an authorised write", err)
				}
			}
			empty()
			if reply := runSignedCheckin(ctx, successor, set("too-early")); reply.err != nil || reply.status != 400 {
				t.Fatalf("unactivated ADE successor accepted bootstrap escrow: status=%d err=%v", reply.status, reply.err)
			}
			empty()
			requireSignedStatus(ctx, t, successor, raceToken(t, f.channel, "ade-return"), 200)
			exec(`UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='27.0' WHERE device_channel_id=$1`, f.channel)
			exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1 AND enabled AND ade`, id)
			if reply := runSignedCheckin(ctx, graph.transport, set("old-signer")); reply.err != nil || reply.status != 400 {
				t.Fatalf("former signer: status=%d err=%v", reply.status, reply.err)
			}
			empty()
			if scenario != "active" {
				if reply := runSignedCheckin(ctx, successor, set("refused")); reply.err != nil || reply.status != 400 {
					t.Fatalf("invalid return: status=%d err=%v", reply.status, reply.err)
				}
				empty()
				return
			}
			requireSignedStatus(ctx, t, successor, set("after-return"), 200)
			var completed bool
			if err := f.pool.QueryRow(ctx, `SELECT h.state='completed' AND h.successor_certificate_sha256=$2 AND h.successor_authentication_generation=d.authentication_generation AND h.terminal_at IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow WHERE handoff_id=h.id) FROM mdm_rts_successor_handoffs h JOIN mdm_devices d USING(device_channel_id) WHERE h.id=$1`, handoff, signer[:]).Scan(&completed); err != nil || !completed {
				t.Fatal("fresh escrow did not complete the exact ADE handoff", err)
			}
			reply := runSignedCheckin(ctx, successor, map[string]any{"MessageType": "GetBootstrapToken", "UDID": f.channel})
			var opened struct{ BootstrapToken []byte }
			if reply.err != nil || reply.status != 200 || plist.Unmarshal(reply.body, &opened) != nil || !bytes.Equal(opened.BootstrapToken, []byte("after-return")) {
				t.Fatal("successor did not receive its fresh escrow")
			}
			clear(reply.body)
			clear(opened.BootstrapToken)
		})
	}
}
