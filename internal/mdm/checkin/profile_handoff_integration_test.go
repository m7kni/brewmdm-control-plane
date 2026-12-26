package checkin

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Neither a retained queue entry with escrow nor a freshly issued successor
// makes the predecessor a recipient of bootstrap material.
func TestQueuedProfileHandoffIsNotCheckinAuthority(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(source.Steps, func(step appschema.Step) bool { return step.ID == "276" })
	if index < 1 || source.Steps[index-1].ID != "275" {
		t.Fatal("missing profile return transition 275 to 276")
	}
	prior := fingerprinttest.SnapshotSource(t, source, index)
	for _, tc := range []struct {
		name                   string
		expired, stale, issued bool
	}{
		{name: "issued", issued: true},
		{name: "pending"},
		{name: "expired", expired: true},
		{name: "stale-generation", stale: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initial := prior
			if tc.issued {
				initial = source
			}
			h := testdb.StartWithSchema(t, initial)
			f := policyFixtureOn(t, ownedCheckinGraphOn(t, escrowFixtureOn(t, h), nil))
			other, _, _ := f.device(t, "profile-unrelated")
			channel := "profile-" + tc.name
			current, cert, enrolment := f.device(t, channel)
			var plan uuid.UUID
			if tc.issued {
				plan = f.plan(t, enrolment, channel, cert, true)
			} else {
				// The 275 snapshot predates assignment storage and role evidence.
				actor := uuid.New()
				if _, err := h.MigrationPool().Exec(f.ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
					t.Fatal(err)
				}
				plan = f.planForActor(t, enrolment, channel, cert, true, actor)
			}
			handoff := seedPendingProfileHandoff(t, f, plan, tc.expired, tc.stale, tc.issued)
			before := profileHandoffSnapshot(t, f, handoff)
			custody := f.custodySnapshot(t, plan)
			if !tc.issued {
				fingerprinttest.Apply(f.ctx, t, h, source)
			}
			var exact bool
			if err := h.ApplicationPool().QueryRow(f.ctx, `SELECT profile_auth_generation IS NULL AND successor_challenge_sha256 IS NULL AND state='queued'
                AND CASE WHEN $2 THEN profile_issuance_id IS NOT NULL AND NOT preserve_apps AND successor_rights_mask=8191 AND b.handoff_id IS NULL
                    ELSE profile_issuance_id IS NULL AND preserve_apps AND successor_rights_mask=8 AND b.handoff_id IS NOT NULL END
                FROM mdm_rts_successor_handoffs h LEFT JOIN mdm_rts_successor_bootstrap_escrow b ON b.handoff_id=h.id WHERE h.id=$1`, handoff, tc.issued).Scan(&exact); err != nil || !exact {
				t.Fatalf("incorrect pending profile or custody: %v", err)
			}
			unchanged := func() {
				t.Helper()
				if !bytes.Equal(before, profileHandoffSnapshot(t, f, handoff)) || !bytes.Equal(custody, f.custodySnapshot(t, plan)) {
					t.Fatal("refused profile check-in changed the queue, approval or escrow")
				}
			}
			unchanged()
			requirePolicyEmpty(t, runSignedCheckin(f.ctx, other, rtsRequest(channel)), 400)
			unchanged()
			requireRTS(t, runSignedCheckin(f.ctx, current, rtsRequest(channel)), false)
			f.reason(t, enrolment, "ineligible")
			unchanged()
		})
	}
}

func seedPendingProfileHandoff(t *testing.T, f *policyFixture, plan uuid.UUID, expired, stale, issued bool) uuid.UUID {
	t.Helper()
	exec := func(sql string, args ...any) {
		t.Helper()
		tag, err := f.h.MigrationPool().Exec(f.ctx, sql, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("profile fixture rows=%d err=%v", tag.RowsAffected(), err)
		}
	}
	exec(`UPDATE mdm_devices d SET platform='ios',model_family='iPad',operating_system='iOS',os_version='27.0'
		FROM mdm_return_to_service_plans p WHERE p.id=$1 AND d.device_channel_id=p.device_channel_id`, plan)
	exec(`UPDATE mdm_enrolments e SET supervised=true,ade=false FROM mdm_return_to_service_plans p WHERE p.id=$1 AND e.id=p.enrolment_id`, plan)
	profile, command, handoff := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
		VALUES($1,$2,$1,$3,sha256($3),ARRAY['com.apple.wifi.managed'],'raw_upload')`, profile, "test.example.wifi."+profile.String(), wifiCanary)
	// Storage only. No command dispatch or materialisation in this fixture.
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
		VALUES($1,$2,'EraseDevice',$3,now()+interval '1 day')`, command, uuid.NewString(), []byte(`<?xml version="1.0"?><plist version="1.0"><dict/></plist>`))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
		SELECT $1,p.enrolment_id,$2,COALESCE((SELECT max(queue_position) FROM mdm_enrolment_queue WHERE enrolment_id=p.enrolment_id),0)+1,'queued'
		FROM mdm_return_to_service_plans p WHERE p.id=$3`, uuid.New(), command, plan)
	if issued {
		tx, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		write := func(sql string, args ...any) {
			t.Helper()
			if tag, err := tx.Exec(f.ctx, sql, args...); err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("profile issuance rows=%d err=%v", tag.RowsAffected(), err)
			}
		}
		receipt := uuid.New()
		write(`INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES(sha256(uuid_send($1)),now()+interval '15 minutes')`, receipt)
		write(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at) VALUES(sha256(uuid_send($1)),8191,now())`, receipt)
		write(`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at)
            SELECT $1,sha256(uuid_send($2)),approved_by,sha256(uuid_send($3)),sha256(uuid_send($1)),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),sha256(uuid_send($4)),8191,now(),now()+interval '15 minutes'
            FROM mdm_return_to_service_plans WHERE id=$5`, receipt, handoff, command, uuid.New(), plan)
		write(`INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,
            predecessor_authentication_generation,predecessor_certificate_sha256,wifi_profile_id,wifi_profile_sha256,
            successor_rights_mask,approved_by,approved_session_id,created_at,expires_at,profile_issuance_id)
            SELECT $1,$2,'profile',p.enrolment_id,p.device_channel_id,d.authentication_generation,p.approved_certificate_sha256,$3,p.wifi_sha256,
            r.access_rights,p.approved_by,p.approved_session_id,r.issued_at,r.expires_at,r.id
            FROM mdm_return_to_service_plans p JOIN mdm_devices d USING(device_channel_id) CROSS JOIN mdm_profile_issuance_receipts r
            WHERE p.id=$4 AND r.id=$5`, handoff, command, profile, plan, receipt)
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		return handoff
	}
	exec(`INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,
		predecessor_authentication_generation,predecessor_certificate_sha256,wifi_profile_id,wifi_profile_sha256,
		preserve_apps,successor_rights_mask,approved_by,approved_session_id,created_at,expires_at)
		SELECT $1,$2,'profile',p.enrolment_id,p.device_channel_id,CASE WHEN $3 THEN $4 ELSE d.authentication_generation END,
		p.approved_certificate_sha256,$5,p.wifi_sha256,true,8,p.approved_by,p.approved_session_id,now()-interval '1 hour',
		CASE WHEN $6 THEN now()-interval '1 minute' ELSE now()+interval '1 hour' END
		FROM mdm_return_to_service_plans p JOIN mdm_devices d USING(device_channel_id) WHERE p.id=$7`, handoff, command, stale, uuid.New(), profile, expired, plan)
	sealed, err := mdmboundary.SealEscrow(f.ctx, f.custody, handoff.String(), bootstrapCanary)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_rts_successor_bootstrap_escrow(handoff_id,dek_generation,aad_version,nonce,ciphertext,tag,created_at)
		VALUES($1,$2,$3,$4,$5,$6,now())`, handoff, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	return handoff
}

func profileHandoffSnapshot(t *testing.T, f *policyFixture, handoff uuid.UUID) []byte {
	t.Helper()
	var snapshot []byte
	err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT jsonb_build_array('{"profile_issuance_id":null,"profile_auth_generation":null}'::jsonb || to_jsonb(h),to_jsonb(b),
		'{"request_authority":null,"requested_by_user_id":null}'::jsonb || to_jsonb(c),
		(SELECT jsonb_agg('{"closed_reason":null}'::jsonb || to_jsonb(q) ORDER BY q.id) FROM mdm_enrolment_queue q WHERE q.enrolment_id=h.predecessor_enrolment_id))
		FROM mdm_rts_successor_handoffs h LEFT JOIN mdm_rts_successor_bootstrap_escrow b ON b.handoff_id=h.id
		JOIN mdm_commands c ON c.id=h.command_id WHERE h.id=$1`, handoff).Scan(&snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}
