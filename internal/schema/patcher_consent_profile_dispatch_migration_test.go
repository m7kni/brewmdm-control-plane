package schema_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestPatcherConsentAndProfileDispatch(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "267" })
	target := current
	if index >= 0 && index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	ctx := t.Context()
	for _, path := range []string{"fresh", "upgrade"} {
		t.Run(path, func(t *testing.T) {
			initial := target
			if path == "upgrade" {
				h.Reset(t)
				if index >= 0 {
					initial = fingerprinttest.SnapshotSource(t, current, index)
				}
			}
			fingerprinttest.Apply(ctx, t, h, initial)
			app := h.ApplicationPool()
			seed := func(sql string, args ...any) {
				t.Helper()
				if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
					t.Fatal(err)
				}
			}
			actor, enrolment, queue, other := uuid.New(), uuid.New(), uuid.New(), uuid.New()
			seed(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
			seed(`INSERT INTO mdm_devices(device_channel_id) VALUES('dispatch-test')`)
			seed(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
			 VALUES($1,'dispatch-test','dispatch-test','device',true,'topic','magic','00',1)`, enrolment)
			seed(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES
			 ($1,$2,'InstallProfile','template',now()+interval '1 hour'),($3,$4,'DeviceInformation','query',now()+interval '1 hour')`, queue, uuid.NewString(), other, uuid.NewString())
			seed(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts) VALUES
			 ($1,$2,$1,1,'acknowledged',now(),1),($3,$2,$3,2,'in_flight',now(),1)`, queue, enrolment, other)
			if path == "upgrade" {
				seed(`INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at)
				 VALUES(gen_random_uuid(),'enrolment',$1,'include','follow-published',$2,gen_random_uuid(),now())`, enrolment, actor)
				fingerprinttest.Apply(ctx, t, h, target)
			}
			checkFor := func(t *testing.T) func(string, string, ...any) {
				return func(code, sql string, args ...any) {
					t.Helper()
					tag, err := app.Exec(ctx, sql, args...)
					if code == "" {
						if err != nil || tag.RowsAffected() != 1 {
							t.Fatalf("want one affected row: %v %v", tag, err)
						}
						return
					}
					var pg *pgconn.PgError
					if !errors.As(err, &pg) || pg.Code != code {
						t.Fatalf("want SQLSTATE %s, got %v", code, err)
					}
				}
			}
			t.Run("consent", func(t *testing.T) {
				check := checkFor(t)
				const withdraw = `UPDATE third_party_patcher_rollout_assignments SET withdrawn_at=now(),withdrawn_by_user_id=$1,withdrawn_by_session_id=gen_random_uuid() WHERE withdrawn_at IS NULL`
				if path == "upgrade" {
					check("", withdraw+` AND reviewed_content_sha256 IS NULL`, actor)
				}
				check("23514", `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at)
				 VALUES(gen_random_uuid(),'enrolment',$1,'include','follow-published',$2,gen_random_uuid(),now())`, enrolment, actor)
				const assign = `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,created_by_user_id,created_by_session_id,created_at,
				 reviewed_release,reviewed_installer_sha256,reviewed_content_sha256,reviewed_preferences_sha256,ignore_external_drives,reviewed_titles,publication_policy)
				 VALUES(gen_random_uuid(),'enrolment',$1,'include',$2,gen_random_uuid(),now(),'4.1.0-160',sha256('installer'),$3,sha256('preferences'),true,$4,`
				const titles = `[{"itemId":"00000000-0000-4000-8000-000000000001","patcherLabel":"example","targetBundleIdentifier":"org.example.app","publisherTeamId":"AAAAAAAAAA","install":"update"}]`
				check("23514", assign+`DEFAULT)`, enrolment, actor, nil, titles)
				check("23514", assign+`'follow-published')`, enrolment, actor, make([]byte, 32), `[{"install":"other"}]`)
				check("", assign+`DEFAULT)`, enrolment, actor, make([]byte, 32), titles)
				check("42501", `UPDATE third_party_patcher_rollout_assignments SET reviewed_titles='[]'`)
				check("", withdraw+` AND publication_policy='fixed' AND reviewed_titles=$2`, actor, titles)
				check("", assign+`'follow-published')`, enrolment, actor, make([]byte, 32), titles)
			})
			t.Run("dispatch", func(t *testing.T) {
				check := checkFor(t)
				var count int
				if err := app.QueryRow(ctx, `SELECT count(*) FROM mdm_profile_dispatch_files`).Scan(&count); err != nil || count != 0 {
					t.Fatalf("expected no historical files: count=%d err=%v", count, err)
				}
				const retain = `INSERT INTO mdm_profile_dispatch_files(queue_id,attempt,dek_generation,aad_version,nonce,ciphertext,tag)
				 VALUES($1,$2,1,1,$3,'sealed',repeat('t',16)::bytea)`
				nonce := make([]byte, 12)
				check("23514", retain, other, 1, nonce)
				check("23514", retain, queue, 1, nonce)
				check("", `UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE id=$1`, other)
				check("", `UPDATE mdm_enrolment_queue SET state='in_flight',attempts=2,sent_at=now() WHERE id=$1`, queue)
				check("23514", retain, queue, 1, nonce)
				check("23514", retain, queue, 2, nonce[:11])
				check("", retain, queue, 2, nonce)
				check("23505", retain, queue, 2, nonce)
				check("42501", `UPDATE mdm_profile_dispatch_files SET ciphertext='changed'`)
				check("", `DELETE FROM mdm_enrolment_queue WHERE id=$1`, queue)
				if err := app.QueryRow(ctx, `SELECT count(*) FROM mdm_profile_dispatch_files`).Scan(&count); err != nil || count != 0 {
					t.Fatalf("dispatch survived queue deletion: count=%d err=%v", count, err)
				}
			})
		})
	}
}
