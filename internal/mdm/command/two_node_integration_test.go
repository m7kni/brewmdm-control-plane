package command

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesQueueAnAppConfigurationOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startCommandSchema(t)
	enrolment, actor := seedQueueEnrolment(ctx, t, h, "two-node-app-configuration"), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='26.0',authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, []any{"two-node-app-configuration"}},
		{`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, []any{enrolment}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{enrolment}},
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{actor}},
		{`INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,nonce,ciphertext,tag) VALUES('test.example.app',1,$1,decode(repeat('01',12),'hex'),'sealed',decode(repeat('02',16),'hex'))`, []any{actor}},
		{`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,enrolment_id,assigned_by_user_id) VALUES(gen_random_uuid(),'test.example.app',$1,$2)`, []any{enrolment, actor}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}

	testdb.RaceTwoNodes(ctx, t, h, h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (uuid.UUID, error) {
		return NewPostgresQueue(pool).SweepAppConfigurationPage(ctx, uuid.Nil, 32)
	})
	var commands int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='Settings'`, enrolment).Scan(&commands); err != nil || commands != 1 {
		t.Fatalf("Settings commands = %d err=%v, want one", commands, err)
	}
}
