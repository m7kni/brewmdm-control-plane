package maintenance

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestTransientRetentionDeletesExpiredMintingSessionWithoutLosingProvenance(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID, groupID, authorizationID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp() - interval '2 years') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp() - interval '2 years', clock_timestamp() - interval '2 years', clock_timestamp() - interval '2 years', clock_timestamp() - interval '2 years' + interval '1 hour', clock_timestamp() - interval '2 years' + interval '1 hour')`, sessionID, userID, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)); err != nil {
		t.Fatalf("seed expired session: %v", err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin target group: %v", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // test transaction is committed on success.
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id, name, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1, 'retention group', 1, $2, clock_timestamp() - interval '2 years', clock_timestamp() - interval '2 years')`, groupID, userID); err != nil {
		t.Fatalf("seed target group: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1, 1, 'retention group', $2, $3, clock_timestamp() - interval '2 years')`, groupID, bytes.Repeat([]byte{4}, 32), userID); err != nil {
		t.Fatalf("seed target group revision: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit target group: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO preauthorized_enrollment_authorizations (id, mint_batch_id, instance_id, lookup_key_version, lookup_mac, minted_by_user_id, minted_by_session_id, endpoint_update_variant, target_group_id, expires_at, created_at) SELECT $1, $2, instance_id, 1, $3, $4, $5, 'test', $6, clock_timestamp() - interval '2 years' + interval '1 day', clock_timestamp() - interval '2 years' FROM brewmdm_instance_identity WHERE singleton`, authorizationID, uuid.New(), bytes.Repeat([]byte{3}, 32), userID, sessionID, groupID); err != nil {
		t.Fatalf("seed preauthorization provenance: %v", err)
	}
	task := RetentionTask{TaskDomain: DomainTransient, Service: retention.NewService(harness.ApplicationPool(), maintenanceRetentionAppender{}), Class: retention.TransientAuthDeviceState, Policy: transientRetentionPolicy(1000)}
	if err := task.Run(ctx, uuid.NewString(), 10); err != nil {
		t.Fatalf("transient retention with preauthorization provenance: %v", err)
	}
	var sessions, authorizations int
	var retainedSessionID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM sessions WHERE id=$1), (SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE id=$2), (SELECT minted_by_session_id FROM preauthorized_enrollment_authorizations WHERE id=$2)`, sessionID, authorizationID).Scan(&sessions, &authorizations, &retainedSessionID); err != nil {
		t.Fatalf("read retention and provenance: %v", err)
	}
	if sessions != 0 || authorizations != 1 || retainedSessionID != sessionID {
		t.Fatalf("retention result sessions=%d authorizations=%d provenanceEqual=%t", sessions, authorizations, retainedSessionID == sessionID)
	}
}
