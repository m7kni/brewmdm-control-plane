package maintenance

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestTransientRetentionKeepsBrowserSessionsWithMDMAuthorship(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		authorLink string
	}{
		{"mdm_layer_assignment_revisions", `SELECT EXISTS (SELECT 1 FROM mdm_layer_assignment_revisions
			WHERE assignment_id = $1 AND revision = 1 AND actor_user_id = $2 AND actor_session_id = $3 AND agent_use_id IS NULL)`},
		{"mdm_layer_group_priority_revisions", `SELECT EXISTS (SELECT 1 FROM mdm_layer_group_priority_revisions
			WHERE group_id = $1 AND priority_revision = 1 AND actor_user_id = $2 AND actor_session_id = $3 AND agent_use_id IS NULL)`},
		{"mdm_correlation_resolutions", `SELECT EXISTS (SELECT 1 FROM mdm_correlation_resolutions
			WHERE id = $1 AND actor_user_id = $2 AND actor_session_id = $3 AND agent_use_id IS NULL)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A fresh clone gives each run just one restricting author reference.
			pool := startMaintenanceSchema(t).ApplicationPool()
			ctx := t.Context()
			policy := transientRetentionPolicy(1000)
			if policy == nil {
				t.Fatal("invalid transient retention policy")
			}
			window, ok := policy.Window(retention.TransientAuthDeviceState)
			if !ok || window <= 0 {
				t.Fatal("missing transient retention window")
			}
			var anchor time.Time
			if err := pool.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&anchor); err != nil {
				t.Fatalf("read fixture clock: %v", err)
			}
			expiredAt := anchor.Add(-window - time.Hour)
			authoredAt := expiredAt.Add(-time.Minute)
			validUntil := anchor.Add(time.Hour)

			userID, authorSessionID, expiredSessionID, validSessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
			subjectID, groupID := uuid.New(), uuid.New()
			admissionKey := []byte{1}
			digest := bytes.Repeat([]byte{9}, 32)
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatalf("begin retention fixture: %v", err)
			}
			defer tx.Rollback(ctx) //nolint:errcheck // Test transaction is committed on success.
			seed := func(label, query string, args ...any) {
				t.Helper()
				if _, err := tx.Exec(ctx, query, args...); err != nil {
					t.Fatalf("seed %s: %v", label, err)
				}
			}
			seed("author", `WITH person AS (INSERT INTO users(id,created_at) VALUES ($1,$2) RETURNING id)
				INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID, authoredAt)
			seed("browser sessions", `INSERT INTO sessions
				(id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
				VALUES
				($1, $4, 'general', decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), $5, $5, $5, $6, $6),
				($2, $4, 'general', decode(repeat('03', 32), 'hex'), decode(repeat('04', 32), 'hex'), $5, $5, $5, $6, $6),
				($3, $4, 'general', decode(repeat('05', 32), 'hex'), decode(repeat('06', 32), 'hex'), $7, $7, $7, $8, $8)`,
				authorSessionID, expiredSessionID, validSessionID, userID, authoredAt, expiredAt, anchor, validUntil)
			seed("unrelated expired admission", `INSERT INTO device_authority_admission
				(key_digest, key_kind, failures, window_started_at, expires_at)
				VALUES ($1, 'pre-resolution', 1, $2, $3)`, admissionKey, authoredAt, expiredAt)

			if tc.name != "mdm_correlation_resolutions" {
				seed("group", `INSERT INTO device_groups (id, name, current_revision, created_by_user_id, created_at, updated_at)
					VALUES ($1, 'Retention fixture', 1, $2, $3, $3)`, groupID, userID, authoredAt)
				seed("group revision", `INSERT INTO device_group_revisions
					(group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at)
					VALUES ($1, 1, 'Retention fixture', $2, $3, $4)`, groupID, digest, userID, authoredAt)
			}
			switch tc.name {
			case "mdm_layer_assignment_revisions":
				seed("layer assignment", `INSERT INTO mdm_layer_assignments
					(id, authoring_kind, selector_kind, group_id, display_name, current_revision, created_by_user_id, created_at)
					VALUES ($1, 'profile', 'group', $2, 'Retention fixture', 1, $3, $4)`, subjectID, groupID, userID, authoredAt)
				seed("assignment revision", `INSERT INTO mdm_layer_assignment_revisions
					(assignment_id, revision, state, absent_keys, actor_user_id, actor_session_id, idempotency_digest, request_fingerprint, created_at)
					VALUES ($1, 1, 'claim', ARRAY['com.example.retention'], $2, $3, $4, $4, $5)`,
					subjectID, userID, authorSessionID, digest, authoredAt)
			case "mdm_layer_group_priority_revisions":
				subjectID = groupID
				seed("group priority", `INSERT INTO mdm_layer_group_priorities
					(group_id, priority, priority_revision, assigned_by_user_id, assigned_at)
					VALUES ($1, 1, 1, $2, $3)`, groupID, userID, authoredAt)
				seed("group priority revision", `INSERT INTO mdm_layer_group_priority_revisions
					(group_id, priority_revision, priority, actor_user_id, actor_session_id, idempotency_digest, assigned_at)
					VALUES ($1, 1, 1, $2, $3, $4, $5)`, groupID, userID, authorSessionID, digest, authoredAt)
			case "mdm_correlation_resolutions":
				const channel = "retention-fixture-channel"
				seed("MDM channel", `INSERT INTO mdm_devices (device_channel_id, created_at, updated_at) VALUES ($1, $2, $2)`, channel, authoredAt)
				seed("correlation resolution", `INSERT INTO mdm_correlation_resolutions
					(id, device_channel_id, resolution, actor_user_id, actor_session_id, idempotency_digest, created_at)
					VALUES ($1, $2, 'unbind', $3, $4, $5, $6)`, subjectID, channel, userID, authorSessionID, digest, authoredAt)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatalf("commit retention fixture: %v", err)
			}

			service := retention.NewService(pool, maintenanceRetentionAppender{})
			result, err := service.Run(ctx, retention.RunInput{
				RunID: uuid.NewString(), Class: retention.TransientAuthDeviceState, Policy: policy,
			})
			if err != nil {
				t.Fatalf("transient retention with one MDM author reference: %v", err)
			}
			if !expiredAt.Before(result.CutoffAt()) || !validUntil.After(result.CompletedAt()) {
				t.Fatal("fixture expiry times do not straddle the retention run")
			}
			if result.AffectedCount() != 2 {
				t.Errorf("transient retention affected %d rows, want the unrelated session and admission only", result.AffectedCount())
			}

			var authorSession, unrelatedSession, validSession, admission, authorLink bool
			if err := pool.QueryRow(ctx, `SELECT
				EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND user_id = $5),
				EXISTS (SELECT 1 FROM sessions WHERE id = $2),
				EXISTS (SELECT 1 FROM sessions WHERE id = $3 AND user_id = $5),
				EXISTS (SELECT 1 FROM device_authority_admission WHERE key_digest = $4)`,
				authorSessionID, expiredSessionID, validSessionID, admissionKey, userID,
			).Scan(&authorSession, &unrelatedSession, &validSession, &admission); err != nil {
				t.Fatalf("read transient retention effects: %v", err)
			}
			if err := pool.QueryRow(ctx, tc.authorLink, subjectID, userID, authorSessionID).Scan(&authorLink); err != nil {
				t.Fatalf("read exact MDM author link: %v", err)
			}
			if !authorSession || unrelatedSession || !validSession || admission || !authorLink {
				t.Errorf("rows present: author session=%t, unrelated expired session=%t, valid session=%t, expired admission=%t, exact author link=%t",
					authorSession, unrelatedSession, validSession, admission, authorLink)
			}
		})
	}
}
