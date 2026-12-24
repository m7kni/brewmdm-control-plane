package tap

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

func TestGroupTapAddSkipsItsLinuxDevices(t *testing.T) {
	ctx := context.Background()
	harness := startTapSchema(t)
	ownerID, sessionID := seedTapOwner(ctx, t, harness)
	mac, _, _ := seedTapEndpoint(ctx, t, harness, ownerID)
	linux := uuid.NewString()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1::uuid,'linux-'||$1::text,'test','active',$2,clock_timestamp(),'linux','/home/linuxbrew/.linuxbrew')`, linux, ownerID); err != nil {
		t.Fatal(err)
	}
	seedTapPolicy(ctx, t, harness, mac, ownerID)
	groupID, digest := uuid.NewString(), testDigest("linux-group-membership")
	err := pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Mixed group',0,$2,clock_timestamp(),clock_timestamp())`, []any{groupID, ownerID}},
			{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Mixed group',$2,$3,clock_timestamp())`, []any{groupID, digest, ownerID}},
			{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2),($1,1,$3)`, []any{groupID, mac, linux}},
			{`UPDATE device_groups SET current_revision=1 WHERE id=$1`, []any{groupID}},
		} {
			if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	authoring, err := NewAuthoringService(NewStore(harness.ApplicationPool(), auditRecorder, 16), groups.NewService(harness.ApplicationPool(), groups.Limits{}))
	if err != nil {
		t.Fatal(err)
	}
	created, err := authoring.Create(ctx, AuthorInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: testDigest("linux-group-idempotency"), RequestFingerprint: testDigest("linux-group-fingerprint"),
		TapName: "owner/group-tools", GitRemoteURL: "https://git.example.com/owner/group-tools.git",
		TargetGroup: &GroupTarget{GroupID: groupID, Revision: 1},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if len(created.Targets) != 1 {
		t.Fatalf("targets = %#v, want only the Mac", created.Targets)
	}
	encoded, err := json.Marshal(created.Group)
	if err != nil || !strings.Contains(string(encoded), `"skippedTargets":[{"endpointId":"`+linux+`","reason":"platform-unsupported"}]`) {
		t.Fatalf("group = %s (%v), want the skipped Linux device", encoded, err)
	}
}
