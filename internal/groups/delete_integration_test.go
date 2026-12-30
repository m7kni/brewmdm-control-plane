package groups

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestDeviceGroupReferenceLifecycle(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	pool := h.ApplicationPool()
	owner := seedFreshOwner(t.Context(), t, h)
	service := newGroupService(h)

	exec := func(t *testing.T, query string, args ...any) {
		t.Helper()
		tag, err := pool.Exec(t.Context(), query, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("write reference fixture: affected %d rows, err = %v", tag.RowsAffected(), err)
		}
	}
	type reference struct {
		seed func(t *testing.T, id, group string)
		live func(t *testing.T, id, group string) bool
		end  func(t *testing.T, id, group string)
	}
	exists := func(t *testing.T, query, id, group string) bool {
		t.Helper()
		var found bool
		if err := pool.QueryRow(t.Context(), query, id, group).Scan(&found); err != nil {
			t.Fatalf("read reference fixture: %v", err)
		}
		return found
	}
	check := func(name string, ref reference) {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			created, err := service.Create(ctx, CreateInput{
				UserID: owner.UserID, SessionID: owner.ID, Name: name,
				IdempotencyDigest: testDigest(name), RequestFingerprint: testDigest("create-" + name),
			})
			if err != nil {
				t.Fatalf("create device group: %v", err)
			}
			group := created.Group.ID
			id := uuid.NewString()
			ref.seed(t, id, group)

			if err := service.Delete(ctx, owner.UserID, owner.ID, group); !errors.Is(err, ErrGroupInUse) {
				t.Fatalf("delete with a live reference: expected group in use, got %v", err)
			}
			if _, err := service.Read(ctx, owner.UserID, owner.ID, group); err != nil {
				t.Fatalf("read device group after refusal: %v", err)
			}
			if !ref.live(t, id, group) {
				t.Fatal("refusal did not preserve the live reference")
			}

			ref.end(t, id, group)
			if err := service.Delete(ctx, owner.UserID, owner.ID, group); err != nil {
				t.Fatalf("delete after ending the reference: %v", err)
			}
			if _, err := service.Read(ctx, owner.UserID, owner.ID, group); !errors.Is(err, ErrNotFound) {
				t.Fatalf("read device group after deletion: expected not found, got %v", err)
			}
		})
	}

	check("app configuration", reference{
		seed: func(t *testing.T, id, group string) {
			exec(t, `INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,aad_version,nonce,ciphertext,tag)
				VALUES ('test.example.app',1,$1,1,decode(repeat('00',12),'hex'),decode('00','hex'),decode(repeat('00',16),'hex'))`, owner.UserID)
			exec(t, `INSERT INTO mdm_app_config_assignments(id,group_id,bundle_identifier,assigned_by_user_id)
				VALUES ($1,$2,'test.example.app',$3)`, id, group, owner.UserID)
		},
		live: func(t *testing.T, id, group string) bool {
			return exists(t, `SELECT EXISTS (SELECT FROM mdm_app_config_assignments WHERE id=$1 AND group_id=$2 AND removed_at IS NULL)`, id, group)
		},
		end: func(t *testing.T, id, group string) {
			exec(t, `UPDATE mdm_app_config_assignments SET removed_at=clock_timestamp(),removed_by_user_id=$3 WHERE id=$1 AND group_id=$2`, id, group, owner.UserID)
		},
	})

	check("notification scope", reference{
		seed: func(t *testing.T, id, group string) {
			sink := uuid.NewString()
			exec(t, `INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES ($1,'email','process-configuration',$2,now())`, sink, owner.UserID)
			exec(t, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at,group_scoped) VALUES ($1,$2,'group.member-joined',$3,now(),true)`, id, sink, owner.UserID)
			exec(t, `INSERT INTO notification_subscription_groups(subscription_id,group_id) VALUES ($1,$2)`, id, group)
		},
		live: func(t *testing.T, id, group string) bool {
			return exists(t, `SELECT EXISTS (SELECT FROM notification_subscription_groups WHERE subscription_id=$1 AND group_id=$2)`, id, group)
		},
		end: func(t *testing.T, id, group string) {
			exec(t, `DELETE FROM notification_subscription_groups WHERE subscription_id=$1 AND group_id=$2`, id, group)
		},
	})

	for _, effect := range []string{"include", "exclude"} {
		check("patcher rollout "+effect, reference{
			seed: func(t *testing.T, id, group string) {
				exec(t, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,group_id,effect,publication_policy,
					created_by_user_id,created_by_session_id,created_at,reviewed_release,reviewed_installer_sha256,
					reviewed_content_sha256,reviewed_preferences_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256)
					SELECT $1,'group',$2,$5,review.policy,$3,$4,clock_timestamp(),review.catalogue_release,review.digest,
						review.digest,review.digest,review.ignore_external,review.titles,review.digest
					FROM (VALUES (1)) AS fixture(n)
					LEFT JOIN (VALUES ('follow-published','1.0-1',sha256('fixture'::bytea),false,'[]'::jsonb))
						AS review(policy,catalogue_release,digest,ignore_external,titles) ON $5::text='include'`, id, group, owner.UserID, owner.ID, effect)
			},
			live: func(t *testing.T, id, group string) bool {
				return exists(t, `SELECT EXISTS (SELECT FROM third_party_patcher_rollout_assignments WHERE id=$1 AND group_id=$2 AND withdrawn_at IS NULL)`, id, group)
			},
			end: func(t *testing.T, id, group string) {
				exec(t, `UPDATE third_party_patcher_rollout_assignments SET withdrawn_at=clock_timestamp(),withdrawn_by_user_id=$3,withdrawn_by_session_id=$4
					WHERE id=$1 AND group_id=$2`, id, group, owner.UserID, owner.ID)
			},
		})
	}
}
