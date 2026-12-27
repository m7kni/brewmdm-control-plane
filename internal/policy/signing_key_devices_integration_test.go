package policy

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestSigningKeyDevicesPageMatchesRetirementGate(t *testing.T) {
	h := startKeyChangeSchema(t)
	ctx, db := t.Context(), h.AdminPool()
	service := NewService(h.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	owner := seedPolicyOwner(ctx, t, h, "owner", "general", true, true)
	linux := seedPolicyEnrollment(ctx, t, h, owner.userID).deviceID
	both := seedPolicyEnrollment(ctx, t, h, owner.userID).deviceID
	revoked := seedPolicyEnrollment(ctx, t, h, owner.userID).deviceID
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE managed_endpoints SET platform='linux',homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, linux)
	exec(`UPDATE managed_endpoints SET status='revoked',revoked_at=now() WHERE id=$1`, revoked)
	if err := service.ChangeSigningKey(ctx, owner.actor(), 1, nil); err != nil {
		t.Fatal(err)
	}
	runner := seedPolicyEnrollment(ctx, t, h, owner.userID).deviceID
	wrong := seedPolicyEnrollment(ctx, t, h, owner.userID).deviceID
	// A runner that last checked in long ago still counts, but only for the
	// exact key it reported. The new agent on its own would not count.
	exec(`INSERT INTO script_work_devices(device_id,status,status_at)
 SELECT id,jsonb_build_object('keyEpoch',1,'keyFingerprint',CASE WHEN id=$3 THEN 'wrong' ELSE translate(rtrim(encode(public_key_fingerprint,'base64'),'='),'+/','-_') END), now()-interval '90 days'
 FROM managed_endpoints CROSS JOIN policy_signing_roots WHERE epoch=1 AND id IN ($1,$2,$3)`, both, runner, wrong)
	// More runner-only devices than one page. Their agents use the new key.
	exec(`WITH endpoints AS (
 INSERT INTO managed_endpoints(id,name,status,endpoint_update_variant,created_at,enrollment_approving_owner_user_id)
 SELECT gen_random_uuid(),'Lab '||n,'active','test',now(),$1 FROM generate_series(1,50) AS n RETURNING id)
 INSERT INTO script_work_devices(device_id,status,status_at)
 SELECT id,jsonb_build_object('keyEpoch',1,'keyFingerprint',translate(rtrim(encode(public_key_fingerprint,'base64'),'='),'+/','-_')),now()
 FROM endpoints CROSS JOIN policy_signing_roots WHERE epoch=1`, owner.userID)
	keys, err := service.SigningKeys(ctx, owner.actor())
	if err != nil || len(keys.Keys) != 2 || keys.Keys[1].Macs != 53 {
		t.Fatalf("gate count = %+v, %v", keys, err)
	}
	seen := map[string]string{}
	cursor := ""
	for i, want := range []int{50, 3} {
		page, err := service.SigningKeyDevices(ctx, owner.actor(), 1, cursor)
		if err != nil || page.Epoch != 1 || len(page.Items) != want {
			t.Fatalf("page %d has %d devices, want %d: %v", i, len(page.Items), want, err)
		}
		for _, d := range page.Items {
			if d.ID <= cursor || d.Name == "" || d.ID == linux && d.Platform != "linux" {
				t.Fatalf("unexpected row after %s: %+v", cursor, d)
			}
			cursor = d.ID
			seen[d.ID] = d.HeldBy
		}
		if i == 0 && (page.NextCursor == nil || *page.NextCursor != cursor) || i == 1 && page.NextCursor != nil {
			t.Fatalf("wrong continuation on page %d", i)
		}
	}
	if len(seen) != 53 || seen[linux] != "agent" || seen[both] != "both" || seen[runner] != "script-runner" || seen[wrong] != "" || seen[revoked] != "" {
		t.Errorf("holders = %v", seen)
	}
	reader := seedPolicyOwner(ctx, t, h, "operator", "general", true, true)
	if _, err := service.SigningKeyDevices(ctx, reader.actor(), 1, ""); !errors.Is(err, ErrActivationForbidden) {
		t.Errorf("policy reader without activation = %v", err)
	}
	for _, epoch := range []int64{2, 99} {
		if _, err := service.SigningKeyDevices(ctx, owner.actor(), epoch, ""); !errors.Is(err, ErrPolicyNotFound) {
			t.Errorf("epoch %d = %v", epoch, err)
		}
	}
	if err := service.RetireSigningKey(ctx, owner.actor(), 1); !errors.Is(err, ErrSigningKeyInUse) {
		t.Fatalf("retirement = %v", err)
	}
}
