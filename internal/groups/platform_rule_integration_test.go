package groups

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// A platform rule needs the endpoint row even when the device has never
// reported. It should not look up the inventory head for every device.
func TestPlatformRuleReadsOnlyEndpointPlatforms(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := t.Context()
	owner := seedGroupSession(ctx, t, h, "owner")
	mac := uuid.MustParse(seedGroupEndpoint(ctx, t, h, owner.UserID, "Studio"))
	linux := uuid.New()
	revoked := seedGroupEndpoint(ctx, t, h, owner.UserID, "Former")
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=now() WHERE id=$1`, revoked); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES($1,'Builder','production','active',$2,now(),'linux','/home/linuxbrew/.linuxbrew')`, linux, owner.UserID); err != nil {
		t.Fatal(err)
	}
	service := newGroupService(h)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rule := Rule{Predicate: &Predicate{Fact: "platform", Op: "equals", Value: "linux"}}
	reasons := &PreviewUnknownReasons{}
	got, ready, err := service.matchingEndpointVerdicts(ctx, tx, rule, time.Now(), verdictReadOptions{unknownReasons: reasons})
	if err != nil || !ready || len(got) != 2 || got[linux] != VerdictTrue || got[mac] != VerdictFalse || *reasons != (PreviewUnknownReasons{}) {
		t.Fatalf("platform verdicts=%v ready=%v unknown=%+v err=%v", got, ready, reasons, err)
	}
	subset, ready, err := service.matchingEndpointVerdicts(ctx, tx, rule, time.Now(), verdictReadOptions{subjects: []uuid.UUID{mac}})
	if err != nil || !ready || len(subset) != 1 || subset[mac] != VerdictFalse {
		t.Fatalf("limited verdicts=%v ready=%v err=%v", subset, ready, err)
	}
	var scans int64
	if err := tx.QueryRow(ctx, `SELECT seq_scan + coalesce(idx_scan,0) FROM pg_stat_xact_user_tables WHERE relname='device_homebrew_inventory_heads'`).Scan(&scans); err != nil {
		t.Fatal(err)
	}
	if scans != 0 {
		t.Fatalf("platform rule performed %d inventory scans", scans)
	}
}
