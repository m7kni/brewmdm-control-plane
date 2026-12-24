package cohort

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestGroupVerdictsUseCallerSnapshotAndDoNotWriteMemberships(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	ctx := t.Context()
	owner := cohortSession(t, h, "owner")
	endpoint := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at)VALUES($1,'Synthetic cohort Mac','test','active','macos','/opt/homebrew',$2,clock_timestamp())`, endpoint, owner.UserID); err != nil {
		t.Fatal(err)
	}
	rule := groups.Rule{Not: &groups.Rule{Predicate: &groups.Predicate{Fact: "os_version", Op: "equals", Value: "26.0"}}}
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	verdicts, ready, err := groups.PreviewVerdictsTx(ctx, tx, rule, now)
	if err != nil || !ready || verdicts[endpoint] != groups.VerdictUnknown {
		t.Fatalf("missing-fact verdict=%v ready=%v err=%v", verdicts, ready, err)
	}
	observation := uuid.New()
	digest := sha256.Sum256([]byte(observation.String()))
	collected := now.Add(-time.Minute)
	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	if _, err = writer.Exec(ctx, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)VALUES($1,$2,$3,$4,$5,'{"operatingSystem":{"version":"27.0"}}')`, observation, endpoint, collected, now, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = writer.Exec(ctx, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)VALUES($1,$2,$3,$4)`, endpoint, observation, collected, now); err != nil {
		t.Fatal(err)
	}
	if err = writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	verdicts, ready, err = groups.PreviewVerdictsTx(ctx, tx, rule, now)
	if err != nil || !ready || verdicts[endpoint] != groups.VerdictUnknown {
		t.Fatalf("snapshot escaped: %v ready=%v err=%v", verdicts, ready, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	verdicts, ready, err = groups.PreviewVerdictsTx(ctx, tx, rule, now)
	if err != nil || !ready || verdicts[endpoint] != groups.VerdictTrue {
		t.Fatalf("fresh preview did not re-evaluate: %v ready=%v err=%v", verdicts, ready, err)
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM device_group_revisions)+(SELECT count(*) FROM device_group_rule_evaluations)`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("preview persisted membership effects=%d err=%v", count, err)
	}
}
