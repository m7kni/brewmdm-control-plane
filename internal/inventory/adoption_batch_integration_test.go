package inventory

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// Every package must have the new head, but only a transition gets a new
// witness. Increasing the number of packages must not add round trips.
func TestInventoryWitnessStatementsStayBounded(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startInventorySchema(t)
	cfg := h.ApplicationPool().Config()
	log := &statementLog{}
	cfg.ConnConfig.Tracer = log
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service := NewService(pool, audit.NewPostgresAppender())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	counts := map[string]int{}
	for _, size := range []int{1, 32} {
		token := endpoint.SessionTokenDigest(seedInventoryAuthority(ctx, t, h))
		packages := []rollupPackage{{kind: rollupCask, token: "editor", version: "3"}}
		for i := range size {
			packages = append(packages, rollupPackage{kind: rollupFormula, tap: coreTap, token: fmt.Sprintf("tool-%02d", i), version: "1"})
		}
		var device string
		if err := pool.QueryRow(ctx, `SELECT device_id::text FROM device_sessions WHERE token_digest=$1`, []byte(token)).Scan(&device); err != nil {
			t.Fatal(err)
		}
		for step, name := range []string{"baseline", "same", "version-changed", "removed", "reappeared"} {
			if name == "version-changed" {
				for i := 1; i < len(packages); i++ {
					packages[i].version = "2"
				}
			}
			current := packages
			if name == "removed" {
				current = packages[:1]
			}
			log.take()
			result, err := service.Accept(ctx, token, rollupSnapshot(t, base.Add(time.Duration(step)*time.Minute), current...))
			if err != nil || result.Status() != "committed" || !result.Receipt().BecameCurrent() {
				t.Fatalf("%s (%d): %v %v", name, size, result, err)
			}
			queries := len(log.take())
			if size == 1 {
				counts[name] = queries
			} else if queries > counts[name] {
				t.Errorf("%s: %d statements for one formula, %d for %d", name, counts[name], queries, size)
			}
			transition := name
			if step < 2 {
				transition = "first-witness"
			}
			var correct, witnesses int
			err = pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE s.observation_id=$2 AND s.collected_at=$3
 AND CASE WHEN s.kind='cask' THEN s.present AND w.transition_kind='first-witness' AND s.versions='["3"]'::jsonb
 ELSE s.present=($4<>'removed') AND w.transition_kind=$4 AND s.versions=$5::jsonb
 AND s.facts=w.facts AND s.provenance=w.provenance AND s.facts_observation_id=w.facts_observation_id END),
 (SELECT count(*) FROM homebrew_package_inventory_witnesses WHERE device_id=$1)
 FROM homebrew_package_incarnations s JOIN homebrew_package_inventory_witnesses w ON w.id=s.witness_id
 WHERE s.device_id=$1`, device, result.Receipt().ID(), result.Receipt().CollectedAt(), transition, []string{`["1"]`, `["1"]`, `["2"]`, `[]`, `["2"]`}[step]).Scan(&correct, &witnesses)
			if err != nil || correct != size+1 || witnesses != 1+size*max(1, step) {
				t.Fatalf("%s (%d): %d correct states, %d witnesses: %v", name, size, correct, witnesses, err)
			}
		}
	}
}
