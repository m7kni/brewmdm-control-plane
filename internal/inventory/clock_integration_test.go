package inventory

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

func TestInventoryDeviceClock(t *testing.T) {
	for _, metadata := range []bool{false, true} {
		t.Run(fmt.Sprintf("metadata=%t", metadata), func(t *testing.T) {
			t.Parallel()
			harness := startInventorySchema(t)
			ctx := context.Background()
			db := harness.MigrationPool()
			token := endpoint.SessionTokenDigest(seedInventoryAuthority(ctx, t, harness))
			service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
			snapshot := func(at time.Time, version string) []byte {
				if metadata {
					return validInventorySnapshot(t, at, version)
				}
				return validInventorySnapshotWithCatalogue(t, at, []inventoryFormula{{token: "jq", version: version}}, nil)
			}
			clock := func() time.Time {
				t.Helper()
				var now time.Time
				if err := db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
					t.Fatal(err)
				}
				return now.UTC().Truncate(time.Millisecond)
			}

			if _, err := service.Accept(ctx, token, snapshot(clock().Add(301*time.Second), "4")); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("301 seconds ahead: %v, want invalid input", err)
			}
			assertNoInventoryEffects(ctx, t, harness)

			// Deliver the older reading last. Ordering by the capped catalogue
			// time would wrongly make it the current inventory.
			var newest string
			for _, tc := range []struct {
				lead    time.Duration
				version string
				current bool
			}{{300 * time.Second, "3", true}, {time.Second, "2", false}, {-time.Minute, "1", false}} {
				t.Run(tc.lead.String(), func(t *testing.T) {
					collected := clock().Add(tc.lead)
					raw := snapshot(collected, tc.version)
					got, err := service.Accept(ctx, token, raw)
					if err != nil {
						t.Fatalf("accept inventory: %v", err)
					}
					r := got.Receipt()
					if got.Status() != "committed" || !r.CollectedAt().Equal(collected) || r.BecameCurrent() != tc.current {
						t.Fatalf("unexpected original receipt: %#v", got)
					}
					if tc.current {
						newest = r.ID()
					}
					replay, err := service.Accept(ctx, token, raw)
					rr := replay.Receipt()
					if err != nil || replay.Status() != "replayed" || rr.ID() != r.ID() || !rr.CollectedAt().Equal(collected) || !rr.AcceptedAt().Equal(r.AcceptedAt()) || rr.BecameCurrent() != tc.current {
						t.Fatalf("replay: %#v, %v", replay, err)
					}
					var stored time.Time
					var head string
					if err := db.QueryRow(ctx, `SELECT o.collected_at,h.observation_id::text
						FROM homebrew_inventory_observations o JOIN device_homebrew_inventory_heads h USING (device_id)
						WHERE o.observation_id=$1`, r.ID()).Scan(&stored, &head); err != nil {
						t.Fatal(err)
					}
					if !stored.Equal(collected) || head != newest {
						t.Fatalf("observation at %v, head %s, want %v and %s", stored, head, collected, newest)
					}
					var count int
					var capped bool
					if err := db.QueryRow(ctx, `SELECT count(*),coalesce(bool_and(collected_at=least($2::timestamptz,$3::timestamptz) AND accepted_at=$2),false)
						FROM catalogue_availability_endpoint_rows WHERE observation_id=$1`, r.ID(), r.AcceptedAt(), collected).Scan(&count, &capped); err != nil {
						t.Fatal(err)
					}
					if metadata && (count != 1 || !capped) || !metadata && count != 0 {
						t.Fatalf("catalogue rows %d, capped %t", count, capped)
					}
				})
			}
		})
	}
}
