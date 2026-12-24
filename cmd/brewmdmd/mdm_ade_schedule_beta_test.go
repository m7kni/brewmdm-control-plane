package main

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// The beta programme lookup uses the same ADE connection as the device sync.
// It runs after a sync that succeeded, never after one that failed.
func TestADEScheduledSyncRefreshesBetaCatalogueOnlyAfterSuccess(t *testing.T) {
	failure := errors.New("synthetic sync failure")
	for _, tc := range []struct {
		name    string
		err     error
		refresh int
	}{
		{"succeeded", nil, 1},
		{"failed", failure, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var order []string
			summary, err := syncThenRefreshBeta(t.Context(), func(context.Context) (adesync.SyncSummary, error) {
				order = append(order, "sync")
				return adesync.SyncSummary{Pages: 1}, tc.err
			}, func(context.Context) { order = append(order, "refresh") })
			if !errors.Is(err, tc.err) || summary.Pages != 1 {
				t.Fatalf("sync result changed: %+v, %v", summary, err)
			}
			refreshes := 0
			for i, step := range order {
				if step == "refresh" {
					refreshes++
					if i == 0 {
						t.Fatal("beta lookup ran before the device sync")
					}
				}
			}
			if refreshes != tc.refresh {
				t.Fatalf("beta lookup ran %d times after a %s sync, want %d", refreshes, tc.name, tc.refresh)
			}
		})
	}
}
