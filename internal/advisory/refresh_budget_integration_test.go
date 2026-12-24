package advisory

import (
	"context"
	"testing"
	"time"
)

type budgetProvider struct{}

func (budgetProvider) Query(ctx context.Context, _ []MappedPackage) (ProviderResult, error) {
	<-ctx.Done()
	return ProviderResult{Provider: "osv", State: ProviderUnavailable}, nil
}

func TestRefreshRecordsProviderUnavailableWhenBudgetIsExhausted(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "fixture", "8.10.1")
	// The budget also covers reading the inventory, so a busy machine needs more than an instant.
	service := &Service{pool: harness.ApplicationPool(), mapper: NewCuratedMapper(), provider: budgetProvider{}, refreshTimeout: 2 * time.Second}
	receipt, err := service.Refresh(ctx)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if receipt.ID == "" || receipt.ProviderState != ProviderUnavailable {
		t.Fatalf("receipt = %#v", receipt)
	}
	var count, matching int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE id=$1 AND provider_state='unavailable') FROM advisory_refreshes`, receipt.ID).Scan(&count, &matching); err != nil || count != 1 || matching != 1 {
		t.Fatalf("refresh count = %d, matching unavailable = %d, err = %v", count, matching, err)
	}
}
