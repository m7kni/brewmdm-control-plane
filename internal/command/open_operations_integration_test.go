package command

import (
	"context"
	"strconv"
	"testing"
	"time"
)

// An operation stays open until each of its devices answers or it expires a day
// later, so one Mac that is switched off keeps many open. That must not stop
// new work for the rest of the server.
func TestOpenOperationsDoNotStopNewOnes(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ownerID, sessionID := seedOperationOwner(ctx, t, harness)
	endpoint := seedOperationEndpoint(ctx, t, harness, ownerID)
	seedOperationEffectivePolicy(ctx, t, harness, endpoint.endpointID, 1)
	service := NewStore(harness.ApplicationPool())
	for number := 1; number <= 100; number++ {
		if _, err := service.Create(ctx, operationCreateInput(ownerID, sessionID, []string{endpoint.endpointID}, "open-"+strconv.Itoa(number))); err != nil {
			t.Fatalf("operation %d with the ones before it still open: %v", number, err)
		}
	}
}
