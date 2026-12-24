package customattribute

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAttributeReadMarksOmittedAgentValuesStale(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := context.Background()
	count, enabled := definition("Seat count"), definition("Enabled")
	count.ValueType, enabled.ValueType = "integer", "boolean"
	if _, err := service.Create(ctx, owner, 0, []Definition{count, enabled}); err != nil {
		t.Fatal(err)
	}
	device := seedDevice(ctx, t, harness, owner)
	latest := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	previous := latest.Add(-time.Minute)
	report := func(at time.Time, values ...protocol.CustomAttributeValueV1) {
		t.Helper()
		raw, err := json.Marshal(protocol.CustomAttributeValuesV1{
			HashRevision: "brewmdm.custom-attribute-values/v1",
			CollectedAt:  at.Format(time.RFC3339),
			Values:       values,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Report(ctx, device, raw); err != nil {
			t.Fatalf("report at %s: %v", at, err)
		}
	}
	zero := protocol.CustomAttributeValueV1{DefinitionID: count.DefinitionID, ValueType: count.ValueType, Value: 0}
	off := protocol.CustomAttributeValueV1{DefinitionID: enabled.DefinitionID, ValueType: enabled.ValueType, Value: false}
	report(previous, zero)
	report(latest, off)

	_, values, err := service.List(ctx, owner)
	if err != nil || len(values) != 2 {
		t.Fatalf("listed %d values, want the last reported and retained values (err %v)", len(values), err)
	}
	byDefinition := map[string]Value{}
	for _, value := range values {
		byDefinition[value.DefinitionID] = value
	}
	if got := byDefinition[count.DefinitionID]; got.DeviceID != device || got.Value != float64(0) || !got.Stale || !got.CollectedAt.Equal(previous) {
		t.Fatalf("omitted agent value = %+v, want historical zero marked stale at %s", got, previous)
	}
	if got := byDefinition[enabled.DefinitionID]; got.DeviceID != device || got.Value != false || got.Stale || !got.CollectedAt.Equal(latest) {
		t.Fatalf("latest agent value = %+v, want current false at %s", got, latest)
	}
}
