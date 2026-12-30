package declarative

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
)

// A configuration is delivered but never activated unless an activation
// listing it is assigned to the same enrolment: the library counts such targets
// as unactivated and rolls the configuration up as WARN, per enrolment.
func TestLibraryFlagsConfigurationTargetsWithoutAnActivation(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, true)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0'`); err != nil {
		t.Fatal(err)
	}
	a, b := fixture.enrolmentA.String(), fixture.enrolmentB.String()
	config, err := service.Save(ctx, fixture.session, OperatorSaveRequest{
		DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.content-cache.settings", Identifier: "com.example.cache",
		Payload: []byte(`{}`), EnrolmentIDs: []string{a, b},
	}, "activation-flag-config")
	if err != nil || config.Status != 200 {
		t.Fatalf("configuration = %#v, %v", config, err)
	}
	configID := savedDeclarationID(t, config)
	find := func() builderread.LibraryItem {
		t.Helper()
		library := readBuilder(t, fixture, func(ctx context.Context, tx pgx.Tx) (builderread.Library, error) {
			return builderread.ReadLibraryScoped(ctx, tx, time.Now().UTC(), false, "", nil, builderread.Scope{})
		})
		for _, item := range library.Items {
			if item.ID == configID {
				return item
			}
		}
		raw, _ := json.Marshal(library)
		t.Fatalf("configuration missing from library: %s", raw)
		return builderread.LibraryItem{}
	}
	item := find()
	if item.Targets.Total != 2 || item.Targets.Unactivated != 2 || item.Worst != builderread.StatusWarn {
		t.Fatalf("no activation: targets=%+v worst=%s, want 2 unactivated and WARN", item.Targets, item.Worst)
	}
	// An activation that lists it, assigned to enrolment A only.
	activation, err := service.Save(ctx, fixture.session, OperatorSaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.cache.activate",
		Payload: []byte(`{"StandardConfigurations":["com.example.cache"]}`), EnrolmentIDs: []string{a},
	}, "activation-flag-activation")
	if err != nil || activation.Status != 200 {
		t.Fatalf("activation = %#v, %v", activation, err)
	}
	item = find()
	if item.Targets.Unactivated != 1 {
		t.Fatalf("activation on A only: targets=%+v, want 1 unactivated (B)", item.Targets)
	}
	if _, err := service.Assign(ctx, fixture.session, savedDeclarationID(t, activation), b, "activation-flag-assign-b"); err != nil {
		t.Fatal(err)
	}
	item = find()
	if item.Targets.Unactivated != 0 {
		t.Fatalf("activation on both: targets=%+v, want none unactivated", item.Targets)
	}
}
