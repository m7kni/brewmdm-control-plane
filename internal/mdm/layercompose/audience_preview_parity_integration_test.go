package layercompose

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestProfileAudiencePreviewBatchedEligibilityParity(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, pool := t.Context(), h.MigrationPool()
	active := seedAudiencePreviewMobile(t, h, "iPad", 1) // No InstallProfile right.
	inactive := seedAudiencePreviewMobile(t, h, "iPhone", 8191)
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, inactive); err != nil {
		t.Fatal(err)
	}
	missing := uuid.New()
	routing := profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true}
	ids := []uuid.UUID{active, inactive, missing}
	imperative := profiles.StandingProfileRoute{EnrolmentID: active, Route: profiles.RouteImperative}
	declarative := profiles.StandingProfileRoute{EnrolmentID: active, Route: profiles.RouteDeclarative}
	routes := []profiles.StandingProfileRoute{imperative, declarative,
		{EnrolmentID: inactive, Route: profiles.RouteDeclarative}, {EnrolmentID: missing, Route: profiles.RouteDeclarative}}
	traced, trace := testdb.TraceQueries(t, pool, func(string) bool { return true })
	if err := store.WithTx(ctx, traced, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		trace.Take() // Exclude BEGIN.
		emptyInputs, err := profiles.ReadLayerRouteInputsManyTx(ctx, tx, nil, routing)
		if err != nil || len(emptyInputs) != 0 {
			t.Fatalf("empty route input preview: %v, %v", emptyInputs, err)
		}
		emptyPlatforms, err := profiles.StandingProfilePlatformsManyTx(ctx, tx, emptyInputs, nil)
		if calls, _ := trace.Take(); err != nil || len(emptyPlatforms) != 0 || calls != 0 {
			t.Fatalf("empty standing preview: %v, %v; %d SQL statements", emptyPlatforms, err, calls)
		}
		inputs, err := profiles.ReadLayerRouteInputsManyTx(ctx, tx, ids, routing)
		if err != nil || len(inputs) != 1 {
			t.Fatalf("batch route inputs: %v, %v", inputs, err)
		}
		platforms, err := profiles.StandingProfilePlatformsManyTx(ctx, tx, inputs, routes)
		if calls, _ := trace.Take(); err != nil || calls != 3 || len(platforms) != 1 || platforms[declarative] != "ios" {
			t.Fatalf("batch standing platforms: %v, %v; %d SQL statements", platforms, err, calls)
		}
		for _, route := range routes {
			input, found, err := profiles.ReadLayerRouteInputsTx(ctx, tx, route.EnrolmentID, routing)
			batchInput, batchFound := inputs[route.EnrolmentID]
			if err != nil || found != batchFound || (found && !reflect.DeepEqual(input, batchInput)) {
				t.Fatalf("route inputs differ for %v: single=%+v (%t), batch=%+v (%t), %v", route, input, found, batchInput, batchFound, err)
			}
			platform, err := profiles.StandingProfilePlatformTx(ctx, tx, route.EnrolmentID, input, profiles.RouteDecision{Route: route.Route})
			if err != nil || platform != platforms[route] {
				t.Fatalf("standing platform differs for %v: single=%q batch=%q, %v", route, platform, platforms[route], err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	t.Run("missing target for an active enrolment", func(t *testing.T) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		// The persisted view normally covers every active enrolment. Shadow
		// it in this transaction to exercise the missing-target error path.
		if _, err := tx.Exec(ctx, `CREATE TEMP VIEW mdm_enrolment_validation_target AS SELECT * FROM public.mdm_enrolment_validation_target WHERE false`); err != nil {
			t.Fatal(err)
		}
		if _, found, err := profiles.ReadLayerRouteInputsTx(ctx, tx, active, routing); found || !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("single route input without target: found=%t, %v", found, err)
		}
		if _, err := profiles.ReadLayerRouteInputsManyTx(ctx, tx, []uuid.UUID{active}, routing); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("batch route input without target: %v", err)
		}
	})
}
