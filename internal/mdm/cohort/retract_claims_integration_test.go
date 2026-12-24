package cohort

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestRetractClaimsRefuses(t *testing.T) {
	t.Parallel()
	f := newDirectWithdrawal(t)
	group, device := f.groupClaim(t), f.deviceClaim(t)
	retract := func(claims ...layercompose.ClaimRetraction) error {
		return storepkg.WithTx(t.Context(), f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			return f.author().RetractClaimsTx(t.Context(), tx, nil, f.owner, claims)
		})
	}
	const key = "retract-claims-once"
	if err := retract(layercompose.ClaimRetraction{Assignment: group, Key: key}, layercompose.ClaimRetraction{Assignment: device, Key: key + "-device"}); !errors.Is(err, layercompose.ErrInvalid) {
		t.Errorf("a Mac's claim outside the locked targets: %v, want invalid", err)
	}
	if err := retract(layercompose.ClaimRetraction{Assignment: group, Key: key}, layercompose.ClaimRetraction{Assignment: uuid.New(), Key: key + "-none"}); !errors.Is(err, layercompose.ErrNotFound) {
		t.Errorf("a claim that does not exist: %v, want not found", err)
	}
	if err := retract(layercompose.ClaimRetraction{Assignment: group, Key: key}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.author().Revise(t.Context(), f.owner, group, layercompose.RevisionInput{State: "claim", ProfileRaw: f.raw}, "retract-claims-again"); err != nil {
		t.Fatal(err)
	}
	if err := retract(layercompose.ClaimRetraction{Assignment: group, Key: key}); !errors.Is(err, layercompose.ErrConflict) {
		t.Errorf("a used key: %v, want a conflict", err)
	}
	if n := withdrawalCount(t.Context(), t, f.h, `SELECT count(*) FROM mdm_layer_assignments WHERE id=$1 AND current_revision=3`, group); n != 1 {
		t.Error("the refused retraction moved the claim")
	}
}
