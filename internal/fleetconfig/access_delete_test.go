package fleetconfig

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAccessGroupApplyDelete(t *testing.T) {
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	owner, actor := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active'),($2,'admin','active')`, owner, actor); err != nil {
		t.Fatal(err)
	}
	id := testdb.DeviceAccessGroup(t, h, owner.String(), actor.String(), "")
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		t.Fatal(err)
	}
	plan := Plan{Entries: []PlanEntry{{Action: "delete", Kind: "StaticGroup", Key: "example"}}}
	live := map[string]LiveResource{"example": {ID: id, Kind: "StaticGroup"}}
	_, err = (&ApplyService{}).executeDeletes(ctx, tx, applyWrite{actor: actor}, plan, live)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped group deletion: %v", err)
	}
}
