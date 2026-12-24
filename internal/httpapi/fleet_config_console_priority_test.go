package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// A static group's profile order has its own row, so a console change to it does
// not touch the group's row. It must stop an apply all the same.
func TestApplyStopsOnAConsolePriorityChange(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	admin := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Admin)
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	console := layercompose.NewAuthoring(f.h.ApplicationPool(), validator, nil)
	c := newConsoleGitFixture(t, f, admin, console)
	c.source.files["base/static-groups.json"] = `[{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"studio","desiredState":"present","spec":{"name":"Studio","layerPriority":20,"serialNumbers":["EXAMPLE-WAIT-1"]}}]`
	if response := c.apply("console-priority-0001", c.plan(t)); response.Code != http.StatusOK {
		t.Fatalf("apply=%d %s", response.Code, response.Body)
	}
	var group uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key='studio'`).Scan(&group); err != nil {
		t.Fatal(err)
	}
	if _, err := codeownership.NewService(f.h.ApplicationPool()).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: "group", ResourceID: group.String(), Reason: "fixture"}); err != nil {
		t.Fatal(err)
	}
	body := c.plan(t)
	err = f.whileApplying(func() error {
		if response := c.apply("console-priority-0002", body); response.Code != http.StatusOK {
			return errors.New(response.Body.String())
		}
		return nil
	}, func(func(string)) {
		if _, err := console.SetGroupPriority(f.ctx, f.owner, group, 30, "console-priority-change-01"); err != nil {
			t.Fatal(err)
		}
	})
	var state string
	if e := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state FROM fleet_config_resource_ownership WHERE resource_key='studio'`).Scan(&state); e != nil {
		t.Fatal(e)
	}
	if err == nil || !strings.Contains(err.Error(), "apply-conflict") || state != "suspended" {
		t.Fatalf("apply during a console priority change = %v with ownership %q, want apply-conflict and suspended", err, state)
	}
}
